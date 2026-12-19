//! A minimal permessage-deflate-capable WebSocket client for the public feed.
//!
//! The exchange's public market data stream mandates permessage-deflate
//! (RFC 7692) and always compresses what it sends. Mainstream Rust WebSocket
//! clients do not offer the extension, so this client speaks just enough of
//! the protocol itself: it offers the extension in the handshake and inflates
//! any message arriving with RSV1 set. It decides per message from RSV1, so
//! it also works against a server that does not compress. Outbound client
//! frames are sent uncompressed (RSV1 = 0).
//!
//! Scope: `ws://` and `wss://` (TLS); text/binary data, ping, and close.

use std::fmt;

use flate2::{Decompress, FlushDecompress, Status};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_native_tls::{TlsConnector, native_tls};
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

// WebSocket opcodes (RFC 6455 §5.2).
const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// The empty stored block a permessage-deflate sender strips from each
/// sync-flushed message; the inflater must put it back (RFC 7692 §7.2.2).
const SYNC_FLUSH_TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// Cap on an inflated or uncompressed message, far above any real feed message;
/// this only bounds a hostile or corrupt stream.
const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;

/// Maximum RFC 6455 frame header length (2 base + 8 extended length + 4 mask).
const MAX_FRAME_HEADER_LEN: usize = 14;

/// Cap on the HTTP handshake response head.
const MAX_HANDSHAKE_HEAD: usize = 1 << 16;

/// The extension offer sent in the handshake; a server without compression
/// support simply ignores the header.
const DEFLATE_OFFER: &str =
    "permessage-deflate; client_no_context_takeover; server_no_context_takeover";

/// A decoded inbound message (control frames surfaced so the caller can pong).
/// Binary data frames carry no payload here; the public feed is text-only.
#[derive(Debug)]
pub enum Incoming {
    Text(String),
    Binary,
    Ping(Vec<u8>),
    Close,
}

#[derive(Debug)]
pub enum WsError {
    Io(std::io::Error),
    Handshake(String),
    Protocol(String),
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WsError::Io(e) => write!(f, "io error: {e}"),
            WsError::Handshake(m) => write!(f, "handshake failed: {m}"),
            WsError::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

impl std::error::Error for WsError {}

impl From<std::io::Error> for WsError {
    fn from(e: std::io::Error) -> Self {
        WsError::Io(e)
    }
}

fn protocol(msg: impl Into<String>) -> WsError {
    WsError::Protocol(msg.into())
}

/// The read half of a connection, plain or TLS. `Sync` like the concrete halves it erases,
/// so the feed types built on it stay `Sync` too.
type ReadHalf = Box<dyn AsyncRead + Send + Sync + Unpin>;
/// The write half of a connection, plain or TLS. `Sync` for the same reason as [`ReadHalf`].
type WriteHalf = Box<dyn AsyncWrite + Send + Sync + Unpin>;

/// Dial `url` and complete the WebSocket upgrade, offering permessage-deflate.
/// A `wss://` URL is dialled over TLS, verified against the host name.
/// Returns the split write/read halves.
pub async fn connect(url: &str) -> Result<(WsSink, WsSource), WsError> {
    let target = parse_ws_url(url)?;
    let host = &target.host;

    let tcp = TcpStream::connect((host.as_str(), target.port)).await?;
    tcp.set_nodelay(true).ok();
    let (mut read_half, mut write_half): (ReadHalf, WriteHalf) = if target.tls {
        let connector = native_tls::TlsConnector::new()
            .map_err(|e| WsError::Handshake(format!("TLS setup failed: {e}")))?;
        let stream = TlsConnector::from(connector)
            .connect(host, tcp)
            .await
            .map_err(|e| WsError::Handshake(format!("TLS handshake with {host} failed: {e}")))?;
        let (read_half, write_half) = tokio::io::split(stream);
        (Box::new(read_half), Box::new(write_half))
    } else {
        let (read_half, write_half) = tcp.into_split();
        (Box::new(read_half), Box::new(write_half))
    };

    let key = generate_key();
    let host_header = target.host_header();
    let path = &target.path;
    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Extensions: {DEFLATE_OFFER}\r\n\
         \r\n"
    );
    write_half.write_all(request.as_bytes()).await?;

    let (head, leftover) = read_handshake_head(&mut read_half).await?;
    verify_handshake(&head, &key)?;

    let mut source = WsSource::new(read_half);
    // Bytes read past the response head are the first frame(s).
    source.buf.extend_from_slice(&leftover);
    let sink = WsSink { half: write_half };
    Ok((sink, source))
}

/// The write half: sends masked, uncompressed client frames.
pub struct WsSink {
    half: WriteHalf,
}

impl WsSink {
    pub async fn send_text(&mut self, text: &str) -> Result<(), WsError> {
        self.send_frame(OP_TEXT, text.as_bytes()).await
    }

    pub async fn send_pong(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.send_frame(OP_PONG, payload).await
    }

    /// Frame `payload` under `opcode` (FIN set, RSV clear) with the mandatory
    /// client mask, and write it as a single buffer.
    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), WsError> {
        let mask = random_mask();
        let len = payload.len();

        let mut frame = Vec::with_capacity(len + 14);
        frame.push(0x80 | opcode); // FIN=1, RSV=0
        if len < 126 {
            frame.push(0x80 | len as u8); // MASK bit + 7-bit length
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        let body_start = frame.len();
        frame.extend_from_slice(payload);
        for (i, b) in frame[body_start..].iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }

        self.half.write_all(&frame).await?;
        Ok(())
    }
}

/// A fresh masking key. RFC 6455 §5.3 requires each frame's key to come from
/// a strong source of entropy: a predictable key lets an attacker choose the
/// bytes an intermediary sees on the wire.
fn random_mask() -> [u8; 4] {
    let mut mask = [0u8; 4];
    rand::rng().fill_bytes(&mut mask);
    mask
}

/// The read half: parses frames, reassembles fragmented messages, and inflates
/// compressed ones.
pub struct WsSource {
    half: ReadHalf,
    /// Unparsed inbound bytes.
    buf: Vec<u8>,
    /// Parse cursor into `buf` (compacted once it grows large).
    pos: usize,
    /// In-progress message reassembly (spans continuation frames).
    message: Vec<u8>,
    message_opcode: u8,
    message_compressed: bool,
    fragmented: bool,
}

/// One parsed frame, payload already unmasked.
struct Frame {
    fin: bool,
    rsv1: bool,
    opcode: u8,
    payload: Vec<u8>,
}

impl WsSource {
    fn new(half: ReadHalf) -> Self {
        Self {
            half,
            buf: Vec::with_capacity(16 * 1024),
            pos: 0,
            message: Vec::new(),
            message_opcode: 0,
            message_compressed: false,
            fragmented: false,
        }
    }

    /// The next application message (or surfaced control frame), or `None` on a
    /// clean EOF.
    pub async fn next(&mut self) -> Result<Option<Incoming>, WsError> {
        loop {
            match self.take_frame()? {
                Some(frame) => {
                    if let Some(msg) = self.handle_frame(frame)? {
                        return Ok(Some(msg));
                    }
                    // Frame consumed into an in-progress message; keep going.
                }
                None => {
                    if self.buf.len() - self.pos >= MAX_MESSAGE_LEN + MAX_FRAME_HEADER_LEN {
                        return Err(protocol("frame exceeds the size cap"));
                    }
                    let mut tmp = [0u8; 16 * 1024];
                    let n = self.half.read(&mut tmp).await?;
                    if n == 0 {
                        return Ok(None);
                    }
                    self.buf.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }

    /// Pop one complete frame from the buffer, or `None` if more bytes are
    /// needed. Payload is unmasked (though a conformant server never masks).
    fn take_frame(&mut self) -> Result<Option<Frame>, WsError> {
        let data = &self.buf[self.pos..];
        if data.len() < 2 {
            return Ok(None);
        }
        let b0 = data[0];
        let b1 = data[1];
        let fin = b0 & 0x80 != 0;
        let rsv1 = b0 & 0x40 != 0;
        if b0 & 0x30 != 0 {
            return Err(protocol("reserved bits rsv2/rsv3 set"));
        }
        let opcode = b0 & 0x0f;
        let masked = b1 & 0x80 != 0;
        let len_code = (b1 & 0x7f) as usize;

        let mut header_len: usize = 2;
        let payload_len = if len_code < 126 {
            len_code
        } else if len_code == 126 {
            if data.len() < 4 {
                return Ok(None);
            }
            header_len = 4;
            u16::from_be_bytes([data[2], data[3]]) as usize
        } else {
            if data.len() < 10 {
                return Ok(None);
            }
            header_len = 10;
            let raw_len = u64::from_be_bytes(data[2..10].try_into().expect("8 bytes"));
            if raw_len > MAX_MESSAGE_LEN as u64 {
                return Err(protocol("frame exceeds the size cap"));
            }
            raw_len as usize
        };
        let mask_offset = header_len;
        if masked {
            header_len += 4;
        }
        let total = header_len
            .checked_add(payload_len)
            .ok_or_else(|| protocol("frame length overflow"))?;
        if data.len() < total {
            return Ok(None);
        }

        let mut payload = data[header_len..total].to_vec();
        if masked {
            let mask = [
                data[mask_offset],
                data[mask_offset + 1],
                data[mask_offset + 2],
                data[mask_offset + 3],
            ];
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }

        self.pos += total;
        // Reclaim the consumed prefix once it grows, so `buf` doesn't creep up.
        if self.pos > 64 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }

        Ok(Some(Frame {
            fin,
            rsv1,
            opcode,
            payload,
        }))
    }

    /// Fold one frame into the current message; return `Some` when a full
    /// application message (or a control frame the caller must see) is ready.
    fn handle_frame(&mut self, frame: Frame) -> Result<Option<Incoming>, WsError> {
        match frame.opcode {
            OP_PING => Ok(Some(Incoming::Ping(frame.payload))),
            OP_PONG => Ok(None),
            OP_CLOSE => Ok(Some(Incoming::Close)),
            OP_TEXT | OP_BINARY => {
                if self.fragmented {
                    return Err(protocol("new data frame during a fragmented message"));
                }
                if frame.payload.len() > MAX_MESSAGE_LEN {
                    return Err(protocol("message exceeds the size cap"));
                }
                self.message.clear();
                self.message.extend_from_slice(&frame.payload);
                self.message_opcode = frame.opcode;
                self.message_compressed = frame.rsv1;
                if frame.fin {
                    self.finish_message().map(Some)
                } else {
                    self.fragmented = true;
                    Ok(None)
                }
            }
            OP_CONTINUATION => {
                if !self.fragmented {
                    return Err(protocol("continuation without a fragmented message"));
                }
                if frame.rsv1 {
                    return Err(protocol("rsv1 on a continuation frame"));
                }
                if self.message.len().saturating_add(frame.payload.len()) > MAX_MESSAGE_LEN {
                    return Err(protocol("message exceeds the size cap"));
                }
                self.message.extend_from_slice(&frame.payload);
                if frame.fin {
                    self.fragmented = false;
                    self.finish_message().map(Some)
                } else {
                    Ok(None)
                }
            }
            other => Err(protocol(format!("unsupported opcode {other:#x}"))),
        }
    }

    /// The reassembled message is complete: inflate if compressed, then decode.
    fn finish_message(&mut self) -> Result<Incoming, WsError> {
        // Binary frames are surfaced but not decoded; the public feed is
        // text-only, so there's no reason to inflate a binary body.
        if self.message_opcode == OP_BINARY {
            self.message.clear();
            return Ok(Incoming::Binary);
        }
        let raw = std::mem::take(&mut self.message);
        let bytes = if self.message_compressed {
            inflate(&raw)?
        } else {
            raw
        };
        let text = String::from_utf8(bytes).map_err(|_| protocol("invalid utf-8 in text"))?;
        Ok(Incoming::Text(text))
    }
}

/// Inflate one no-context-takeover message body, restoring the stripped
/// sync-flush tail (RFC 7692 §7.2.2).
fn inflate(payload: &[u8]) -> Result<Vec<u8>, WsError> {
    let mut input = Vec::with_capacity(payload.len() + SYNC_FLUSH_TAIL.len());
    input.extend_from_slice(payload);
    input.extend_from_slice(&SYNC_FLUSH_TAIL);

    let mut inflater = Decompress::new(false);
    let mut out = Vec::with_capacity(
        payload
            .len()
            .saturating_mul(3)
            .clamp(256, MAX_MESSAGE_LEN + 1),
    );
    loop {
        let consumed = inflater.total_in() as usize;
        let status = inflater
            .decompress_vec(&input[consumed..], &mut out, FlushDecompress::Sync)
            .map_err(|_| protocol("malformed compressed message"))?;
        if out.len() > MAX_MESSAGE_LEN {
            return Err(protocol("inflated message exceeds the size cap"));
        }
        match status {
            Status::StreamEnd => {
                return if inflater.total_in() as usize >= payload.len() {
                    Ok(out)
                } else {
                    Err(protocol("trailing bytes after end of compressed stream"))
                };
            }
            Status::Ok | Status::BufError => {
                let all_consumed = inflater.total_in() as usize == input.len();
                if all_consumed && out.len() < out.capacity() {
                    return Ok(out);
                }
                if out.len() == out.capacity() {
                    let grow = out.len().max(256).min(MAX_MESSAGE_LEN + 1 - out.len());
                    out.reserve(grow);
                } else if status == Status::BufError {
                    return Err(protocol("truncated compressed message"));
                }
            }
        }
    }
}

/// A parsed `ws://` or `wss://` URL.
#[derive(Debug, PartialEq, Eq)]
struct WsUrl {
    tls: bool,
    /// The host to dial and verify the certificate against: a name, an IPv4 literal, or an
    /// IPv6 literal stripped of the brackets the URL wrote it in.
    host: String,
    port: u16,
    path: String,
}

impl WsUrl {
    /// The `Host` header value: an IPv6 literal is bracketed again to keep the address's colons
    /// apart from the port's, and a port the scheme implies is left off, as browsers leave it
    /// off. Some virtual-host matches compare the header exactly.
    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port(self.tls) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// The port a scheme implies when the URL leaves it out.
const fn default_port(tls: bool) -> u16 {
    if tls { 443 } else { 80 }
}

/// Split `ws[s]://host[:port][/path]`; the port defaults to 80, or 443 for
/// `wss://`. An IPv6 literal is bracketed, as in `ws://[::1]:8080/stream`.
fn parse_ws_url(url: &str) -> Result<WsUrl, WsError> {
    let (tls, rest) = if let Some(rest) = url.strip_prefix("wss://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("ws://") {
        (false, rest)
    } else {
        return Err(WsError::Handshake(format!(
            "expected a ws:// or wss:// URL: {url}"
        )));
    };
    let default_port = default_port(tls);
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let port_of = |p: &str| {
        p.parse::<u16>()
            .map_err(|_| WsError::Handshake(format!("invalid port in URL: {url}")))
    };
    // An IPv6 literal carries its own colons, so its address ends at the bracket and only a
    // colon after that bracket introduces a port.
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (address, after) = bracketed.split_once(']').ok_or_else(|| {
                WsError::Handshake(format!("unterminated IPv6 address in URL: {url}"))
            })?;
            let port = match after.strip_prefix(':') {
                Some(p) => port_of(p)?,
                None if after.is_empty() => default_port,
                None => {
                    return Err(WsError::Handshake(format!(
                        "expected a port after the IPv6 address in URL: {url}"
                    )));
                }
            };
            (address.to_string(), port)
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), port_of(p)?),
            None => (authority.to_string(), default_port),
        },
    };
    if host.is_empty() {
        return Err(WsError::Handshake(format!("missing host in URL: {url}")));
    }
    if host
        .bytes()
        .chain(path.bytes())
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(WsError::Handshake(format!(
            "URL contains control characters or whitespace: {url}"
        )));
    }
    Ok(WsUrl {
        tls,
        host,
        port,
        path: path.to_string(),
    })
}

/// Read the HTTP response until the `\r\n\r\n` head terminator; return the head
/// bytes and any bytes already read past it (the first frame data).
async fn read_handshake_head(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<(Vec<u8>, Vec<u8>), WsError> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            let head = buf[..pos].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() > MAX_HANDSHAKE_HEAD {
            return Err(WsError::Handshake(
                "handshake response head too large".into(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(WsError::Handshake(
                "connection closed during handshake".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Check the response is `101 Switching Protocols` with the expected
/// `Sec-WebSocket-Accept` for `key`.
fn verify_handshake(head: &[u8], key: &str) -> Result<(), WsError> {
    let head = std::str::from_utf8(head)
        .map_err(|_| WsError::Handshake("non-utf8 handshake response".into()))?;
    let mut lines = head.split("\r\n");

    let status = lines.next().unwrap_or_default();
    if !status.contains(" 101") {
        return Err(WsError::Handshake(format!(
            "expected 101 Switching Protocols, got: {status}"
        )));
    }

    let expected = derive_accept_key(key.as_bytes());
    let accept = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("sec-websocket-accept")
            .then(|| value.trim().to_string())
    });
    match accept {
        Some(got) if got == expected => Ok(()),
        Some(got) => Err(WsError::Handshake(format!(
            "bad Sec-WebSocket-Accept: got {got}, expected {expected}"
        ))),
        None => Err(WsError::Handshake(
            "response missing Sec-WebSocket-Accept".into(),
        )),
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    #[test]
    fn masking_keys_vary() {
        let first = random_mask();
        assert!(
            (0..64).any(|_| random_mask() != first),
            "masking keys must not be constant"
        );
    }

    /// Compress `payload` the way the server does: raw deflate, sync-flushed,
    /// with the trailing empty stored block stripped.
    fn deflate_like_server(payload: &[u8]) -> Vec<u8> {
        let mut deflater = Compress::new(Compression::new(6), false);
        let mut out = Vec::with_capacity(payload.len() / 2 + 64);
        loop {
            let consumed = deflater.total_in() as usize;
            let status = deflater
                .compress_vec(&payload[consumed..], &mut out, FlushCompress::Sync)
                .unwrap();
            let all_consumed = deflater.total_in() as usize == payload.len();
            if all_consumed && out.len() < out.capacity() {
                break;
            }
            if out.len() == out.capacity() {
                out.reserve(out.len().max(64));
            } else if status == Status::BufError {
                break;
            }
        }
        assert!(out.ends_with(&SYNC_FLUSH_TAIL));
        out.truncate(out.len() - SYNC_FLUSH_TAIL.len());
        out
    }

    #[test]
    fn inflate_round_trips_server_style_compression() {
        for payload in [
            &b""[..],
            b"x",
            b"{\"channel\":\"order_book\",\"data\":{}}",
            &vec![b'a'; 100_000][..],
        ] {
            let compressed = deflate_like_server(payload);
            let restored = inflate(&compressed).expect("inflate");
            assert_eq!(restored, payload);
        }
    }

    #[test]
    fn inflate_rejects_garbage() {
        assert!(inflate(&[0xde, 0xad, 0xbe, 0xef, 0x99]).is_err());
    }

    #[test]
    fn parse_ws_url_splits_host_port_path() {
        let url = |tls: bool, host: &str, port: u16, path: &str| WsUrl {
            tls,
            host: host.to_owned(),
            port,
            path: path.to_owned(),
        };
        assert_eq!(
            parse_ws_url("ws://feed.example.com:8080/ws/v1/stream").unwrap(),
            url(false, "feed.example.com", 8080, "/ws/v1/stream")
        );
        assert_eq!(
            parse_ws_url("ws://feed.example.com").unwrap(),
            url(false, "feed.example.com", 80, "/")
        );
        assert_eq!(
            parse_ws_url("wss://feed.example.com/custom/ws/v1/stream").unwrap(),
            url(true, "feed.example.com", 443, "/custom/ws/v1/stream")
        );
        assert_eq!(
            parse_ws_url("wss://feed.example.com:8443/x").unwrap(),
            url(true, "feed.example.com", 8443, "/x")
        );
    }

    /// A bracketed IPv6 literal keeps its colons out of the port: the address is taken from
    /// inside the brackets, and only a colon after them starts a port.
    #[test]
    fn parse_ws_url_reads_bracketed_ipv6_addresses() {
        let parsed = parse_ws_url("ws://[2001:db8::1]/stream").unwrap();
        assert_eq!(parsed.host, "2001:db8::1");
        assert_eq!(parsed.port, 80);
        assert_eq!(parsed.path, "/stream");

        let parsed = parse_ws_url("wss://[2001:db8::1]:8443/x").unwrap();
        assert_eq!(parsed.host, "2001:db8::1");
        assert_eq!(parsed.port, 8443);

        assert!(parse_ws_url("ws://[2001:db8::1/x").is_err());
        assert!(parse_ws_url("ws://[2001:db8::1]8443/x").is_err());
    }

    /// The header brackets an IPv6 literal again, writes a name or IPv4 literal as-is, and
    /// carries the port only when the URL asked for one the scheme does not imply.
    #[test]
    fn host_header_brackets_ipv6_and_omits_an_implied_port() {
        let header = |url: &str| parse_ws_url(url).unwrap().host_header();

        assert_eq!(header("wss://feed.example.com/x"), "feed.example.com");
        assert_eq!(header("ws://feed.example.com/x"), "feed.example.com");
        assert_eq!(
            header("ws://feed.example.com:8080/x"),
            "feed.example.com:8080"
        );
        // A port written out that the scheme implies anyway is still left off.
        assert_eq!(header("wss://feed.example.com:443/x"), "feed.example.com");
        assert_eq!(header("wss://[2001:db8::1]/x"), "[2001:db8::1]");
        assert_eq!(header("wss://[2001:db8::1]:8443/x"), "[2001:db8::1]:8443");
    }

    #[test]
    fn parse_ws_url_rejects_other_schemes_and_a_missing_host() {
        assert!(parse_ws_url("http://host/x").is_err());
        assert!(parse_ws_url("wss://:443/x").is_err());
        assert!(parse_ws_url("ws://host:port/x").is_err());
    }

    #[test]
    fn parse_ws_url_rejects_control_chars_and_whitespace() {
        assert!(parse_ws_url("ws://host/path HTTP/1.1\r\nX-Injected: 1").is_err());
        assert!(parse_ws_url("ws://host/path\r\n").is_err());
        assert!(parse_ws_url("ws://ho st/path").is_err());
        assert!(parse_ws_url("wss://host/a b").is_err());
    }

    #[tokio::test]
    async fn take_frame_rejects_oversized_or_overflowing_lengths() {
        for raw_len in [u64::MAX, u64::MAX - 9, (MAX_MESSAGE_LEN as u64) + 1] {
            let mut frame = vec![0x81, 0x7f];
            frame.extend_from_slice(&raw_len.to_be_bytes());
            let mut source = WsSource::new(Box::new(tokio::io::empty()));
            source.buf = frame;
            assert!(matches!(source.take_frame(), Err(WsError::Protocol(_))));
        }
    }

    #[tokio::test]
    async fn handle_frame_rejects_oversized_fragmented_message() {
        let mut source = WsSource::new(Box::new(tokio::io::empty()));
        let half = MAX_MESSAGE_LEN / 2 + 1;
        source
            .handle_frame(Frame {
                fin: false,
                rsv1: false,
                opcode: OP_TEXT,
                payload: vec![b'a'; half],
            })
            .unwrap();
        let second = source.handle_frame(Frame {
            fin: true,
            rsv1: false,
            opcode: OP_CONTINUATION,
            payload: vec![b'b'; half],
        });
        assert!(matches!(second, Err(WsError::Protocol(_))));
    }
}
