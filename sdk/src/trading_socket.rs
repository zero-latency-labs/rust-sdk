//! WebSocket order entry.
//!
//! The socket accepts a low-latency subset of the signed trading requests:
//! limit placement, replacement, reduction, cancellation, cash withdrawal,
//! and portfolio creation. Market orders, conditionals, deposits, and
//! transfers are REST-only.
//!
//! Every ack echoes the `request_id` you signed, and error frames carry it
//! whenever the server could read it from the frame, so replies can be
//! matched to requests without relying on send order.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use futures::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use requests::{
    Base64SignedPayload, CancelAll, CancelOrder, CreatePortfolio, OrderReduction, OrderReplacement,
    Payload, PlaceLimitOrder, RequestBody, ScheduleCancelAll, SignatureType, WithdrawCash,
};

use crate::error::{Result, SdkError};
use crate::keys::SessionKey;
use crate::types::{RequestAck, RequestId};

/// A reply frame from the server: an ack for a dispatched request, or a
/// transport-level error (`{"status":"error","reason",...}`).
#[derive(Debug)]
pub enum WsReply {
    Ack(RequestAck),
    Error {
        reason: String,
        /// HTTP-equivalent status code, when the server attached one.
        code: Option<u16>,
        /// Stable machine-readable code (e.g. `cancels_only`), when the server attached one:
        /// the same one a REST error carries as its problem `code`.
        error_code: Option<String>,
        /// The signed request id, when the server could read it from the frame.
        request_id: Option<RequestId>,
    },
}

/// A connected order-entry socket.
///
/// # Examples
///
/// ```no_run
/// use rust_decimal::Decimal;
/// use sdk::{PERP_MARKETS, LimitOrder, OrderSide, RequestId, TradingSocket, WsReply};
///
/// # async fn run(session: sdk::SessionKey, portfolio: sdk::PortfolioId) -> sdk::Result<()> {
/// let mut socket =
///     TradingSocket::connect("ws://localhost:8000/ws", session, "<your API key>").await?;
///
/// let order = LimitOrder::new(
///     PERP_MARKETS.btc,
///     OrderSide::Buy,
///     Decimal::new(65_000, 0),
///     Decimal::new(25, 2),
/// )
/// .build(portfolio)?;
/// socket.place_limit_order(RequestId::now(), order).await?;
///
/// if let Some(WsReply::Ack(ack)) = socket.next_reply().await? {
///     println!("accepted at {:?}", ack.processed_at);
/// }
/// # Ok(())
/// # }
/// ```
pub struct TradingSocket {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    session_key: SessionKey,
}

impl TradingSocket {
    /// Connects to `url` (e.g. `ws://localhost:8000/ws`). The API key
    /// authenticates the connection and is bound to it at the handshake.
    pub async fn connect(url: &str, session_key: SessionKey, api_key: &str) -> Result<Self> {
        let mut request = url
            .into_client_request()
            .map_err(|e| SdkError::Config(e.to_string()))?;
        request.headers_mut().insert(
            "X-API-KEY",
            HeaderValue::from_str(api_key)
                .map_err(|e| SdkError::Config(format!("invalid API key header: {e}")))?,
        );
        let (stream, _) = connect_async(request).await?;
        Ok(Self {
            stream,
            session_key,
        })
    }

    pub async fn place_limit_order(
        &mut self,
        request_id: RequestId,
        order: PlaceLimitOrder,
    ) -> Result<()> {
        self.send_signed(request_id, order).await
    }

    pub async fn replace_order(
        &mut self,
        request_id: RequestId,
        replacement: OrderReplacement,
    ) -> Result<()> {
        self.send_signed(request_id, replacement).await
    }

    pub async fn reduce_order(
        &mut self,
        request_id: RequestId,
        reduction: OrderReduction,
    ) -> Result<()> {
        self.send_signed(request_id, reduction).await
    }

    pub async fn cancel_order(&mut self, request_id: RequestId, cancel: CancelOrder) -> Result<()> {
        self.send_signed(request_id, cancel).await
    }

    pub async fn cancel_all(&mut self, request_id: RequestId, cancel: CancelAll) -> Result<()> {
        self.send_signed(request_id, cancel).await
    }

    /// Arms, refreshes, or disarms the portfolio's dead-man's-switch
    /// (`ttl_seconds` = `u32::MAX` disarms).
    pub async fn schedule_cancel_all(
        &mut self,
        request_id: RequestId,
        schedule: ScheduleCancelAll,
    ) -> Result<()> {
        self.send_signed(request_id, schedule).await
    }

    pub async fn withdraw_cash(
        &mut self,
        request_id: RequestId,
        withdrawal: WithdrawCash,
    ) -> Result<()> {
        self.send_signed(request_id, withdrawal).await
    }

    /// Withdraws `amount` USDC from `portfolio_id` to the `recipient` Ethereum address.
    /// The recipient is part of the signed payload.
    pub async fn withdraw_usdc(
        &mut self,
        request_id: RequestId,
        portfolio_id: crate::types::PortfolioId,
        amount: rust_decimal::Decimal,
        recipient: [u8; 20],
    ) -> Result<()> {
        let withdrawal = WithdrawCash {
            portfolio_id,
            size: crate::conversions::positive_cash_to_centi_cents(amount)?,
            recipient: recipient.into(),
            _pad: primitives::invariant::Pad::ZERO,
        };
        self.withdraw_cash(request_id, withdrawal).await
    }

    pub async fn create_portfolio(
        &mut self,
        request_id: RequestId,
        create: CreatePortfolio,
    ) -> Result<()> {
        self.send_signed(request_id, create).await
    }

    /// Signs and sends one request frame without waiting for the reply.
    async fn send_signed<T: RequestBody>(&mut self, request_id: RequestId, body: T) -> Result<()> {
        let payload: Payload<T> = Payload::new(request_id, body, SignatureType::Ed25519);
        let payload = payload.encode();
        let signature = self.session_key.sign(&payload);
        let envelope = Base64SignedPayload {
            payload: BASE64.encode(&payload),
            signature: BASE64.encode(signature),
            public_key: BASE64.encode(self.session_key.public_key()),
        };
        let text = serde_json::to_string(&envelope)?;
        self.stream.send(Message::Text(text.into())).await?;
        Ok(())
    }

    /// The next reply frame, or `None` when the server closes the socket.
    pub async fn next_reply(&mut self) -> Result<Option<WsReply>> {
        while let Some(frame) = self.stream.next().await {
            match frame? {
                Message::Text(text) => return Ok(Some(parse_reply(&text)?)),
                Message::Close(_) => return Ok(None),
                // The stack answers pings itself; skip everything else.
                _ => continue,
            }
        }
        Ok(None)
    }
}

fn parse_reply(text: &str) -> Result<WsReply> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    if value.get("status").and_then(|s| s.as_str()) == Some("error") {
        return Ok(WsReply::Error {
            reason: value
                .get("reason")
                .and_then(|r| r.as_str())
                .unwrap_or_default()
                .to_string(),
            code: value.get("code").and_then(|c| c.as_u64()).map(|c| c as u16),
            error_code: value
                .get("error_code")
                .and_then(|c| c.as_str())
                .map(str::to_string),
            request_id: value
                .get("request_id")
                .and_then(|id| serde_json::from_value(id.clone()).ok()),
        });
    }
    Ok(WsReply::Ack(serde_json::from_value(value)?))
}
