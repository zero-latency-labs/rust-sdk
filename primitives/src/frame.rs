use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

/// The first byte of every wire frame: which framing (and so which header layout) follows.
///
/// Each header type validates its own kind at decode through a single-variant field type
/// pinned to these values, and versions itself independently in the byte after. Kinds are
/// append-only: never renumber or reuse a value.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub enum FrameKind {
    /// A client-signed request frame.
    Client = 1,
    /// An exchange-internal request frame; not part of the public protocol.
    Internal = 2,
    /// A forced request, submitted through the settlement contract.
    Forced = 3,
}

impl FrameKind {
    /// The kind claimed by `frame`'s first byte, or `None` when the byte is missing or not a
    /// known kind. A peek only: each header type still validates its own kind at decode.
    pub fn peek(frame: &[u8]) -> Option<Self> {
        Self::try_read_from_prefix(frame).ok().map(|(kind, _)| kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peek_reports_the_kind_the_first_byte_claims() {
        assert_eq!(FrameKind::peek(&[1, 9, 9]), Some(FrameKind::Client));
        assert_eq!(FrameKind::peek(&[2]), Some(FrameKind::Internal));
        assert_eq!(FrameKind::peek(&[3, 0]), Some(FrameKind::Forced));
        assert_eq!(FrameKind::peek(&[0, 1]), None);
        assert_eq!(FrameKind::peek(&[]), None);
    }
}
