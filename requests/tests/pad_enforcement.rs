//! Padding bytes in the request wire format must be zero.
//!
//! Every `_pad` field is typed [`Pad<N>`](primitives::invariant::Pad), whose only valid bit
//! pattern is all-zero, so a request carrying anything else in its padding is rejected at
//! decode. This keeps the padding bytes reclaimable: a future field whose zero value means
//! "old behaviour" can move into them without a new request type.

use primitives::id::{AccountId, PortfolioId, PortfolioIndex, RequestId, SubaccountIndex};
use primitives::invariant::Pad;
use primitives::market::PERP_MARKETS;
use primitives::price_and_positions::{PriceOfAtom, SignedQuantityOfAtoms};
use requests::{HEADER_SIZE, Header, OrderFlags, Payload, PlaceLimitOrder, SignatureType};

/// Offsets of the header's padding bytes in the encoded `Payload<PlaceLimitOrder>`, per the
/// layout pinned in `payload_golden.rs`.
const HEADER_PAD_OFFSETS: [usize; 3] = [5, 6, 7];

/// Offsets of the body's padding bytes: the `OrderFlags` pad (bytes 62..64) and the body's
/// trailing pad (bytes 66..72).
const BODY_PAD_OFFSETS: [usize; 8] = [62, 63, 66, 67, 68, 69, 70, 71];

fn encoded_payload() -> Vec<u8> {
    let body = PlaceLimitOrder {
        portfolio_id: PortfolioId::new(
            AccountId::new(1),
            SubaccountIndex::new(2),
            PortfolioIndex::new(3),
        ),
        price: PriceOfAtom::new_const(4),
        quantity: SignedQuantityOfAtoms::new(-2),
        flags: OrderFlags::GTC,
        market: PERP_MARKETS.btc,
        _pad: Pad::ZERO,
    };
    Payload::<_>::new(RequestId::from_int(0x42), body, SignatureType::Ed25519).encode()
}

#[test]
fn zero_padding_decodes() {
    let bytes = encoded_payload();
    Payload::<PlaceLimitOrder>::decode(&bytes).expect("all-zero padding must decode");
    Payload::<PlaceLimitOrder>::extract_request(&bytes).expect("all-zero padding must extract");
}

#[test]
fn non_zero_body_padding_is_rejected() {
    for offset in BODY_PAD_OFFSETS {
        let mut bytes = encoded_payload();
        bytes[offset] = 1;
        assert!(
            Payload::<PlaceLimitOrder>::decode(&bytes).is_err(),
            "non-zero padding at byte {offset} must fail decode"
        );
        assert!(
            Payload::<PlaceLimitOrder>::extract_request(&bytes).is_err(),
            "non-zero padding at byte {offset} must fail extract"
        );
    }
}

#[test]
fn non_zero_header_padding_is_rejected() {
    // `extract_request` skips the header by construction; the header is validated by
    // `Payload::decode` and, on the API's routing path, by `Header::read`.
    for offset in HEADER_PAD_OFFSETS {
        let mut bytes = encoded_payload();
        bytes[offset] = 1;
        assert!(
            Payload::<PlaceLimitOrder>::decode(&bytes).is_err(),
            "non-zero header padding at byte {offset} must fail decode"
        );
        assert!(
            Header::read(&bytes[..HEADER_SIZE]).is_err(),
            "non-zero header padding at byte {offset} must fail Header::read"
        );
    }
}

#[test]
fn non_pad_bytes_are_not_confused_for_padding() {
    // Sanity-check the offsets above: corrupting a value byte (the quantity) still decodes
    // correctly, only the padding bytes must be zero.
    let mut bytes = encoded_payload();
    bytes[49] = 0x7f; // mid-byte of the quantity (i64 le at 48..56)
    Payload::<PlaceLimitOrder>::decode(&bytes).expect("value bytes are unconstrained");
}
