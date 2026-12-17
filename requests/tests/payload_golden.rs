//! Golden bytes for the canonical signed payload `[Header || RequestId || Body]`.
//!
//! This is the contract anchor for everything that signs or verifies the client wire format:
//! the SDK, the frontend signer, and the exchange all reproduce exactly these bytes. Any layout,
//! discriminant, or field-order change fails here first and must be treated as a protocol break,
//! not a refactor.

use primitives::ethereum::EthereumAddress;
use primitives::id::{AccountId, PortfolioId, PortfolioIndex, RequestId, SubaccountIndex, pid};
use primitives::invariant::Pad;
use primitives::market::PERP_MARKETS;
use primitives::nonzero::{NonZeroShares, NonZeroSignedQuantity, PositiveCentiCents};
use primitives::price_and_positions::{PriceOfAtom, SignedQuantityOfAtoms};
use primitives::slippage::SlippageDeciBps;
use primitives::vault::Shares;
use requests::session_key::Ed25519Auth;
use requests::{
    DepositToVault, HEADER_SIZE, OrderFlags, Payload, PlaceLimitOrder, PositionTransfer,
    RequestBody, RequestType, SignatureType, SignedPayload, WithdrawCash, WithdrawFromVault,
};

const TEST_RID: RequestId =
    RequestId::from_u128_panicking(0x0123_4567_89ab_7def_9032_5476_98ba_dcfe);

const TEST_PID: PortfolioId = pid(0x0102_0304_0506_0708, 0x0a0b_0c0d, 0x1a1b_1c1d);

/// Asserts that `payload`, framed with placeholder auth bytes, decodes back to the same bytes from
/// an unaligned slice.
fn assert_signed_frame_decodes_unaligned<T: RequestBody>(payload: Payload<T>) {
    let signed = SignedPayload {
        payload,
        auth: Ed25519Auth {
            public_key: [0x40; 32],
            signature: [0x41; 64],
        },
    };
    let signed_bytes = signed.encode();
    let mut shifted = vec![0u8; signed_bytes.len() + 8];
    let offset = shifted.as_ptr().align_offset(8) + 1;
    shifted[offset..offset + signed_bytes.len()].copy_from_slice(&signed_bytes);
    let decoded =
        SignedPayload::<T, Ed25519Auth>::decode(&shifted[offset..offset + signed_bytes.len()])
            .unwrap();
    assert_eq!(decoded.encode(), signed_bytes);
}

#[test]
fn place_limit_order_payload_bytes_are_pinned() {
    let body = PlaceLimitOrder {
        portfolio_id: TEST_PID,
        price: PriceOfAtom::new_const(0x1122_3344_5566_7788),
        quantity: SignedQuantityOfAtoms::new(-2),
        flags: OrderFlags::GTC.set_po(true),
        market: PERP_MARKETS.btc,
        _pad: Pad::ZERO,
    };
    let payload = Payload::<_>::new(TEST_RID, body, SignatureType::Ed25519);
    let bytes = payload.encode();

    #[rustfmt::skip]
    let expected: [u8; 72] = [
        // Header: frame kind 1 (client), version 2, request type 0 (PlaceLimitOrder),
        // signature type 0 (Ed25519), pad.
        0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // RequestId (uuid byte order).
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x7d, 0xef,
        0x90, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        // portfolio_id: account id (u64 le), subaccount index (u32 le), portfolio index (u32 le).
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x0d, 0x0c, 0x0b, 0x0a,
        0x1d, 0x1c, 0x1b, 0x1a,
        // price (u64 le).
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        // quantity (i64 le, -2).
        0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        // flags: time (u32 le, zero for GTC), then the mask (u16 le: tif GTC (0) in bits 0-3,
        // post-only (1) in bits 8-9), then pad.
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        // market (u16 le, BTC-PERP = 2), body pad.
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_eq!(HEADER_SIZE, 8);
    assert_eq!(RequestType::PlaceLimitOrder as u16, 0);
    assert_eq!(bytes.len(), expected.len());
    assert_eq!(bytes, expected, "canonical signed-payload bytes moved");

    // Decoding must work from an unaligned slice.
    let mut shifted = vec![0u8; bytes.len() + 8];
    let offset = shifted.as_ptr().align_offset(8) + 1;
    shifted[offset..offset + bytes.len()].copy_from_slice(&bytes);
    let decoded =
        Payload::<PlaceLimitOrder>::decode(&shifted[offset..offset + bytes.len()]).unwrap();
    assert_eq!(decoded.encode(), bytes);
}

#[test]
fn withdraw_cash_payload_bytes_are_pinned() {
    let body = WithdrawCash {
        portfolio_id: TEST_PID,
        size: PositiveCentiCents::new_panicking(0x1122_3344_5566_7788),
        recipient: EthereumAddress::new([
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, //
            0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33,
        ]),
        _pad: Pad::ZERO,
    };
    let payload = Payload::<_>::new(TEST_RID, body, SignatureType::Ed25519);
    let bytes = payload.encode();

    #[rustfmt::skip]
    let expected: [u8; 72] = [
        // Header: frame kind 1 (client), version 2, request type 7 (WithdrawCash),
        // signature type 0 (Ed25519), pad.
        0x01, 0x02, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        // RequestId (uuid byte order).
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x7d, 0xef,
        0x90, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        // portfolio_id: account id (u64 le), subaccount index (u32 le), portfolio index (u32 le).
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x0d, 0x0c, 0x0b, 0x0a,
        0x1d, 0x1c, 0x1b, 0x1a,
        // size (i64 le).
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        // recipient (20 raw bytes), body pad.
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
        0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33,
        0x00, 0x00, 0x00, 0x00,
    ];

    assert_eq!(RequestType::WithdrawCash as u16, 7);
    assert_eq!(bytes.len(), expected.len());
    assert_eq!(bytes, expected, "canonical signed-payload bytes moved");
    assert_signed_frame_decodes_unaligned(payload);
}

#[test]
fn deposit_to_vault_payload_bytes_are_pinned() {
    let body = DepositToVault {
        portfolio_id: TEST_PID,
        shares: NonZeroShares::new(Shares::new_const(0x1122_3344_5566_7788)).unwrap(),
    };
    let payload = Payload::<_>::new(TEST_RID, body, SignatureType::Ed25519);
    let bytes = payload.encode();

    #[rustfmt::skip]
    let expected: [u8; 48] = [
        // Header: frame kind 1 (client), version 2, request type 37 (DepositToVault),
        // signature type 0 (Ed25519), pad.
        0x01, 0x02, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00,
        // RequestId (uuid byte order).
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x7d, 0xef,
        0x90, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        // portfolio_id: account id (u64 le), subaccount index (u32 le), portfolio index (u32 le).
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x0d, 0x0c, 0x0b, 0x0a,
        0x1d, 0x1c, 0x1b, 0x1a,
        // shares (u64 le).
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
    ];

    assert_eq!(RequestType::DepositToVault as u16, 37);
    assert_eq!(bytes.len(), expected.len());
    assert_eq!(bytes, expected, "canonical signed-payload bytes moved");
    assert_signed_frame_decodes_unaligned(payload);
}

#[test]
fn withdraw_from_vault_payload_bytes_are_pinned() {
    let body = WithdrawFromVault {
        portfolio_id: TEST_PID,
        shares: NonZeroShares::new(Shares::new_const(0x3132_3334_3536_3738)).unwrap(),
        max_slippage_deci_bps: SlippageDeciBps(0x4142),
        _pad: Pad::ZERO,
    };
    let payload = Payload::<_>::new(TEST_RID, body, SignatureType::Ed25519);
    let bytes = payload.encode();

    #[rustfmt::skip]
    let expected: [u8; 56] = [
        // Header: frame kind 1 (client), version 2, request type 38 (WithdrawFromVault),
        // signature type 0 (Ed25519), pad.
        0x01, 0x02, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00,
        // RequestId (uuid byte order).
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x7d, 0xef,
        0x90, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        // portfolio_id: account id (u64 le), subaccount index (u32 le), portfolio index (u32 le).
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x0d, 0x0c, 0x0b, 0x0a,
        0x1d, 0x1c, 0x1b, 0x1a,
        // shares (u64 le).
        0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31,
        // max_slippage_deci_bps (u16 le), body pad.
        0x42, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_eq!(RequestType::WithdrawFromVault as u16, 38);
    assert_eq!(bytes.len(), expected.len());
    assert_eq!(bytes, expected, "canonical signed-payload bytes moved");
    assert_signed_frame_decodes_unaligned(payload);
}

/// A pinned position transfer: long 2 atoms of BTC, `equity_neutral`, not `reduce_only`.
fn position_transfer_payload() -> Payload<PositionTransfer> {
    let account = AccountId::new(0x0102_0304_0506_0708);
    let body = PositionTransfer::new(
        PortfolioId::new(
            account,
            SubaccountIndex::new(0x0a0b_0c0d),
            PortfolioIndex::new(0x1a1b_1c1d),
        ),
        PortfolioId::new(
            account,
            SubaccountIndex::new(0x2a2b_2c2d),
            PortfolioIndex::new(0x3a3b_3c3d),
        ),
        PERP_MARKETS.btc,
        NonZeroSignedQuantity::new_panicking(SignedQuantityOfAtoms::new(2)),
        false,
        true,
    );
    Payload::<_>::new(TEST_RID, body, SignatureType::Ed25519)
}

#[test]
fn position_transfer_payload_bytes_are_pinned() {
    let bytes = position_transfer_payload().encode();

    #[rustfmt::skip]
    let expected: [u8; 64] = [
        // Header: frame kind 1 (client), version 2, request type 36 (PositionTransfer),
        // signature type 0 (Ed25519), pad.
        0x01, 0x02, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00,
        // RequestId (uuid byte order).
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x7d, 0xef,
        0x90, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        // account id (u64 le).
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        // from subaccount index, from portfolio index (u32 le).
        0x0d, 0x0c, 0x0b, 0x0a,
        0x1d, 0x1c, 0x1b, 0x1a,
        // to subaccount index, to portfolio index (u32 le).
        0x2d, 0x2c, 0x2b, 0x2a,
        0x3d, 0x3c, 0x3b, 0x3a,
        // size (i64 le, 2).
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // market (u16 le, BTC-PERP = 2), reduce_only, equity_neutral, body pad.
        0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_eq!(RequestType::PositionTransfer as u16, 36);
    assert_eq!(bytes, expected, "canonical signed-payload bytes moved");
    assert_eq!(
        Payload::<PositionTransfer>::decode(&bytes)
            .unwrap()
            .encode(),
        bytes
    );
}

#[test]
fn position_transfer_decode_rejects_what_the_engine_must_never_see() {
    const SIZE: usize = 48;
    const MARKET: usize = 56;
    const REDUCE_ONLY: usize = 58;
    const EQUITY_NEUTRAL: usize = 59;
    const PAD: usize = 60;

    let bytes = position_transfer_payload().encode();
    let decode_with = |patch: &[(usize, u8)]| {
        let mut bytes = bytes.clone();
        for &(offset, byte) in patch {
            bytes[offset] = byte;
        }
        Payload::<PositionTransfer>::decode(&bytes)
    };

    assert!(decode_with(&[]).is_ok());
    assert!(
        decode_with(&[(SIZE, 0)]).is_err(),
        "a zero size has no side"
    );
    assert!(
        decode_with(&[(SIZE, 0), (SIZE + 7, 0x80)]).is_err(),
        "the magnitude of i64::MIN does not fit in an i64"
    );
    assert!(
        decode_with(&[(MARKET, 0xff), (MARKET + 1, 0xff)]).is_err(),
        "not a market"
    );
    assert!(
        decode_with(&[(MARKET, 0)]).is_err(),
        "no perp market has id 0"
    );
    assert!(decode_with(&[(REDUCE_ONLY, 2)]).is_err(), "not a bool");
    assert!(decode_with(&[(EQUITY_NEUTRAL, 2)]).is_err(), "not a bool");
    assert!(decode_with(&[(PAD, 1)]).is_err(), "the pad must be zero");
}
