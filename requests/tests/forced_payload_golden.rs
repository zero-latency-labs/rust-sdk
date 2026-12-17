//! Golden bytes for the forced payload `[ForcedHeader || RequestId || Body]`.
//!
//! This is the contract anchor for everything that signs or verifies the forced wire
//! format: the frontend signer, the settlement contract intake, and the exchange all reproduce
//! exactly these bytes. Any layout, discriminant, or field-order change
//! fails here first and must be treated as a protocol break, not a refactor.

use primitives::ethereum::EthereumAddress;
use primitives::id::{AccountId, PortfolioId, PortfolioIndex, RequestId, SubaccountIndex};
use primitives::invariant::Pad;
use primitives::nonzero::PositiveCentiCents;
#[cfg(feature = "crypto")]
use requests::forced::content_id;
use requests::forced::{ForcedPayload, ForcedRequestType, ForcedSignatureType};
#[cfg(feature = "crypto")]
use requests::master_key::MasterPublicKey;
use requests::{HEADER_SIZE, WithdrawCash};

#[test]
fn forced_withdraw_cash_payload_bytes_are_pinned() {
    let body = WithdrawCash {
        portfolio_id: PortfolioId::new(
            AccountId::new(0x0102_0304_0506_0708),
            SubaccountIndex::new(0x0a0b_0c0d),
            PortfolioIndex::new(0x1a1b_1c1d),
        ),
        size: PositiveCentiCents::new_panicking(0x1122_3344_5566_7788),
        recipient: EthereumAddress::new([
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, //
            0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33,
        ]),
        _pad: Pad::ZERO,
    };
    // The payload's content id: the forced origin after the version, then the first eight bytes
    // of the Keccak-256 of these bytes without the id's last eight, followed by the signer's
    // public key, under the UUID variant.
    let request_id = RequestId::from_u128_panicking(0x0123_4567_89ab_7003_9163_980b_982a_b6d8);
    let payload = ForcedPayload::new(request_id, body, ForcedSignatureType::Secp256k1);
    let bytes = payload.encode();
    // The compressed public key of the signer: a parity byte, then 32 bytes.
    #[cfg(feature = "crypto")]
    #[rustfmt::skip]
    let signer = MasterPublicKey([
        0x02,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    ]);

    #[rustfmt::skip]
    let expected: [u8; 72] = [
        // ForcedHeader: frame kind 3 (forced), version 1, forced request type 0
        // (WithdrawCash), signature type 1 (Secp256k1), pad.
        0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        // RequestId (uuid byte order).
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x70, 0x03,
        0x91, 0x63, 0x98, 0x0b, 0x98, 0x2a, 0xb6, 0xd8,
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

    assert_eq!(HEADER_SIZE, 8);
    assert_eq!(ForcedRequestType::WithdrawCash as u16, 0);
    assert_eq!(bytes.len(), expected.len());
    assert_eq!(bytes, expected, "forced signed-payload bytes moved");
    #[cfg(feature = "crypto")]
    assert_eq!(
        content_id(&bytes, &signer),
        Ok(request_id),
        "the forced request id derivation moved",
    );

    // Decoding must work from an unaligned slice.
    let mut shifted = vec![0u8; bytes.len() + 8];
    let offset = shifted.as_ptr().align_offset(8) + 1;
    shifted[offset..offset + bytes.len()].copy_from_slice(&bytes);
    let decoded =
        ForcedPayload::<WithdrawCash>::decode(&shifted[offset..offset + bytes.len()]).unwrap();
    assert_eq!(decoded.encode(), bytes);
}
