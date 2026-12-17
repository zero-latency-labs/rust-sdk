//! The forced-request wire format.
//!
//! A forced request is submitted through the settlement contract on Ethereum instead of the
//! exchange's API, so a user can act even when the operator censors them. Only master keys sign
//! forced requests.
//!
//! A forced request does not choose its id freely. Instead the trailing 62 bits of the id must be
//! given by a hash of the rest of the payload and the key: see [`content_id`]. Additionally, the
//! timestamp of the id is the deadline for filing the request with the contract.
//!
//! # Wire Format
//!
//! The user signs `[ForcedHeader || RequestId || Body]` and files those bytes, with the auth after
//! them, with the settlement contract.
//!
//! ```text
//! |<-------------------- filed with the contract --------------------->|
//! |<--------------------- signed -------------------->|
//! +-------------------+-------------+-----------------+----------------+
//! |                   |           Request<T>          |                |
//! |   ForcedHeader    |  RequestId  | Request Payload |      Auth      |
//! |     (8 bytes)     | (16 bytes)  | (size_of::<T>)  | (size_of::<A>) |
//! |-------------------|-------------|-----------------|----------------|
//! | Kind (u8)         |             |                 |                |
//! | Version (u8)      |             |                 |                |
//! | ReqType (u16)     |             |                 |                |
//! | SigType (u8)      |             |                 |                |
//! | Padding (3 bytes) |             |                 |                |
//! +-------------------+-------------+-----------------+----------------+
//! ^                   ^             ^                 ^
//! 0                   8             24                24 + size_of::<T>
//! ```
//!
//! The header opens with [`FrameKind::Forced`]. `T` is a [`ForcedRequestBody`] and `A` is
//! [`Secp256k1Auth`] or [`PasskeyAuth`].

use std::mem::offset_of;

use primitives::{frame::FrameKind, invariant::Pad};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::{
    BodyLayout,
    master_key::{PasskeyAuth, Secp256k1Auth},
    requests::{
        AuthFor, CancelOrder, HEADER_SIZE, HeaderFor, HeaderLayout, MAX_AUTH_SIZE,
        MAX_CLIENT_REQUEST_BODY_SIZE, Payload, PlaceLimitOrder, RevokeSession, SignatureType,
        WithdrawCash,
    },
};
#[cfg(feature = "crypto")]
use {
    crate::{
        crypto::{Digest, Keccak256},
        extract_request_id,
        master_key::MasterPublicKey,
    },
    primitives::{
        id::{IdOrigin, RequestId},
        time::TimeStamp,
    },
    std::ops::Range,
};

/// Byte-0 tag of every forced frame, pinned to [`FrameKind::Forced`].
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub enum ForcedFrameKind {
    Forced = FrameKind::Forced as u8,
}

/// Format version of [`ForcedHeader`]. Single variant by design: a bump *replaces* it, so a
/// frame still spelling the old version fails to decode structurally (readers do no version
/// dispatch), and every site that names the variant stops compiling until it has been visited.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub enum ForcedHeaderVersion {
    V1 = 1,
}

/// The signature schemes a master key can use on a forced request.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub enum ForcedSignatureType {
    Secp256k1 = SignatureType::Secp256k1 as u8,
    Passkey = SignatureType::Passkey as u8,
}

/// The request types a user can force through the settlement contract. Each variant wraps
/// the request body of the same name.
///
/// Append new variants with fresh values, never renumber or reuse one. A retired variant
/// keeps its discriminant reserved as a tombstone so stale entries fail decode and are
/// dropped.
#[repr(u16)]
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    TryFromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    strum::AsRefStr,
    strum::EnumCount,
    strum::FromRepr,
    strum::IntoStaticStr,
    strum::VariantArray,
)]
#[strum(serialize_all = "snake_case")]
pub enum ForcedRequestType {
    WithdrawCash = 0,
    CancelOrder = 1,
    PlaceLimitOrder = 2,
    RevokeSession = 3,
}

/// The fixed-size header that prefixes a signed forced payload. Same 8-byte shape as the
/// client [`crate::Header`], under [`FrameKind::Forced`] and [`ForcedRequestType`]
/// numbering. The signer signs `[ForcedHeader || RequestId || Body]`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct ForcedHeader {
    pub kind: ForcedFrameKind,
    pub version: ForcedHeaderVersion,
    pub request_type: ForcedRequestType,
    pub signature_type: ForcedSignatureType,
    pub _pad: Pad<3>,
}

// The layout `ForcedHeaderVersion::V1` writes. Replacing the variant breaks the scrutinee, adding
// a second one without replacing makes the match non-exhaustive, and changing the layout under
// the arm fails its assert: all three are compile errors here.
const _: () = match ForcedHeaderVersion::V1 {
    ForcedHeaderVersion::V1 => {
        assert!(size_of::<ForcedHeader>() == HEADER_SIZE);
        assert!(offset_of!(ForcedHeader, kind) == 0);
        assert!(offset_of!(ForcedHeader, version) == 1);
        assert!(offset_of!(ForcedHeader, request_type) == 2);
        assert!(offset_of!(ForcedHeader, signature_type) == 4);
    }
};

impl HeaderLayout for ForcedHeader {
    type Signature = ForcedSignatureType;
}

impl ForcedHeader {
    #[inline]
    pub fn new(request_type: ForcedRequestType, signature_type: ForcedSignatureType) -> Self {
        Self {
            kind: ForcedFrameKind::Forced,
            version: ForcedHeaderVersion::V1,
            request_type,
            signature_type,
            _pad: Pad::ZERO,
        }
    }

    /// Extracts a reference to the `ForcedHeader` from the byte slice.
    ///
    /// This is a zero-copy operation.
    #[inline]
    pub fn extract(bytes: &[u8]) -> Result<&Self, &'static str> {
        let (header_ref, _) =
            Self::try_ref_from_prefix(bytes).map_err(|_| "Invalid forced header")?;
        Ok(header_ref)
    }

    /// Reads the `ForcedHeader` from the byte slice by value.
    ///
    /// This avoids potential alignment issues associated with `extract`.
    #[inline]
    pub fn read(bytes: &[u8]) -> Result<Self, &'static str> {
        let (header, _) = Self::try_read_from_prefix(bytes).map_err(|_| "Invalid forced header")?;
        Ok(header)
    }

    /// Extracts a reference to the `ForcedRequestType` from the byte slice.
    ///
    /// This is a zero-copy operation.
    #[inline]
    pub fn extract_request_type(bytes: &[u8]) -> Result<&ForcedRequestType, &'static str> {
        Ok(&Self::extract(bytes)?.request_type)
    }
}

/// The longest filing the settlement contract accepts, in bytes. Every forced request fits.
pub const MAX_FORCED_FILING_LEN: usize = 2048;
const _: () =
    assert!(HEADER_SIZE + MAX_CLIENT_REQUEST_BODY_SIZE + MAX_AUTH_SIZE <= MAX_FORCED_FILING_LEN);

/// A shared request body that can also be forced through the settlement contract.
pub trait ForcedRequestBody: BodyLayout {
    const FORCED_REQUEST_TYPE: ForcedRequestType;
}

macro_rules! impl_forced_request_body {
    ($ty:ident) => {
        impl ForcedRequestBody for $ty {
            const FORCED_REQUEST_TYPE: ForcedRequestType = ForcedRequestType::$ty;
        }
    };
}

impl_forced_request_body!(WithdrawCash);
impl_forced_request_body!(CancelOrder);
impl_forced_request_body!(PlaceLimitOrder);
impl_forced_request_body!(RevokeSession);

/// The unsigned forced payload: `[ForcedHeader || RequestId || Body]`, the exact byte
/// range a master key signs. The forced counterpart of the client [`crate::Payload`].
pub type ForcedPayload<T> = Payload<T, ForcedHeader>;

impl<T: ForcedRequestBody> HeaderFor<T> for ForcedHeader {
    #[inline]
    fn build(signature_type: ForcedSignatureType) -> ForcedHeader {
        ForcedHeader::new(T::FORCED_REQUEST_TYPE, signature_type)
    }
}

impl AuthFor<ForcedHeader> for Secp256k1Auth {}
impl AuthFor<ForcedHeader> for PasskeyAuth {}

/// Where a forced payload keeps the bits of its request id that its content fixes.
#[cfg(feature = "crypto")]
const CONTENT_BYTES: Range<usize> = HEADER_SIZE + 8..HEADER_SIZE + 16;

/// The request id the forced `payload` (`[ForcedHeader || RequestId || Body]`), signed by `signer`
/// carries.
///
/// It keeps the timestamp `payload`'s id states, takes [`IdOrigin::Forced`], and fills its 62
/// `rand_b` bits from the first eight bytes of the Keccak-256 of the header, the id's timestamp
/// and origin, the body, and the signer's public key.
///
/// Fails when `payload` is too short to hold an id, or its id is malformed.
#[cfg(feature = "crypto")]
pub fn content_id(payload: &[u8], signer: &MasterPublicKey) -> Result<RequestId, &'static str> {
    let stated = extract_request_id(payload)?;
    let hash: [u8; 32] = Keccak256::new()
        .chain_update(&payload[..CONTENT_BYTES.start])
        .chain_update(&payload[CONTENT_BYTES.end..])
        .chain_update(signer.0)
        .finalize()
        .into();
    let [e0, e1, e2, e3, e4, e5, e6, e7, ..] = hash;
    Ok(RequestId::from_parts(
        stated.timestamp(),
        IdOrigin::Forced,
        [e0, e1, e2, e3, e4, e5, e6, e7],
    ))
}

/// Whether the forced `payload`, `[ForcedHeader || RequestId || Body]` signed by `signer` carries
/// the correct [`content_id`].
#[cfg(feature = "crypto")]
pub fn verify_content_id(payload: &[u8], signer: &MasterPublicKey) -> bool {
    extract_request_id(payload).is_ok_and(|stated| content_id(payload, signer) == Ok(*stated))
}

#[cfg(feature = "crypto")]
impl<T: ForcedRequestBody> ForcedPayload<T> {
    /// Builds the forced payload for `body` with signature type `sig_type`, for `signer` to sign
    /// and anyone to file until `file_by`.
    pub fn with_content_id(
        file_by: TimeStamp,
        body: T,
        sig_type: ForcedSignatureType,
        signer: &MasterPublicKey,
    ) -> Self {
        let unbound = RequestId::from_parts(file_by, IdOrigin::Forced, [0; 8]);
        let mut payload = Self::new(unbound, body, sig_type);
        payload.request.request_id = content_id(&payload.encode(), signer)
            .expect("an encoded payload holds a well-formed id");
        payload
    }
}

#[cfg(all(test, feature = "crypto"))]
mod tests {
    use primitives::ethereum::EthereumAddress;
    use primitives::id::pid;
    use primitives::invariant::Pad;
    use primitives::market::PERP_MARKETS;
    use primitives::nonzero::PositiveCentiCents;
    use primitives::time::Duration;

    use super::*;

    const AT: TimeStamp = TimeStamp::from_millis(0x0123_4567_89ab);
    const SIGNER: MasterPublicKey = MasterPublicKey([0x02; 33]);

    fn withdrawal(size: i64) -> WithdrawCash {
        WithdrawCash {
            portfolio_id: pid(7, 0, 0),
            size: PositiveCentiCents::new_panicking(size),
            recipient: EthereumAddress::new([0x20; 20]),
            _pad: Pad::ZERO,
        }
    }

    fn payload(at: TimeStamp, size: i64) -> ForcedPayload<WithdrawCash> {
        ForcedPayload::with_content_id(
            at,
            withdrawal(size),
            ForcedSignatureType::Secp256k1,
            &SIGNER,
        )
    }

    /// The derivation every signer and verifier must reproduce, byte for byte.
    #[test]
    fn the_content_id_of_a_forced_withdrawal_is_pinned() {
        let payload = payload(AT, 5);
        assert_eq!(
            payload.request.request_id.to_string(),
            "01234567-89ab-7003-8755-ec0baa740e10"
        );
    }

    #[test]
    fn a_built_payload_carries_its_content_id() {
        let payload = payload(AT, 5);
        let id = payload.request.request_id;
        assert_eq!(id.timestamp(), AT);
        assert_eq!(id.origin(), Some(IdOrigin::Forced));
        assert!(verify_content_id(&payload.encode(), &SIGNER));
        assert_eq!(content_id(&payload.encode(), &SIGNER), Ok(id));
    }

    /// The hash covers the signer, so nobody else can sign a payload under the id its signer gave
    /// it.
    #[test]
    fn the_same_payload_has_another_id_under_another_signer() {
        let payload = payload(AT, 5);
        let other = MasterPublicKey([0x03; 33]);

        assert!(!verify_content_id(&payload.encode(), &other));
        let theirs = content_id(&payload.encode(), &other).unwrap();
        assert_eq!(theirs.timestamp(), AT);
        assert_ne!(theirs, payload.request.request_id);
    }

    /// The hash covers the header, the id's timestamp and the body, as well as the signer.
    #[test]
    fn a_change_to_the_request_changes_its_id() {
        let id = payload(AT, 5).request.request_id;
        let later = payload(AT + Duration::from_millis(1), 5);
        let larger = payload(AT, 6);
        let passkey = ForcedPayload::with_content_id(
            AT,
            withdrawal(5),
            ForcedSignatureType::Passkey,
            &SIGNER,
        );
        let cancel = ForcedPayload::with_content_id(
            AT,
            CancelOrder {
                portfolio_id: pid(7, 0, 0),
                target_request_id: RequestId::from_int(1),
                market: PERP_MARKETS.btc,
                _pad: Pad::ZERO,
            },
            ForcedSignatureType::Secp256k1,
            &SIGNER,
        );

        let entropy = |id: RequestId| id.bytes()[8..].to_vec();
        assert_ne!(entropy(later.request.request_id), entropy(id));
        for other in [
            larger.request.request_id,
            passkey.request.request_id,
            cancel.request.request_id,
        ] {
            assert_eq!(other.timestamp(), AT);
            assert_ne!(other, id);
        }
    }

    /// An id that states another request's content, another origin or a stock UUIDv7 is not the
    /// payload's own, and neither is one over bytes changed after it was built.
    #[test]
    fn a_payload_with_any_other_id_does_not_carry_its_content_id() {
        let built = payload(AT, 5);
        let with_id = |request_id| {
            ForcedPayload::new(request_id, withdrawal(5), ForcedSignatureType::Secp256k1).encode()
        };

        let entropy: [u8; 8] = built.request.request_id.bytes()[8..].try_into().unwrap();
        for foreign in [
            payload(AT, 6).request.request_id,
            RequestId::from_parts(AT, IdOrigin::Client, entropy),
            RequestId::from_parts(AT, IdOrigin::Forced, [0; 8]),
            RequestId::from_u128_panicking(0x0123_4567_89ab_7def_9032_5476_98ba_dcfe),
        ] {
            assert!(!verify_content_id(&with_id(foreign), &SIGNER));
        }

        let mut tampered = built.encode();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(!verify_content_id(&tampered, &SIGNER));

        // Trailing bytes, such as a frame's auth block, are not part of the payload.
        let mut framed = built.encode();
        framed.push(0);
        assert!(!verify_content_id(&framed, &SIGNER));
    }

    #[test]
    fn a_payload_too_short_for_an_id_has_no_content_id() {
        let bytes = payload(AT, 5).encode();
        assert!(content_id(&bytes[..CONTENT_BYTES.end - 1], &SIGNER).is_err());
        assert!(!verify_content_id(&bytes[..CONTENT_BYTES.end - 1], &SIGNER));
    }
}
