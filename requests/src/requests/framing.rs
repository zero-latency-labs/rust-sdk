use std::mem::offset_of;

use primitives::{
    frame::FrameKind,
    id::{AccountId, RequestId},
    invariant::{Invariant, Pad, checked_ref},
};
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, EnumCount, FromRepr, IntoStaticStr, VariantArray};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes};

#[cfg(feature = "crypto")]
use ed25519_dalek::Signer;
#[cfg(any(test, feature = "uuid-v7"))]
use primitives::id::IdOrigin;

use crate::master_key::{PasskeyAuth, Secp256k1Auth};
use crate::responses::{Ack, Status};
use crate::session_key::Ed25519Auth;

/// Represents a fully signed request, including the header, the request body, the public key, and
/// the signature.
///
/// This struct serves two purposes:
/// 1. **Data Container**: It holds the `Header`, `Request`, `PublicKey`, and `Signature` by value.
/// 2. **Zero-Copy Parser**: It provides static methods to extract references to these components
///    directly from a byte slice without allocation.
///
/// # Wire Format
///
/// The signed payload (`[Header || Body || Auth]`) is what the client constructs and signs.
/// Any transport framing the exchange wraps around this payload sits outside the signed
/// bytes. This struct describes only the signed portion:
///
/// ```text
/// +-------------------+---------------+--------------------+---------------------+
/// |                   |           Request<T>               |                     |
/// |      Header       |   RequestId   |  Request Payload   |       Auth          |
/// |     (8 bytes)     |   (16 bytes)  |  (variable size)   |   (variable size)   |
/// |-------------------|---------------|--------------------|---------------------|
/// | Kind (u8)         |               |                    |                     |
/// | Version (u8)      |               | <--size_of::<T>--> | <- size_of::<A> --> |
/// | ReqType (u16)     |               |                    |                     |
/// | SigType (u8)      |               |                    |                     |
/// | Padding (3 bytes) |               |                    |                     |
/// +-------------------+---------------+--------------------+---------------------+
/// ^                   ^               |                    ^
/// |                   |               |                    |
/// Offset 0            Offset 8        Offset 24            Offset 24 + size_of::<T>
/// ```
///
/// # Zero-Copy Extraction
///
/// You can inspect parts of the request without parsing the whole structure:
///
/// * `Header::extract`: Returns `&Header` (see `Header` struct)
/// * `extract_request_id`: Returns &RequestId
/// * `extract_request`: Returns `&Request<T>`
/// * `extract_auth`: Returns `&A`
///
/// These methods perform bounds checks and return references into the original byte slice.
///
/// # Alignment Requirements
///
/// For zero-copy extraction to work, the body type `T` must have an alignment of **8 bytes or
/// less**. The `Header` is 8 bytes, so `Request<T>` starts at offset 8.
///
/// `A` (Auth) alignment must also be compatible with `offset = 8 + size_of::<Request<T>>`.
/// Ideally `size_of::<Request<T>>` is a multiple of `align_of::<A>`. A simple rule is to align
/// everything to 8 bytes.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, KnownLayout, Immutable)]
pub struct SignedPayload<T, A = Ed25519Auth, H = Header> {
    pub payload: Payload<T, H>,
    pub auth: A,
}

pub trait AuthLayout: TryFromBytes + IntoBytes + KnownLayout + Immutable + Copy {}
impl<T> AuthLayout for T where T: TryFromBytes + IntoBytes + KnownLayout + Immutable + Copy {}

/// A fixed-size frame header that can prefix a [`Payload`].
///
/// The following invariant must always hold: The header is exactly [`HEADER_SIZE`] bytes and
/// `[H || Request<T>]` places the request at offset `size_of::<H>()`.
pub trait HeaderLayout: TryFromBytes + IntoBytes + KnownLayout + Immutable + Copy {
    /// The signature-type token this family's frames admit.
    type Signature;
}

impl HeaderLayout for Header {
    type Signature = SignatureType;
}

/// The layout obligations of a request body: what the [`Payload`] byte codec needs from
/// `T`.
pub trait BodyLayout: IntoBytes + KnownLayout + Immutable + Copy + Invariant {}

impl<T> BodyLayout for T where T: IntoBytes + KnownLayout + Immutable + Copy + Invariant {}

/// `H` is a header admissible on frames with body `Request<T>`.
///
/// In other words, `[H || Request<T>]` is a frame that can exist.
pub trait HeaderFor<T>: HeaderLayout {
    /// Builds the header for body `T` from the signature-type token.
    fn build(signature_type: Self::Signature) -> Self;
}

impl<T: RequestBody> HeaderFor<T> for Header {
    #[inline]
    fn build(signature_type: SignatureType) -> Header {
        Header::new(HeaderVersion::V2, T::REQUEST_TYPE, signature_type)
    }
}

/// `A` is an auth block admissible on frames headed by `H`.
///
/// In other words, `[H || _ || A]` is a frame that can exist.
pub trait AuthFor<H>: AuthLayout {}

impl<A: AuthLayout> AuthFor<Header> for A {}

/// The wire form of a [`SignedPayload<T, A, H>`].
///
/// All invariants are unchecked.
#[repr(C)]
#[derive(TryFromBytes)]
struct RawSignedPayload<R, A, H> {
    header: H,
    request: RawRequest<R>,
    auth: A,
}

/// JSON envelope for a signed request: the base64-encoded `payload`, plus the base64-encoded
/// `signature` and `public_key` of the credential that signed it. Session-key (Ed25519) endpoints
/// accept exactly these fields; master-key (Secp256k1 / Passkey) endpoints sign the same `payload`
/// and may need extra signature fields. Endpoints also accept the same data as an
/// `application/octet-stream` binary frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Base64SignedPayload {
    /// Base64-encoded bytes of the request payload.
    pub payload: String,
    /// Base64-encoded signature over the payload.
    pub signature: String,
    /// Base64-encoded public key of the signing credential.
    pub public_key: String,
}

impl<T: BodyLayout, A: AuthFor<H>, H: HeaderFor<T>> SignedPayload<T, A, H> {
    /// Compile-time proof that the codec's offset arithmetic matches the real layout.
    const LAYOUT_OK: () = {
        assert!(offset_of!(Self, auth) == size_of::<H>() + size_of::<Request<T>>());
        assert!(size_of::<H>() == HEADER_SIZE);
        // `decode` reads the wire form in one piece, so it must lay out as `Self` does.
        assert!(offset_of!(RawSignedPayload<T::Raw, A, H>, auth) == offset_of!(Self, auth));
        assert!(size_of::<RawSignedPayload<T::Raw, A, H>>() == size_of::<Self>());
    };

    /// Serializes the signed payload into a byte vector: header, request, and auth data
    /// concatenated in that order.
    #[inline]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = vec![0u8; size_of::<Self>()];
        self.encode_to_slice(&mut buf)
            .expect("Buffer size is correct");
        buf
    }

    /// Serializes the signed payload into a mutable byte slice.
    ///
    /// Returns the number of bytes written, or an error if the buffer is too small. This
    /// method avoids allocation.
    #[inline]
    pub fn encode_to_slice(&self, buf: &mut [u8]) -> Result<usize, &'static str> {
        let size = size_of::<Self>();
        if buf.len() < size {
            return Err("Buffer too small");
        }
        const { Self::LAYOUT_OK };
        let written = self.payload.encode_to_slice(buf)?;
        let auth_bytes = self.auth.as_bytes();
        buf[written..written + auth_bytes.len()].copy_from_slice(auth_bytes);
        Ok(size)
    }

    /// Deserializes a byte slice into an owned signed payload. For zero-copy access, use
    /// the `extract_*` methods.
    ///
    /// The input must be exactly the signed payload's length but does not have to be aligned.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        const { Self::LAYOUT_OK };
        let RawSignedPayload {
            header,
            request,
            auth,
        } = RawSignedPayload::<T::Raw, A, H>::try_read_from_bytes(bytes)
            .map_err(|_| "Invalid payload")?;
        let request = Request::<T>::from_raw(request).ok_or("Invalid request field values")?;
        Ok(Self {
            payload: Payload { header, request },
            auth,
        })
    }

    /// Extracts a reference to the [`Request<T>`] from the byte slice.
    ///
    /// This is a zero-copy operation. It validates that the buffer is large enough,
    /// properly aligned and that the body's value invariants hold.
    #[inline]
    pub fn extract_request(bytes: &[u8]) -> Result<&Request<T>, &'static str> {
        Payload::<T, H>::extract_request(bytes)
    }

    /// Extracts a reference to the auth component `A` from the byte slice.
    ///
    /// This is a zero-copy operation.
    #[inline]
    pub fn extract_auth(bytes: &[u8]) -> Result<&A, &'static str> {
        const { Self::LAYOUT_OK };
        let offset = size_of::<H>() + size_of::<Request<T>>();
        let auth_bytes = bytes.get(offset..).ok_or("Buffer too short for auth")?;
        let (auth_ref, _) = A::try_ref_from_prefix(auth_bytes).map_err(|_| "Invalid auth data")?;
        Ok(auth_ref)
    }
}

#[cfg(feature = "crypto")]
impl<T: RequestBody> SignedPayload<T, Ed25519Auth> {
    /// Signs the payload with the given keypair.
    #[inline]
    pub fn sign(payload: &Payload<T>, keypair: &ed25519_dalek::SigningKey) -> Self {
        let bytes = payload.encode();
        let signature = keypair.sign(&bytes);

        SignedPayload {
            payload: *payload,
            auth: Ed25519Auth {
                public_key: keypair.verifying_key().to_bytes(),
                signature: signature.to_bytes(),
            },
        }
    }
}

// Header size constant
pub const HEADER_SIZE: usize = size_of::<Header>();

/// The unsigned payload consisting of a frame header and the [`Request<T>`] it carries.
///
/// This is the data structure that gets signed. The memory layout is guaranteed to be
/// `[H || Request<T>]` with no padding between them.
///
/// `H` is the client [`Header`] by default.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, KnownLayout, Immutable)]
pub struct Payload<T, H = Header> {
    pub header: H,
    pub request: Request<T>,
}

/// The wire form of a [`Payload<T, H>`].
///
/// All invariants are unchecked.
#[repr(C)]
#[derive(TryFromBytes)]
struct RawPayload<R, H> {
    header: H,
    request: RawRequest<R>,
}

impl<T: BodyLayout, H: HeaderFor<T>> Payload<T, H> {
    /// Compile-time proof that the codec's offset arithmetic matches the real layout.
    const LAYOUT_OK: () = {
        assert!(offset_of!(Self, request) == size_of::<H>());
        assert!(size_of::<H>() == HEADER_SIZE);
        // No trailing padding: `encode_to_slice` reports `size_of::<Self>()` bytes
        // written, so every one of them must be covered by the header + request copies.
        assert!(size_of::<Self>() == size_of::<H>() + size_of::<Request<T>>());
        // `decode` reads the wire form in one piece, so it must lay out as `Self` does.
        assert!(offset_of!(RawPayload<T::Raw, H>, request) == offset_of!(Self, request));
        assert!(size_of::<RawPayload<T::Raw, H>>() == size_of::<Self>());
    };

    /// Builds a payload carrying `body` under `request_id`.
    #[inline]
    pub fn new(request_id: RequestId, body: T, signature_type: H::Signature) -> Self {
        Self::from_request(Request::new(request_id, body), signature_type)
    }

    /// Frames an already-built [`Request<T>`].
    #[inline]
    pub fn from_request(request: Request<T>, signature_type: H::Signature) -> Self {
        Self {
            header: H::build(signature_type),
            request,
        }
    }

    /// Serializes the payload into a byte vector.
    #[inline]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = vec![0u8; size_of::<Self>()];
        self.encode_to_slice(&mut buf)
            .expect("Buffer size is correct");
        buf
    }

    /// Serializes the payload into a mutable byte slice.
    ///
    /// Returns the number of bytes written, or an error if the buffer is too small. This
    /// method avoids allocation.
    #[inline]
    pub fn encode_to_slice(&self, buf: &mut [u8]) -> Result<usize, &'static str> {
        let size = size_of::<Self>();
        if buf.len() < size {
            return Err("Buffer too small");
        }
        const { Self::LAYOUT_OK };
        buf[..size_of::<H>()].copy_from_slice(self.header.as_bytes());
        self.request.encode_to_slice(&mut buf[size_of::<H>()..])?;
        Ok(size)
    }

    /// Deserializes a byte slice into an owned payload. For zero-copy access, use the
    /// `extract_*` methods.
    ///
    /// The input must be exactly the payload's length but does not have to be aligned.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        const { Self::LAYOUT_OK };
        let RawPayload { header, request } =
            RawPayload::<T::Raw, H>::try_read_from_bytes(bytes).map_err(|_| "Invalid payload")?;
        let request = Request::<T>::from_raw(request).ok_or("Invalid request field values")?;
        Ok(Self { header, request })
    }

    /// Extracts a reference to the [`Request<T>`] from the byte slice.
    ///
    /// This is a zero-copy operation. It validates that the buffer is large enough,
    /// properly aligned and that the body's value invariants hold.
    #[inline]
    pub fn extract_request(bytes: &[u8]) -> Result<&Request<T>, &'static str> {
        const { Self::LAYOUT_OK };
        let request_bytes = bytes
            .get(size_of::<H>()..)
            .ok_or("Buffer too short for request")?;
        let (raw, _) = RawRequest::<T::Raw>::try_ref_from_prefix(request_bytes)
            .map_err(|_| "Invalid request")?;
        checked_ref::<Request<T>>(raw)
    }
}

impl<T: RequestBody> Payload<T> {
    /// Signs the payload with the given keypair (Ed25519).
    #[inline]
    #[cfg(feature = "crypto")]
    pub fn sign(&self, keypair: &ed25519_dalek::SigningKey) -> SignedPayload<T, Ed25519Auth> {
        SignedPayload::<T, Ed25519Auth>::sign(self, keypair)
    }
}

/// Extracts a reference to the [`RequestId`] from the byte slice.
///
/// This is a zero-copy operation. It validates that the buffer is large enough
/// and that the id is well formed.
pub fn extract_request_id(bytes: &[u8]) -> Result<&RequestId, &'static str> {
    let body = bytes
        .get(HEADER_SIZE..)
        .ok_or("Buffer too short for request")?;
    let (raw, _) = <[u8; 16]>::ref_from_prefix(body).map_err(|_| "Invalid request")?;
    checked_ref::<RequestId>(raw)
}

/// Byte-0 tag of every client frame, pinned to [`FrameKind::Client`]. A single-variant
/// enum so decoding a client `Header` structurally rejects any other frame kind.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub enum ClientFrameKind {
    Client = FrameKind::Client as u8,
}

/// The fixed-size header that prefixes the signed request payload.
///
/// Contains the frame kind, protocol version, request type, and signature type: fields the
/// client signs as part of `[Header || Body]`. The exchange never mutates `Header` after
/// signature verification; any routing metadata it adds travels in a separate transport
/// envelope outside the signed bytes.
///
/// The header size must be a multiple of 8 bytes, to preserve 8-byte alignment of the
/// payload.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct Header {
    pub kind: ClientFrameKind,
    pub version: HeaderVersion,
    pub request_type: RequestType,
    pub signature_type: SignatureType,
    pub _pad: Pad<3>,
}

impl Header {
    #[inline]
    pub fn new(
        version: HeaderVersion,
        request_type: RequestType,
        signature_type: SignatureType,
    ) -> Self {
        Self {
            kind: ClientFrameKind::Client,
            version,
            request_type,
            signature_type,
            _pad: Pad::ZERO,
        }
    }

    /// Extracts a reference to the `Header` from the byte slice.
    ///
    /// This is a zero-copy operation.
    #[inline]
    pub fn extract(bytes: &[u8]) -> Result<&Self, &'static str> {
        let (header_ref, _) = Self::try_ref_from_prefix(bytes).map_err(|_| "Invalid header")?;
        Ok(header_ref)
    }

    /// Reads the `Header` from the byte slice by value.
    ///
    /// This avoids potential alignment issues associated with `extract`.
    #[inline]
    pub fn read(bytes: &[u8]) -> Result<Self, &'static str> {
        let (header, _) = Self::try_read_from_prefix(bytes).map_err(|_| "Invalid header")?;
        Ok(header)
    }

    /// Extracts a reference to the `RequestType` from the byte slice.
    ///
    /// This is a zero-copy operation.
    #[inline]
    pub fn extract_request_type(bytes: &[u8]) -> Result<&RequestType, &'static str> {
        Ok(&Self::extract(bytes)?.request_type)
    }
}

/// Format version of a client frame: the header layout and what the body's bytes mean. Single
/// variant by design: a bump *replaces* it, so a frame still spelling the old version fails to
/// decode structurally (readers do no version dispatch), and every site that names the variant
/// stops compiling until it has been visited.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub enum HeaderVersion {
    /// Session expiries in signed bodies are epoch milliseconds (V1 carried nanoseconds).
    V2 = 2,
}

// The layout `HeaderVersion::V2` writes. Replacing the variant breaks the scrutinee, adding a
// second one without replacing makes the match non-exhaustive, and changing the layout under the
// arm fails its assert: all three are compile errors here.
const _: () = match HeaderVersion::V2 {
    HeaderVersion::V2 => {
        assert!(size_of::<Header>() == 8);
        assert!(offset_of!(Header, kind) == 0);
        assert!(offset_of!(Header, version) == 1);
        assert!(offset_of!(Header, request_type) == 2);
        assert!(offset_of!(Header, signature_type) == 4);
    }
};

#[repr(u16)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(AsRefStr, EnumCount, FromRepr, IntoStaticStr, VariantArray)] // strum stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[strum(serialize_all = "snake_case")]
/// The client-facing request types.
///
/// Discriminants are a signed wire contract: append new variants with fresh values, never
/// renumber or reuse one. A retired variant keeps its discriminant reserved as a tombstone so
/// stale entries fail decode and are dropped.
pub enum RequestType {
    // Orders
    PlaceLimitOrder = 0,
    OrderReduction = 1,
    OrderReplacement = 2,
    CancelOrder = 3,

    // Balances
    //
    // Discriminants 4 (`DepositSpot`) and 5 (`DepositCash`) are tombstones: deposits are no
    // longer client-signed requests. They enter through the settlement vault.
    WithdrawSpot = 6,
    WithdrawCash = 7,

    // Account structure
    CreatePortfolio = 8,

    // Sessions
    CreateSession = 9,
    RevokeSession = 10,

    // Master Key Management (Secp256k1)
    CreateSecp256k1Account = 11,
    AddAdminSecp256k1MasterKey = 12,
    DisableAdminSecp256k1MasterKey = 13,

    // Master Key Management (Passkey)
    CreatePasskeyAccount = 14,
    AddAdminPasskeyMasterKey = 15,
    DisableAdminPasskeyMasterKey = 16,

    CreateSubaccount = 17,

    // Subaccount Master Key Management (Secp256k1)
    AddScopedSecp256k1MasterKey = 18,
    RevokeScopedSecp256k1MasterKey = 19,

    // Subaccount Master Key Management (Passkey)
    AddScopedPasskeyMasterKey = 20,
    RevokeScopedPasskeyMasterKey = 21,

    // Cash transfers between portfolios.
    IntraAccountCashTransfer = 22,
    InterAccountCashTransfer = 23,

    PlaceMarketOrder = 24,

    // Conditional orders
    PlaceConditionalLimitOrder = 25,
    PlaceConditionalMarketOrder = 26,
    PlaceConditionalTrailingDeltaMarketOrder = 27,
    PlaceConditionalTrailingDeltaLimitOrder = 28,
    PlaceConditionalTrailingPercentMarketOrder = 29,
    PlaceConditionalTrailingPercentLimitOrder = 30,
    CancelConditionalOrder = 31,

    /// Read-only: list an account's session keys.
    ListSessions = 32,

    /// Set a portfolio's selected leverage for a single market.
    UpdateLeverage = 33,

    /// Cancel all of a portfolio's open orders, optionally narrowed by market and side,
    /// optionally leaving conditional orders in place.
    CancelAll = 34,

    /// Arm, refresh, or disarm a portfolio's dead-man's switch: a scheduled cancel of all the
    /// portfolio's open orders.
    ScheduleCancelAll = 35,

    /// Move part or all of one perp position between two portfolios of an account.
    PositionTransfer = 36,

    // Vault deposits and withdrawals.
    DepositToVault = 37,
    WithdrawFromVault = 38,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub enum SignatureType {
    Ed25519 = 0,
    Secp256k1 = 1,
    Passkey = 2,
}

/// A request body: the typed payload of a request.
pub trait RequestBody: BodyLayout {
    const REQUEST_TYPE: RequestType;

    /// The ack the exchange returns after processing this request.
    type Ack: Ack<Status = Status>;
}

/// The wire form of a [`Request<T>`].
///
/// All invariants are unchecked.
#[repr(C)]
#[derive(Copy, Clone, Debug, TryFromBytes, KnownLayout, Immutable)]
pub struct RawRequest<R> {
    request_id: <RequestId as Invariant>::Raw,
    body: R,
}

// SAFETY: `Request` and `RawRequest` are both `repr(C)` with the same two fields in the same
// order, and each field pair is itself an `Invariant` pair, so layout identity and value
// preservation lift fieldwise.
unsafe impl<T: Invariant> Invariant for Request<T> {
    type Raw = RawRequest<T::Raw>;

    #[inline]
    fn from_raw(raw: Self::Raw) -> Option<Self> {
        Some(Request {
            request_id: RequestId::from_raw(raw.request_id)?,
            body: T::from_raw(raw.body)?,
        })
    }
}

/// Implements [`ClientRequest`] for a body that names its portfolio in a `portfolio_id` field.
macro_rules! impl_client_request_from_portfolio_id {
    ($ty:ident) => {
        impl ClientRequest for $ty {
            #[inline(always)]
            fn account_id(&self) -> AccountId {
                self.portfolio_id.account_id()
            }
        }
    };
}

/// Implements [`RequestBody`] for a body whose name matches its [`RequestType`] variant, plus the
/// identity [`Invariant`](primitives::invariant::Invariant) for bodies fully validated by
/// zerocopy's `TryFromBytes`; a body that derives its own invariant passes `own_invariant` to
/// skip it. The request's ack is an [`ExchangeAck`](crate::responses::ExchangeAck) that carries
/// nothing, unless a second argument names its [`Ack`].
macro_rules! impl_request_body {
    ($ty:ident) => {
        impl_request_body!($ty, $crate::responses::ExchangeAck);
    };
    ($ty:ident, own_invariant) => {
        impl RequestBody for $ty {
            const REQUEST_TYPE: RequestType = RequestType::$ty;
            type Ack = $crate::responses::ExchangeAck;
        }
    };
    ($ty:ident, $ack:ty) => {
        impl RequestBody for $ty {
            const REQUEST_TYPE: RequestType = RequestType::$ty;
            type Ack = $ack;
        }

        impl primitives::invariant::IdentityInvariant for $ty {}
    };
}

/// A request body `T` paired with its [`RequestId`].
#[repr(C)] // Required for [`extract_request_id`]
#[derive(Copy, Clone, Debug, PartialEq, Eq, KnownLayout, Immutable)]
pub struct Request<T> {
    // Note that `request_id` must be the first field here. Rearranging these
    // fields will break [`extract_request_id`].
    pub request_id: RequestId,
    pub body: T,
}

impl<T> Request<T> {
    /// Wraps a body with its request id.
    #[inline]
    pub fn new(request_id: RequestId, body: T) -> Self {
        Self { request_id, body }
    }

    #[inline]
    pub fn convert<U: From<T>>(self) -> Request<U> {
        Request::new(self.request_id, self.body.into())
    }

    /// Wraps a body with a newly minted client request id, for a [`FrameKind::Client`] frame.
    #[inline]
    #[cfg(any(test, feature = "uuid-v7"))]
    pub fn now(body: T) -> Self {
        Self {
            request_id: RequestId::now(),
            body,
        }
    }

    /// Wraps a body with a newly minted request id of internal origin. The exchange rejects such
    /// an id on a client request.
    #[inline]
    #[cfg(any(test, feature = "uuid-v7"))]
    pub fn now_internal(body: T) -> Self {
        Self {
            request_id: RequestId::mint(IdOrigin::Internal),
            body,
        }
    }
}

impl<T: IntoBytes + Immutable> Request<T> {
    /// Serializes the request (`request_id` followed by `body`) into the start of `buf`.
    ///
    /// Returns the number of bytes written, or an error if the buffer is too small.
    #[inline]
    pub fn encode_to_slice(&self, buf: &mut [u8]) -> Result<usize, &'static str> {
        let id = self.request_id.as_bytes();
        let body = self.body.as_bytes();
        let total = id.len() + body.len();
        if buf.len() < total {
            return Err("Buffer too small");
        }
        buf[..id.len()].copy_from_slice(id);
        buf[id.len()..total].copy_from_slice(body);
        Ok(total)
    }
}

/// Supertrait for client-facing requests that pass through the exchange's API.
pub trait ClientRequest: RequestBody {
    fn account_id(&self) -> AccountId;
}

/// Upper bound on the on-wire `Request<T>` (request id + body) of any client-facing request.
/// Any new `ClientRequest` must fit within this via the per-type assertions; bump this
/// constant if you need more headroom.
pub const MAX_CLIENT_REQUEST_BODY_SIZE: usize = 592;

/// Upper bound on any authentication payload. Per-type assertions enforce this.
pub const MAX_AUTH_SIZE: usize = 576;
const _: () = assert!(size_of::<Ed25519Auth>() <= MAX_AUTH_SIZE);
const _: () = assert!(size_of::<Secp256k1Auth>() <= MAX_AUTH_SIZE);
const _: () = assert!(size_of::<PasskeyAuth>() <= MAX_AUTH_SIZE);

pub(crate) use impl_client_request_from_portfolio_id;
pub(crate) use impl_request_body;

#[cfg(test)]
/// Encode a payload carrying `body`, then overwrite the 8 bytes holding `marker_price`
/// (located by value, so the test needs no per-body offset bookkeeping) with an
/// out-of-range price.
pub(crate) fn encode_with_tampered_price<T: RequestBody>(body: T, marker_price: u64) -> Vec<u8> {
    let payload = Payload::<_>::new(RequestId::now(), body, SignatureType::Ed25519);
    let mut bytes = payload.encode();
    let at = (HEADER_SIZE..=bytes.len() - 8)
        .find(|&at| bytes[at..at + 8] == marker_price.to_ne_bytes())
        .expect("marker price bytes present");
    bytes[at..at + 8].copy_from_slice(&(marker_price | (1 << 63)).to_ne_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use primitives::market::PERP_MARKETS;

    use primitives::{
        id::{PortfolioId, PortfolioIndex, SubaccountIndex},
        price_and_positions::{PriceOfAtom, SignedQuantityOfAtoms},
    };

    use crate::{OrderFlags, PlaceLimitOrder};

    use super::*;

    #[test]
    fn extract_request_is_zero_copy() {
        let body = PlaceLimitOrder {
            portfolio_id: PortfolioId::new(
                AccountId::new(1),
                SubaccountIndex::new(0),
                PortfolioIndex::new(0),
            ),
            price: PriceOfAtom::new_const(50_005),
            quantity: SignedQuantityOfAtoms::new(1_000),
            flags: OrderFlags::GTC,
            market: PERP_MARKETS.btc,
            _pad: Pad::ZERO,
        };
        let bytes = Payload::<_>::new(RequestId::now(), body, SignatureType::Ed25519).encode();

        // The checked request must be a reinterpretation of the input buffer, not a copy.
        let req = Payload::<PlaceLimitOrder>::extract_request(&bytes).unwrap();
        assert!(std::ptr::eq(
            std::ptr::from_ref(req).cast::<u8>(),
            bytes[HEADER_SIZE..].as_ptr()
        ));
        assert_eq!(req.body, body);
    }

    /// A buffer that is not exactly a frame's length is not that frame.
    #[test]
    fn decode_refuses_a_buffer_of_the_wrong_length() {
        let body = PlaceLimitOrder {
            portfolio_id: PortfolioId::new(
                AccountId::new(1),
                SubaccountIndex::new(0),
                PortfolioIndex::new(0),
            ),
            price: PriceOfAtom::new_const(50_005),
            quantity: SignedQuantityOfAtoms::new(1_000),
            flags: OrderFlags::GTC,
            market: PERP_MARKETS.btc,
            _pad: Pad::ZERO,
        };
        let payload = Payload::<_>::new(RequestId::now(), body, SignatureType::Ed25519);
        let signed = SignedPayload {
            payload,
            auth: Ed25519Auth {
                public_key: [1; 32],
                signature: [2; 64],
            },
        };

        let bytes = payload.encode();
        assert_eq!(Payload::<PlaceLimitOrder>::decode(&bytes), Ok(payload));
        let signed_bytes = signed.encode();
        assert_eq!(
            SignedPayload::<PlaceLimitOrder>::decode(&signed_bytes),
            Ok(signed)
        );

        for bytes in [bytes, signed_bytes] {
            let longer = [bytes.as_slice(), &[0]].concat();
            let shorter = &bytes[..bytes.len() - 1];
            for wrong in [longer.as_slice(), shorter] {
                assert_eq!(
                    Payload::<PlaceLimitOrder>::decode(wrong),
                    Err("Invalid payload")
                );
                assert_eq!(
                    SignedPayload::<PlaceLimitOrder>::decode(wrong),
                    Err("Invalid payload")
                );
            }
        }
    }

    #[test]
    fn extract_request_rejects_out_of_range_limit_price() {
        let body = PlaceLimitOrder {
            portfolio_id: PortfolioId::new(
                AccountId::new(1),
                SubaccountIndex::new(0),
                PortfolioIndex::new(0),
            ),
            price: PriceOfAtom::new_const(50_005),
            quantity: SignedQuantityOfAtoms::new(1_000),
            flags: OrderFlags::GTC,
            market: PERP_MARKETS.btc,
            _pad: Pad::ZERO,
        };

        // The untampered request decodes fine.
        let bytes = Payload::<_>::new(RequestId::now(), body, SignatureType::Ed25519).encode();
        assert!(Payload::<PlaceLimitOrder>::extract_request(&bytes).is_ok());

        // With the price's top bit set, structural decoding still succeeds but semantic
        // validation must reject it.
        let tampered = encode_with_tampered_price(body, 50_005);
        assert_eq!(
            Payload::<PlaceLimitOrder>::extract_request(&tampered),
            Err("Invalid request field values"),
        );
        assert!(Payload::<PlaceLimitOrder>::decode(&tampered).is_err());
    }

    /// The millisecond session expiry is a new meaning for the same bytes, so the header carries
    /// a new version and a frame still spelling the old one fails to decode.
    #[test]
    fn header_version_is_v2_and_rejects_v1_frames() {
        let header = Header::new(
            HeaderVersion::V2,
            RequestType::PlaceLimitOrder,
            SignatureType::Ed25519,
        );
        let mut bytes = header.as_bytes().to_vec();
        assert_eq!(bytes[1], 2);
        bytes[1] = 1;
        assert!(Header::read(&bytes).is_err());
    }
}
