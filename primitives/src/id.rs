use crate::frame::FrameKind;
use crate::time::{TimeStamp, TimeStampMillis};
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display, Formatter, Result as FmtResult};
use std::hash::{Hash, Hasher};
use std::mem::MaybeUninit;
use std::num::ParseIntError;
use std::str::FromStr;
use thiserror::Error;
use uuid::Uuid;
use wincode::config::Config;
use wincode::error::ReadError;
use wincode::io::Reader;
use wincode::{ReadResult, SchemaRead, SchemaWrite};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned};

/// A version 7 UUID whose timestamp fits a [`TimeStamp`].
#[derive(SchemaWrite)] // wincode stuff; `SchemaRead` is hand-written to reject a malformed id
#[derive(IntoBytes, KnownLayout, Immutable, Unaligned)] // zerocopy stuff
#[derive(Serialize, Deserialize)] // serde stuff
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(into = "Uuid", try_from = "Uuid")]
#[repr(transparent)]
struct UuidV7 {
    bytes: [u8; 16],
}

// Hand-written because the derived `Hash` is unnecessarily slow.
impl Hash for UuidV7 {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.bytes);
    }
}

// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for UuidV7
where
    [u8; 16]: SchemaRead<'de, C, Dst = [u8; 16]>,
{
    type Dst = Self;

    #[inline]
    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let bytes = <[u8; 16] as SchemaRead<'de, C>>::get(reader)?;
        let Ok(id) = Self::from_bytes(bytes) else {
            return Err(ReadError::Custom("not a well-formed v7 id"));
        };
        dst.write(id);
        Ok(())
    }
}

/// Where a request id was minted, carried in the 12 `rand_a` bits of its v7 layout (the bits
/// between the version nibble and the variant).
///
/// A frame's own request id must carry the origin of the frame's [`FrameKind`], so an id minted
/// by a client, by an exchange service or for the settlement contract can never coincide with one
/// minted by another of them. Ids the engine derives while it applies a request are
/// [`Self::Derived`].
///
/// Every other value of the 12 bits is reserved: an id carrying one has no origin.
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, strum::FromRepr)]
pub enum IdOrigin {
    /// Derived by the engine. Cannot arrive as the id of a frame.
    Derived = 0,
    /// Minted by a client for a [`FrameKind::Client`] frame.
    Client = FrameKind::Client as u16,
    /// Minted by an exchange service for a [`FrameKind::Internal`] frame.
    Internal = FrameKind::Internal as u16,
    /// Minted for a [`FrameKind::Forced`] frame.
    Forced = FrameKind::Forced as u16,
}

impl From<FrameKind> for IdOrigin {
    #[inline]
    fn from(kind: FrameKind) -> Self {
        match kind {
            FrameKind::Client => Self::Client,
            FrameKind::Internal => Self::Internal,
            FrameKind::Forced => Self::Forced,
        }
    }
}

impl UuidV7 {
    const VERSION: u8 = 7;
    const VARIANT: u8 = 0b10;

    /// The least id: every bit the version and the variant leave free is zero, which stamps it at
    /// the Unix epoch.
    const ZERO: Self = Self::from_parts(TimeStamp::from_millis(0), IdOrigin::Derived, [0; 8]);

    /// Checks `bytes` for the version, the variant and a timestamp that fits.
    #[inline]
    const fn from_bytes(bytes: [u8; 16]) -> Result<Self, MalformedId> {
        if bytes[6] >> 4 != Self::VERSION || bytes[8] >> 6 != Self::VARIANT {
            return Err(MalformedId::WrongVersion);
        }
        let id = Self { bytes };
        if id.millis() > TimeStampMillis::MAX_MILLIS {
            return Err(MalformedId::UnreasonableTimestamp);
        }
        Ok(id)
    }

    /// The id written as `value`, most significant byte first. Panics on a malformed one.
    #[inline]
    const fn from_u128_panicking(value: u128) -> Self {
        match Self::from_bytes(value.to_be_bytes()) {
            Ok(id) => id,
            Err(_) => panic!("not a well-formed v7 id"),
        }
    }

    /// Build the v7 UUID of `origin` whose 48-bit timestamp is `at` (floored to ms) and whose last
    /// eight bytes are `entropy`, the variant overwriting the top two bits of `entropy`'s first
    /// byte.
    #[inline]
    const fn from_parts(at: TimeStamp, origin: IdOrigin, entropy: [u8; 8]) -> Self {
        let [_, _, t0, t1, t2, t3, t4, t5] = at.as_millis_floor().to_be_bytes();
        let [high, low] = (origin as u16).to_be_bytes();
        let [e0, e1, e2, e3, e4, e5, e6, e7] = entropy;
        let b6 = (Self::VERSION << 4) | (high & 0x0F);
        let b8 = (Self::VARIANT << 6) | (e0 & 0x3F);
        let bytes = [
            t0, t1, t2, t3, t4, t5, b6, low, b8, e1, e2, e3, e4, e5, e6, e7,
        ];

        debug_assert!(Self::from_bytes(bytes).is_ok(), "built a malformed v7 id");

        Self { bytes }
    }

    /// Writes `origin` over the 12 `rand_a` bits.
    #[inline]
    #[cfg(any(test, feature = "uuid-v7"))]
    const fn with_origin(mut self, origin: IdOrigin) -> Self {
        let [high, low] = (origin as u16).to_be_bytes();
        self.bytes[6] = (Self::VERSION << 4) | (high & 0x0F);
        self.bytes[7] = low;
        self
    }

    /// The origin the 12 `rand_a` bits name, or `None` when they hold a reserved value.
    #[inline]
    const fn origin(&self) -> Option<IdOrigin> {
        IdOrigin::from_repr(u16::from_be_bytes([self.bytes[6] & 0x0F, self.bytes[7]]))
    }

    /// The 48-bit millisecond timestamp the id opens with.
    #[inline]
    const fn millis(&self) -> u64 {
        let [b0, b1, b2, b3, b4, b5, ..] = self.bytes;
        u64::from_be_bytes([0, 0, b0, b1, b2, b3, b4, b5])
    }

    #[inline]
    const fn timestamp(&self) -> TimeStamp {
        TimeStamp::from_millis(self.millis())
    }
}

#[cfg(any(test, feature = "test_utils"))]
impl UuidV7 {
    /// A well-formed v7 id for tests: stamped [`TimeStamp::SAMPLE`], with `n` big-endian in its
    /// last four bytes, so ids order by `n`. It carries [`IdOrigin::Derived`].
    const fn from_int(n: u32) -> Self {
        let [n0, n1, n2, n3] = n.to_be_bytes();
        Self::from_parts(
            TimeStamp::SAMPLE,
            IdOrigin::Derived,
            [0, 0, 0, 0, n0, n1, n2, n3],
        )
    }
}

/// Why sixteen bytes are not a [`RequestId`] or a [`MatchId`].
#[derive(Error, Eq, PartialEq, Debug, Clone, Copy)]
pub enum MalformedId {
    #[error("Wrong UUID version, expected v7 with RFC variant")]
    WrongVersion,
    #[error("Unreasonable timestamp, would cause overflow")]
    UnreasonableTimestamp,
}

/// Why a string is not a [`RequestId`].
#[derive(Error, Eq, PartialEq, Debug, Clone)]
pub enum ParseIdError {
    #[error(transparent)]
    NotAUuid(#[from] uuid::Error),
    #[error(transparent)]
    Malformed(#[from] MalformedId),
}

impl TryFrom<Uuid> for UuidV7 {
    type Error = MalformedId;

    #[inline]
    fn try_from(uuid: Uuid) -> Result<Self, Self::Error> {
        Self::from_bytes(uuid.into_bytes())
    }
}

impl From<UuidV7> for Uuid {
    #[inline(always)]
    fn from(value: UuidV7) -> Self {
        Uuid::from_bytes(value.bytes)
    }
}

impl Debug for UuidV7 {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Debug::fmt(&Uuid::from(*self), f)
    }
}

impl Display for UuidV7 {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&Uuid::from(*self), f)
    }
}

/// Serde for a 64-bit identifier: a decimal string on human-readable formats (JSON), where a
/// number is a double and loses exactness above 2^53, and the raw `u64` on binary formats. Every
/// 64-bit id type on the API takes its `Serialize`/`Deserialize` from here through
/// [`crate::decimal_string_id_serde!`], so there is exactly one encoding of such an id.
pub mod decimal_string_id {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: u64, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(&id)
        } else {
            serializer.serialize_u64(id)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        if deserializer.is_human_readable() {
            let s = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
            s.parse::<u64>().map_err(serde::de::Error::custom)
        } else {
            u64::deserialize(deserializer)
        }
    }
}

/// Implements `Serialize` and `Deserialize` for a `u64` newtype as a 64-bit identifier: see
/// [`decimal_string_id`]. The type's only field must be the `u64`.
#[macro_export]
macro_rules! decimal_string_id_serde {
    ($id:ty) => {
        impl ::serde::Serialize for $id {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                $crate::id::decimal_string_id::serialize(self.0, serializer)
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $id {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Self, D::Error> {
                $crate::id::decimal_string_id::deserialize(deserializer).map(Self)
            }
        }
    };
}

/// A system-generated unique identifier for an account.
///
/// A 64-bit identifier, sent as a decimal string in JSON as it can exceed the integers a
/// JavaScript number represents exactly.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)] // std
#[derive(SchemaRead, SchemaWrite)] // wincode
#[cfg_attr(
    feature = "openapi",
    derive(utoipa::ToSchema),
    schema(value_type = String, example = "0")
)]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy
#[repr(transparent)]
pub struct AccountId(u64);

crate::decimal_string_id_serde!(AccountId);

impl AccountId {
    pub const MAX: Self = Self(u64::MAX);

    #[inline(always)]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns a new account ID one larger than `self`, or `None` on overflow.
    #[inline(always)]
    pub const fn increment(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline(always)]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    #[inline(always)]
    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }
}

impl From<u64> for AccountId {
    #[inline(always)]
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<AccountId> for u64 {
    #[inline(always)]
    fn from(value: AccountId) -> Self {
        value.0
    }
}

impl Display for AccountId {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        Display::fmt(&self.0, f)
    }
}

impl FromStr for AccountId {
    type Err = ParseIntError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<u64>().map(Self)
    }
}

/// A unique identifier for a subaccount within an account.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)] // std
#[derive(SchemaRead, SchemaWrite)] // wincode
#[derive(Serialize, Deserialize)] // serde
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy
#[repr(transparent)]
pub struct SubaccountIndex(u32);

impl SubaccountIndex {
    /// Sentinel value used in wire formats to indicate "no subaccount restriction" (i.e. a session
    /// that can act on every subaccount its parent master key is registered on). Disallowed as an
    /// actual subaccount index.
    ///
    /// Some method implementations rely on `MAX.0 == u32::MAX`. If we ever lower
    /// `MAX` below `u32::MAX`, revisit callsites.
    pub const MAX: Self = Self(u32::MAX);

    const _ASSERT_MAX_IS_U32_MAX: () = assert!(Self::MAX.0 == u32::MAX);

    #[inline(always)]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    #[inline(always)]
    pub const fn to_le_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }

    #[inline(always)]
    pub const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }
}

impl From<u32> for SubaccountIndex {
    #[inline(always)]
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<SubaccountIndex> for u32 {
    #[inline(always)]
    fn from(value: SubaccountIndex) -> Self {
        value.0
    }
}

impl From<SubaccountIndex> for usize {
    #[inline(always)]
    fn from(value: SubaccountIndex) -> Self {
        value.0 as usize
    }
}

impl Display for SubaccountIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.0, f)
    }
}

/// Whether a credential is pinned to a single subaccount or reaches the whole account.
///
/// `Unpinned` reaches every subaccount on the account; `Pinned` is bound to one.
#[derive(Copy, Clone, PartialEq, Eq, Debug)] // std
#[derive(Serialize, Deserialize)] // serde
pub enum SubaccountScope {
    Unpinned,
    Pinned(SubaccountIndex),
}

impl From<Option<SubaccountIndex>> for SubaccountScope {
    fn from(value: Option<SubaccountIndex>) -> Self {
        match value {
            Some(idx) => Self::Pinned(idx),
            None => Self::Unpinned,
        }
    }
}

impl From<SubaccountScope> for Option<SubaccountIndex> {
    fn from(value: SubaccountScope) -> Self {
        match value {
            SubaccountScope::Pinned(idx) => Some(idx),
            SubaccountScope::Unpinned => None,
        }
    }
}

impl SubaccountScope {
    /// Returns the bound subaccount for a pinned credential, or `None` if unpinned.
    pub fn subaccount_index(&self) -> Option<SubaccountIndex> {
        match self {
            Self::Pinned(idx) => Some(*idx),
            Self::Unpinned => None,
        }
    }

    pub fn is_unpinned(&self) -> bool {
        *self == Self::Unpinned
    }
}

/// A unique identifier for a portfolio within a subaccount.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)] // std
#[derive(SchemaRead, SchemaWrite)] // wincode
#[derive(Serialize, Deserialize)] // serde
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy
#[repr(transparent)]
pub struct PortfolioIndex(u32);

impl PortfolioIndex {
    #[inline(always)]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    #[inline(always)]
    pub const fn to_le_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }

    #[inline(always)]
    pub const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    /// Check if the portfolio index is 0.
    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl From<u32> for PortfolioIndex {
    #[inline(always)]
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<PortfolioIndex> for u32 {
    #[inline(always)]
    fn from(value: PortfolioIndex) -> Self {
        value.0
    }
}

impl From<PortfolioIndex> for usize {
    #[inline(always)]
    fn from(value: PortfolioIndex) -> Self {
        value.0 as usize
    }
}

impl Display for PortfolioIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.0, f)
    }
}

/// The unique identifier of a request: a version 7 UUID whose timestamp fits a [`TimeStamp`].
///
/// Ids compare byte by byte, so they order by their timestamp, then their origin, then their
/// random bits.
///
/// The 12 bits after the version say where the id was minted: see [`IdOrigin`]. Being well formed
/// does not settle that, so an id read from outside may carry any value there.
///
/// # Examples
///
/// An id reads, prints and serialises to JSON as its UUID string.
///
/// ```
/// # use primitives::id::RequestId;
/// let text = "018f9a3c-7b2e-7c1a-9f3d-2a4b6c8d0e1f";
/// let id: RequestId = text.parse().unwrap();
/// assert_eq!(id.to_string(), text);
/// assert_eq!(serde_json::to_string(&id).unwrap(), format!("\"{text}\""));
/// ```
///
/// An earlier id sorts below a later one.
///
/// ```
/// # use primitives::id::{IdOrigin, RequestId};
/// # use primitives::time::TimeStamp;
/// let earlier = RequestId::from_parts(TimeStamp::from_millis(1), IdOrigin::Client, [0xFF; 8]);
/// let later = RequestId::from_parts(TimeStamp::from_millis(2), IdOrigin::Client, [0x00; 8]);
/// assert!(earlier < later);
/// ```
#[derive(SchemaRead, SchemaWrite)] // wincode
#[derive(IntoBytes, KnownLayout, Immutable, Unaligned)] // zerocopy; read through `Invariant`
#[derive(Serialize, Deserialize)] // serde: a UUID string
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(transparent)]
#[repr(transparent)]
pub struct RequestId(UuidV7);

impl RequestId {
    /// The least id, `00000000-0000-7000-8000-000000000000`: the Unix epoch and no other bit set.
    pub const ZERO: Self = Self(UuidV7::ZERO);

    /// Mints a client's id at the current system time: [`Self::mint`] for [`IdOrigin::Client`].
    #[inline]
    #[cfg(any(test, feature = "uuid-v7"))]
    pub fn now() -> Self {
        Self::mint(IdOrigin::Client)
    }

    /// Mints an id of `origin` at the current system time.
    ///
    /// This is a stock v7 UUID with its `rand_a` bits replaced by the origin, which leaves 62
    /// random bits. Ids minted in the same millisecond are not ordered by their creation.
    #[inline]
    #[cfg(any(test, feature = "uuid-v7"))]
    pub fn mint(origin: IdOrigin) -> Self {
        let stock = UuidV7::try_from(Uuid::now_v7()).expect("the current time fits a v7 id");
        Self(stock.with_origin(origin))
    }

    /// Mints a client's id at `timestamp`.
    #[inline]
    #[cfg(any(test, feature = "uuid-v7"))]
    pub fn new(timestamp: TimeStamp) -> Self {
        let stock =
            UuidV7::try_from(Uuid::new_v7(timestamp.into())).expect("a `TimeStamp` fits a v7 id");
        Self(stock.with_origin(IdOrigin::Client))
    }

    /// Build the id of `origin` whose 48-bit timestamp is `at` (floored to ms) and whose last
    /// eight bytes are `entropy`, the variant overwriting the top two bits of `entropy`'s first
    /// byte.
    ///
    /// # Examples
    ///
    /// ```
    /// # use primitives::id::{IdOrigin, RequestId};
    /// # use primitives::time::TimeStamp;
    /// # use uuid::Uuid;
    /// // 1 ms + 999_999 ns: the sub-millisecond part floors away.
    /// let at = TimeStamp::from_nanos(1_999_999);
    /// let id = RequestId::from_parts(at, IdOrigin::Forced, [0xFF; 8]);
    /// assert_eq!(id.timestamp(), TimeStamp::from_millis(1));
    /// assert_eq!(id.origin(), Some(IdOrigin::Forced));
    ///
    /// // Version 7, then the origin; the RFC variant overwrites the top bits of the entropy.
    /// assert_eq!(id.to_string(), "00000000-0001-7003-bfff-ffffffffffff");
    /// assert_eq!(Uuid::from(id).get_version_num(), 7);
    /// ```
    #[inline]
    pub const fn from_parts(at: TimeStamp, origin: IdOrigin, entropy: [u8; 8]) -> Self {
        Self(UuidV7::from_parts(at, origin, entropy))
    }

    /// Where this id was minted, or `None` when its `rand_a` bits hold a reserved value.
    ///
    /// # Examples
    ///
    /// ```
    /// # use primitives::id::{IdOrigin, RequestId};
    /// // A stock v7 id fills the origin bits with randomness, which is almost always reserved.
    /// let stock: RequestId = "018f9a3c-7b2e-7c1a-9f3d-2a4b6c8d0e1f".parse().unwrap();
    /// assert_eq!(stock.origin(), None);
    ///
    /// let client: RequestId = "018f9a3c-7b2e-7001-9f3d-2a4b6c8d0e1f".parse().unwrap();
    /// assert_eq!(client.origin(), Some(IdOrigin::Client));
    /// ```
    #[inline]
    pub const fn origin(&self) -> Option<IdOrigin> {
        self.0.origin()
    }

    /// Whether this id carries the origin of a frame of `kind`.
    #[inline]
    pub fn carries_origin_of(&self, kind: FrameKind) -> bool {
        self.origin() == Some(kind.into())
    }

    /// Reads `bytes` as an id, erroring if it is not a well-formed v7 UUID.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Result<Self, MalformedId> {
        match UuidV7::from_bytes(bytes) {
            Ok(id) => Ok(Self(id)),
            Err(error) => Err(error),
        }
    }

    /// Reads `uuid` as an id, erroring if it is not a well-formed v7 UUID.
    ///
    /// # Examples
    ///
    /// ```
    /// # use primitives::id::{MalformedId, RequestId};
    /// # use uuid::Uuid;
    /// let bytes = [
    ///     0x01, 0x8f, 0x9a, 0x3c,
    ///     0x7b, 0x2e,
    ///     0x7c, 0x1a,
    ///     0x9f, 0x3d, 0x2a, 0x4b, 0x6c, 0x8d, 0x0e, 0x1f,
    /// ];
    /// assert_eq!(RequestId::from_uuid(Uuid::from_bytes(bytes)), RequestId::from_bytes(bytes));
    /// assert_eq!(RequestId::from_uuid(Uuid::nil()), Err(MalformedId::WrongVersion));
    /// ```
    #[inline]
    pub const fn from_uuid(uuid: Uuid) -> Result<Self, MalformedId> {
        Self::from_bytes(uuid.into_bytes())
    }

    /// The id written as `value`, most significant byte first.
    ///
    /// Panics on a value that is not a well-formed v7 UUID.
    ///
    /// # Examples
    ///
    /// ```
    /// # use primitives::id::RequestId;
    /// let id = RequestId::from_u128_panicking(0x018f_9a3c_7b2e_7c1a_9f3d_2a4b_6c8d_0e1f);
    /// assert_eq!(id.to_string(), "018f9a3c-7b2e-7c1a-9f3d-2a4b6c8d0e1f");
    /// assert_eq!(id.bytes()[..2], [0x01, 0x8f]);
    /// ```
    #[inline]
    pub const fn from_u128_panicking(value: u128) -> Self {
        Self(UuidV7::from_u128_panicking(value))
    }

    /// A well-formed id for tests, ordered by `n`, which is its last four bytes. It carries
    /// [`IdOrigin::Derived`]: a test that sends it as a frame's own id past an origin gate wants
    /// [`Self::from_parts`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use primitives::id::RequestId;
    /// # use primitives::time::TimeStamp;
    /// let id = RequestId::from_int(0x0102_0304);
    /// assert_eq!(id.to_string(), "018bcfe5-6800-7000-8000-000001020304");
    /// assert_eq!(id.timestamp(), TimeStamp::SAMPLE);
    /// assert!(RequestId::from_int(255) < RequestId::from_int(256));
    /// ```
    #[cfg(any(test, feature = "test_utils"))]
    pub const fn from_int(n: u32) -> Self {
        Self(UuidV7::from_int(n))
    }

    /// The raw bytes of the id.
    ///
    /// # Examples
    ///
    /// ```
    /// # use uuid::Uuid;
    /// # use primitives::id::RequestId;
    /// let bytes = [
    ///     0x01, 0x8f, 0x9a, 0x3c,
    ///     0x7b, 0x2e,
    ///     0x7c, 0x1a,
    ///     0x9f, 0x3d, 0x2a, 0x4b, 0x6c, 0x8d, 0x0e, 0x1f,
    /// ];
    /// let uuid = Uuid::from_bytes(bytes);
    /// let request_id = RequestId::from_uuid(uuid).unwrap();
    /// assert_eq!(bytes, request_id.bytes());
    /// ```
    #[inline(always)]
    pub const fn bytes(&self) -> [u8; 16] {
        self.0.bytes
    }

    /// The time the id was minted at, to the millisecond.
    #[inline]
    pub const fn timestamp(&self) -> TimeStamp {
        self.0.timestamp()
    }
}

impl From<RequestId> for Uuid {
    #[inline(always)]
    fn from(id: RequestId) -> Self {
        id.0.into()
    }
}

impl Debug for RequestId {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        Debug::fmt(&self.0, f)
    }
}

impl Display for RequestId {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        Display::fmt(&self.0, f)
    }
}

impl FromStr for RequestId {
    type Err = ParseIdError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_uuid(Uuid::parse_str(s)?)?)
    }
}

/// A unique identifier for a match: a version 7 UUID whose timestamp fits a [`TimeStamp`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)] // wincode
#[derive(Serialize, Deserialize)] // serde: transparent newtype -> UUID string
#[serde(transparent)]
pub struct MatchId(UuidV7);

impl MatchId {
    /// The least match id, `00000000-0000-7000-8000-000000000000`: the Unix epoch and no other
    /// bit set.
    pub const ZERO: Self = Self(UuidV7::ZERO);

    /// Reads `uuid` as a match id, refusing one that is not a well-formed v7 UUID.
    ///
    /// # Examples
    ///
    /// ```
    /// # use primitives::id::{MalformedId, MatchId};
    /// # use uuid::Uuid;
    /// let uuid = Uuid::from_u128(0x018f_9a3c_7b2e_7c1a_9f3d_2a4b_6c8d_0e1f);
    /// assert_eq!(MatchId::from_uuid(uuid).map(Uuid::from), Ok(uuid));
    /// assert_eq!(MatchId::from_uuid(Uuid::nil()), Err(MalformedId::WrongVersion));
    /// ```
    #[inline]
    pub const fn from_uuid(uuid: Uuid) -> Result<Self, MalformedId> {
        match UuidV7::from_bytes(uuid.into_bytes()) {
            Ok(id) => Ok(Self(id)),
            Err(error) => Err(error),
        }
    }

    /// The match id written as `value`, most significant byte first, as a UUID is written.
    ///
    /// For literals: panics on a value that is not a well-formed v7 UUID, at compile time when
    /// evaluated in a constant.
    ///
    /// # Examples
    ///
    /// ```
    /// # use primitives::id::MatchId;
    /// let id = MatchId::from_u128_panicking(0x018f_9a3c_7b2e_7c1a_9f3d_2a4b_6c8d_0e1f);
    /// assert_eq!(id.to_string(), "018f9a3c-7b2e-7c1a-9f3d-2a4b6c8d0e1f");
    /// assert_eq!(id.bytes()[..2], [0x01, 0x8f]);
    /// ```
    #[inline]
    pub const fn from_u128_panicking(value: u128) -> Self {
        Self(UuidV7::from_u128_panicking(value))
    }

    /// A well-formed match id for tests, ordered by `n`, which is its last four bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// # use primitives::id::MatchId;
    /// # use primitives::time::TimeStamp;
    /// let id = MatchId::from_int(0x0102_0304);
    /// assert_eq!(id.to_string(), "018bcfe5-6800-7000-8000-000001020304");
    /// assert_eq!(id.timestamp(), TimeStamp::SAMPLE);
    /// ```
    #[cfg(any(test, feature = "test_utils"))]
    pub const fn from_int(n: u32) -> Self {
        Self(UuidV7::from_int(n))
    }

    /// The raw bytes of the id.
    ///
    /// # Examples
    ///
    /// ```
    /// # use uuid::Uuid;
    /// # use primitives::id::MatchId;
    /// let bytes = [
    ///     0x01, 0x8f, 0x9a, 0x3c,
    ///     0x7b, 0x2e,
    ///     0x7c, 0x1a,
    ///     0x9f, 0x3d, 0x2a, 0x4b, 0x6c, 0x8d, 0x0e, 0x1f,
    /// ];
    /// let uuid = Uuid::from_bytes(bytes);
    /// let match_id = MatchId::from_uuid(uuid).unwrap();
    /// assert_eq!(bytes, match_id.bytes());
    /// ```
    #[inline(always)]
    pub const fn bytes(&self) -> [u8; 16] {
        self.0.bytes
    }

    /// The engine time the match executed at, to the millisecond.
    #[inline]
    pub const fn timestamp(&self) -> TimeStamp {
        self.0.timestamp()
    }
}

impl From<MatchId> for Uuid {
    #[inline(always)]
    fn from(id: MatchId) -> Self {
        id.0.into()
    }
}

impl Display for MatchId {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        Display::fmt(&self.0, f)
    }
}

/// A public, per-market identifier for one aggregated trade on the public tape
/// (one aggregated trade = adjacent same-price fills of a single engine event,
/// the `agg_trades` channel grain).
///
/// Encoding: `(engine_ms << INDEX_BITS) + index_within_(market, ms)` (43 bits
/// of epoch-milliseconds, to ~year 2248, and 20 bits of index, with the top bit
/// permanently zero), assigned as `next = max(last + 1, first_of_ms(engine_time))`.
/// Engine time is a single monotonic clock, so the id is monotonic per market,
/// dense within a millisecond, and any consumer that has seen every aggregated
/// trade of a market since a millisecond boundary computes exactly the same ids
/// with no coordination. An id never leaves its own millisecond: an aggregated
/// trade past the per-ms budget (2^INDEX_BITS, about a million) gets no id at
/// all, so a consumer cold-starting later can never collide with a spilled
/// range. The top bit stays clear, so the id fits a signed 64-bit integer and
/// orders the same signed or unsigned; JSON carries the id as a decimal string
/// (the `match_id` convention), so no JS number-precision cap applies.
///
/// Privacy invariant: the id is a pure function of the public tape (engine
/// millisecond + aggregated-trade order), so it reveals nothing new; it is never
/// derived from and never joins to `MatchId`, `RequestId`, or any account data.
///
/// `INDEX_BITS` is a wire-format constant, fixed forever: changing it changes
/// every subsequently assigned id and breaks the ordering against earlier ones.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, SchemaRead, SchemaWrite)] // wincode
pub struct AggTradeId(pub u64);

impl AggTradeId {
    /// Bits reserved for the index within a millisecond.
    const INDEX_BITS: u32 = 20;

    /// The last millisecond whose ids fit a signed 64-bit integer: the millisecond above the
    /// index bits leaves 43 bits.
    pub const LAST_MILLISECOND: TimeStampMillis =
        TimeStampMillis::from_millis((1 << (i64::BITS - 1 - Self::INDEX_BITS)) - 1);

    /// The id of the first aggregated trade of `at`'s millisecond (sub-ms part floors away).
    #[inline]
    pub fn first_of_ms(at: TimeStamp) -> Self {
        Self(at.as_millis_floor() << Self::INDEX_BITS)
    }

    /// The final id of `at`'s millisecond (the budget's last slot).
    #[inline]
    pub fn last_of_ms(at: TimeStamp) -> Self {
        Self(Self::first_of_ms(at).0 | ((1 << Self::INDEX_BITS) - 1))
    }

    /// The id following this one, the next aggregated trade in the same millisecond. The exchange
    /// never assigns an id that crosses into the next millisecond.
    #[inline]
    pub fn next(self) -> Self {
        Self(self.0 + 1)
    }

    /// The epoch millisecond this id's aggregated trade belongs to.
    #[inline]
    pub fn millisecond(self) -> u64 {
        self.0 >> Self::INDEX_BITS
    }
}

impl Display for AggTradeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        Display::fmt(&self.0, f)
    }
}

// A 64-bit identifier: the 63-bit value range exceeds the 2^53 exact-integer ceiling of
// JavaScript numbers, so JSON carries it as a decimal string; see `decimal_string_id`.
crate::decimal_string_id_serde!(AggTradeId);

/// Ids are below 2^63 by construction, so a negative value is not an id.
impl TryFrom<i64> for AggTradeId {
    type Error = std::num::TryFromIntError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        u64::try_from(value).map(Self)
    }
}

/// A unique identifier for an account + subaccount + portfolio triple.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, SchemaRead, SchemaWrite)] // wincode
#[derive(Serialize, Deserialize)] // serde
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy (for #[repr(C)] request embedding)
#[repr(C)]
pub struct PortfolioId {
    account_id: AccountId,
    subaccount_index: SubaccountIndex,
    portfolio_index: PortfolioIndex,
}

impl PortfolioId {
    /// Construct from typed index values (no u32 conversion).
    #[inline(always)]
    pub const fn new(
        account_id: AccountId,
        subaccount_index: SubaccountIndex,
        portfolio_index: PortfolioIndex,
    ) -> Self {
        Self {
            account_id,
            subaccount_index,
            portfolio_index,
        }
    }

    #[inline(always)]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[inline(always)]
    pub const fn subaccount_index(&self) -> SubaccountIndex {
        self.subaccount_index
    }

    #[inline(always)]
    pub const fn portfolio_index(&self) -> PortfolioIndex {
        self.portfolio_index
    }

    /// Returns the `(account_id, subaccount_index)` pair that identifies the owning subaccount.
    #[inline(always)]
    pub const fn subaccount_id(&self) -> (AccountId, SubaccountIndex) {
        (self.account_id, self.subaccount_index)
    }

    /// Checks if two portfolios belong to the same account.
    #[inline(always)]
    pub fn same_account(&self, other: &Self) -> bool {
        self.account_id == other.account_id
    }

    /// Checks if two portfolios belong to the same subaccount.
    #[inline(always)]
    pub fn same_subaccount(&self, other: &Self) -> bool {
        self.account_id == other.account_id && self.subaccount_index == other.subaccount_index
    }

    /// The id's 16 bytes: account, then subaccount, then portfolio, each little-endian.
    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.account_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.subaccount_index.to_le_bytes());
        bytes[12..].copy_from_slice(&self.portfolio_index.to_le_bytes());
        bytes
    }

    /// The id's 16 bytes: account, then subaccount, then portfolio, each big-endian, as the
    /// settlement contract's `abi.encodePacked` lays them out.
    #[inline]
    pub fn to_be_bytes(&self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.account_id.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.subaccount_index.to_be_bytes());
        bytes[12..].copy_from_slice(&self.portfolio_index.to_be_bytes());
        bytes
    }
}

/// PortfolioId is exactly 16 bytes (u64 + u32 + u32), hashed in one write.
impl Hash for PortfolioId {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.to_le_bytes());
    }
}

impl Debug for PortfolioId {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PortfolioId({}:{}:{})",
            self.account_id, self.subaccount_index, self.portfolio_index
        )
    }
}

impl Display for PortfolioId {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.account_id, self.subaccount_index, self.portfolio_index
        )
    }
}

#[cfg(any(test, feature = "test_utils"))]
pub const fn pid(account_id: u64, subaccount_index: u32, portfolio_index: u32) -> PortfolioId {
    let account_id = AccountId::new(account_id);
    let subaccount_index = SubaccountIndex::new(subaccount_index);
    let portfolio_index = PortfolioIndex::new(portfolio_index);
    PortfolioId::new(account_id, subaccount_index, portfolio_index)
}

#[cfg(test)]
mod tests {
    use super::{AggTradeId, SubaccountIndex, SubaccountScope};
    use uuid::Uuid;

    use super::{IdOrigin, MalformedId, MatchId, ParseIdError, RequestId};
    use crate::frame::FrameKind;
    use crate::invariant::Invariant;
    use crate::test_codec::{decode, encode};
    use crate::time::{TimeStamp, TimeStampMillis};

    #[test]
    fn agg_trade_id_first_of_ms_encodes_millis_in_high_bits() {
        // 5 ms + 999_999 ns: the sub-millisecond part must floor away.
        let at = TimeStamp::from_nanos(5_999_999);
        assert_eq!(AggTradeId::first_of_ms(at), AggTradeId(5 << 20));
    }

    #[test]
    fn agg_trade_id_next_increments_within_the_ms() {
        let id = AggTradeId::first_of_ms(TimeStamp::from_nanos(5_000_000));
        assert_eq!(id.next(), AggTradeId((5 << 20) + 1));
    }

    #[test]
    fn agg_trade_id_orders_across_ms_boundaries() {
        // Any id minted in an earlier ms sorts below the first id of a later ms,
        // even after many increments.
        let mut early = AggTradeId::first_of_ms(TimeStamp::from_nanos(5_000_000));
        for _ in 0..100 {
            early = early.next();
        }
        let late = AggTradeId::first_of_ms(TimeStamp::from_nanos(6_000_000));
        assert!(early < late);
    }

    #[test]
    fn agg_trade_id_serializes_as_json_string() {
        // String-encoded (the `match_id` convention): the full 63-bit range is
        // wire-safe without JS number-precision caveats.
        let id = AggTradeId((5 << 20) + 3);
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"5242883\"");
        let back: AggTradeId = serde_json::from_str("\"5242883\"").unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn agg_trade_id_keeps_the_sign_bit_clear_through_the_encoding_horizon() {
        // 43-bit ms + 20-bit index = 63 bits: the top bit stays clear for the
        // encoding's whole life (~year 2248). The horizon's very last id is
        // exactly i64::MAX.
        let horizon = TimeStamp::from_millis((1 << 43) - 1);
        assert_eq!(AggTradeId::last_of_ms(horizon).0, i64::MAX as u64);
    }

    #[test]
    fn from_parts_stamps_timestamp_ms_origin_and_forces_version_bits() {
        // 1ms + 999_999ns: the sub-millisecond part must floor away.
        let at = TimeStamp::from_nanos(1_999_999);
        let id = RequestId::from_parts(at, IdOrigin::Forced, [0xFF; 8]);
        let bytes = id.bytes();

        // 48-bit big-endian ms field.
        assert_eq!(bytes[..6], [0, 0, 0, 0, 0, 1]);
        // Version 7, then the origin in the twelve bits after it.
        assert_eq!(bytes[6], 0x70);
        assert_eq!(bytes[7], 0x03);
        // The entropy fills the rest, with variant 10 forced.
        assert_eq!(bytes[8], 0xBF);
        assert_eq!(bytes[9..], [0xFF; 7]);
        assert_eq!(RequestId::from_bytes(bytes), Ok(id));
        assert_eq!(id.timestamp(), TimeStamp::from_nanos(1_000_000));
        assert_eq!(id.origin(), Some(IdOrigin::Forced));
    }

    /// The origins are numbered as the frame kinds are, and a derived id is none of them.
    #[test]
    fn each_frame_kind_admits_only_ids_of_its_own_origin() {
        let kinds = [FrameKind::Client, FrameKind::Internal, FrameKind::Forced];
        for kind in kinds {
            let origin = IdOrigin::from(kind);
            assert_eq!(origin as u16, kind as u16);
            let id = RequestId::from_parts(TimeStamp::SAMPLE, origin, [0x42; 8]);
            for other in kinds {
                assert_eq!(id.carries_origin_of(other), other == kind);
            }
        }

        for derived in [
            RequestId::from_parts(TimeStamp::SAMPLE, IdOrigin::Derived, [0x42; 8]),
            RequestId::from_int(7),
            RequestId::ZERO,
        ] {
            assert_eq!(derived.origin(), Some(IdOrigin::Derived));
            assert!(kinds.iter().all(|&kind| !derived.carries_origin_of(kind)));
        }
    }

    #[test]
    fn minted_ids_carry_their_origin_and_stay_well_formed() {
        assert_eq!(RequestId::now().origin(), Some(IdOrigin::Client));
        let at_sample = RequestId::new(TimeStamp::SAMPLE);
        assert_eq!(at_sample.origin(), Some(IdOrigin::Client));
        assert_eq!(at_sample.timestamp(), TimeStamp::SAMPLE);

        for origin in [IdOrigin::Internal, IdOrigin::Forced, IdOrigin::Derived] {
            let minted = RequestId::mint(origin);
            assert_eq!(minted.origin(), Some(origin));
            assert_eq!(RequestId::from_bytes(minted.bytes()), Ok(minted));
        }
    }

    /// A stock v7 id fills the origin bits with randomness, which is almost always reserved.
    #[test]
    fn a_reserved_tag_has_no_origin() {
        let mut bytes = RequestId::now().bytes();
        bytes[6] = 0x7A;
        bytes[7] = 0xBC;
        let id = RequestId::from_bytes(bytes).expect("the origin bits are not checked on read");
        assert_eq!(id.origin(), None);
        assert!(!id.carries_origin_of(FrameKind::Client));
    }

    #[test]
    fn zero_is_the_least_well_formed_id() {
        let zero = RequestId::ZERO;
        assert_eq!(zero.to_string(), "00000000-0000-7000-8000-000000000000");
        assert_eq!(RequestId::from_bytes(zero.bytes()), Ok(zero));
        assert_eq!(zero.timestamp(), TimeStamp::from_millis(0));
        assert!(zero < RequestId::from_int(0));
        assert_eq!(MatchId::ZERO.bytes(), zero.bytes());
    }

    #[test]
    fn from_u128_panicking_reads_the_integer_as_the_written_uuid() {
        let value = 0x018f_9a3c_7b2e_7c1a_9f3d_2a4b_6c8d_0e1f;
        let id = RequestId::from_u128_panicking(value);
        assert_eq!(Ok(id), RequestId::from_uuid(Uuid::from_u128(value)));
        assert_eq!(id.to_string(), "018f9a3c-7b2e-7c1a-9f3d-2a4b6c8d0e1f");
        assert_eq!(MatchId::from_u128_panicking(value).bytes(), id.bytes());
    }

    #[test]
    #[should_panic(expected = "not a well-formed v7 id")]
    fn from_u128_panicking_refuses_a_malformed_literal() {
        RequestId::from_u128_panicking(0);
    }

    #[test]
    fn from_int_ids_are_well_formed_and_ordered_by_their_integer() {
        let ids = [0, 1, 255, 256, u32::MAX].map(RequestId::from_int);
        assert!(ids.is_sorted_by(|a, b| a < b));
        for id in ids {
            assert_eq!(RequestId::from_bytes(id.bytes()), Ok(id));
            assert_eq!(id.timestamp(), TimeStamp::SAMPLE);
        }
        assert_eq!(MatchId::from_int(7).bytes(), RequestId::from_int(7).bytes());
    }

    /// The bytes of a well-formed id, and each way of spoiling them.
    fn malformed_ids() -> [([u8; 16], MalformedId); 5] {
        let well_formed =
            RequestId::from_parts(TimeStamp::SAMPLE, IdOrigin::Client, [0x42; 8]).bytes();
        let spoiled = |index: usize, byte: u8| {
            let mut bytes = well_formed;
            bytes[index] = byte;
            bytes
        };
        // The first millisecond that no longer fits a `TimeStamp`.
        let mut too_late = well_formed;
        too_late[..6].copy_from_slice(&(TimeStampMillis::MAX_MILLIS + 1).to_be_bytes()[2..]);
        [
            // v1 and v6 ids carry a timestamp too, but not in the v7 unix-ms prefix.
            (spoiled(6, 0x12), MalformedId::WrongVersion),
            (spoiled(6, 0x62), MalformedId::WrongVersion),
            (spoiled(8, 0x02), MalformedId::WrongVersion),
            (spoiled(8, 0xC2), MalformedId::WrongVersion),
            (too_late, MalformedId::UnreasonableTimestamp),
        ]
    }

    #[test]
    fn the_constructors_refuse_a_malformed_id() {
        assert_eq!(
            RequestId::from_bytes([0; 16]),
            Err(MalformedId::WrongVersion)
        );
        for (bytes, error) in malformed_ids() {
            assert_eq!(RequestId::from_bytes(bytes), Err(error));
            assert_eq!(RequestId::from_uuid(Uuid::from_bytes(bytes)), Err(error));
            assert_eq!(MatchId::from_uuid(Uuid::from_bytes(bytes)), Err(error));
            assert_eq!(
                Uuid::from_bytes(bytes).to_string().parse::<RequestId>(),
                Err(ParseIdError::Malformed(error))
            );
        }
        assert!(matches!(
            "not a uuid".parse::<RequestId>(),
            Err(ParseIdError::NotAUuid(_))
        ));
    }

    /// The last millisecond a `TimeStamp` can hold is still a well-formed id.
    #[test]
    fn the_latest_representable_timestamp_is_well_formed() {
        let latest = TimeStamp::from_millis(TimeStampMillis::MAX_MILLIS);
        let id = RequestId::from_parts(latest, IdOrigin::Client, [0x42; 8]);
        assert_eq!(RequestId::from_bytes(id.bytes()), Ok(id));
        assert_eq!(id.timestamp(), latest);
    }

    #[test]
    fn serde_and_wincode_refuse_a_malformed_id() {
        let id = RequestId::from_parts(TimeStamp::SAMPLE, IdOrigin::Client, [0x42; 8]);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<RequestId>(&json).unwrap(), id);
        assert_eq!(decode::<RequestId>(&encode(&id)).unwrap(), id);
        // The wincode form is the sixteen bytes and nothing else.
        assert_eq!(encode(&id), id.bytes());

        for (bytes, _) in malformed_ids() {
            let json = serde_json::to_string(&Uuid::from_bytes(bytes)).unwrap();
            assert!(serde_json::from_str::<RequestId>(&json).is_err());
            assert!(serde_json::from_str::<MatchId>(&json).is_err());
            assert!(decode::<RequestId>(&bytes).is_err());
            assert!(decode::<MatchId>(&bytes).is_err());
        }
    }

    #[test]
    fn the_wire_form_refuses_a_malformed_id() {
        let id = RequestId::from_parts(TimeStamp::SAMPLE, IdOrigin::Client, [0x42; 8]);
        assert_eq!(RequestId::from_raw(id.bytes()), Some(id));
        for (bytes, _) in malformed_ids() {
            assert_eq!(RequestId::from_raw(bytes), None);
        }
    }

    #[test]
    fn subaccount_scope_from_some_is_pinned() {
        assert_eq!(
            SubaccountScope::from(Some(SubaccountIndex::new(5))),
            SubaccountScope::Pinned(SubaccountIndex::new(5)),
        );
    }

    #[test]
    fn subaccount_scope_from_none_is_unpinned() {
        assert_eq!(SubaccountScope::from(None), SubaccountScope::Unpinned);
    }

    #[test]
    fn subaccount_index_is_some_when_pinned() {
        assert_eq!(
            SubaccountScope::Pinned(SubaccountIndex::new(5)).subaccount_index(),
            Some(SubaccountIndex::new(5)),
        );
    }

    #[test]
    fn subaccount_index_is_none_when_unpinned() {
        assert_eq!(SubaccountScope::Unpinned.subaccount_index(), None);
    }
}

#[cfg(test)]
mod decimal_string_id_tests {
    use super::{AccountId, AggTradeId};
    use crate::serde_checks::assert_decimal_string_id;

    /// Every 64-bit id on the API is a decimal string on JSON, exact at `u64::MAX`, and refuses
    /// a JSON number.
    #[test]
    fn account_and_agg_trade_ids_are_decimal_strings_on_json() {
        assert_decimal_string_id(AccountId::new);
        assert_decimal_string_id(AggTradeId);
    }
}
