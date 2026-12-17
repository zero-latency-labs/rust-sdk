//! Time utilities for the trading system.

use std::{
    fmt::{Debug, Display},
    ops::{Add, Mul, Sub},
    time::{Duration as StdDuration, SystemTime, UNIX_EPOCH},
};

use crate::price_and_positions::AccountingError;
#[cfg(any(test, feature = "chrono"))]
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use strum::{EnumIter, FromRepr};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;
use uuid::timestamp::Timestamp as UuidTimestamp;
use wincode::{SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
/// Timestamp in Unix nanoseconds.
///
/// Its default Serde representation is epoch nanoseconds. Wire formats that
/// require milliseconds use TimeStampMillis explicitly.
pub struct TimeStamp(u64);

impl TimeStamp {
    /// Create a new `TimeStamp` from Unix nanoseconds.
    #[inline(always)]
    pub const fn from_nanos(nanos: u64) -> Self {
        TimeStamp(nanos)
    }

    /// Create a new `TimeStamp` from Unix milliseconds.
    ///
    /// Returns the maximum value if the conversion to nanoseconds would overflow.
    #[inline(always)]
    pub const fn from_millis(millis: u64) -> Self {
        TimeStamp(millis.saturating_mul(1_000_000))
    }

    /// Create a new `TimeStamp` from Unix seconds.
    ///
    /// Returns the maximum value if the conversion to nanoseconds would overflow.
    #[inline(always)]
    pub const fn from_seconds(seconds: u64) -> Self {
        TimeStamp::from_nanos(seconds.saturating_mul(1_000_000_000))
    }

    /// Create a new `TimeStamp` representing the current time.
    #[inline]
    pub fn now() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before 1970");
        TimeStamp(now.as_nanos() as u64)
    }

    /// Get the timestamp in Unix nanoseconds.
    #[inline(always)]
    pub fn as_nanos(&self) -> u64 {
        self.0
    }

    /// Get the timestamp in Unix milliseconds.
    ///
    /// Rounds down to the nearest millisecond.
    #[inline(always)]
    pub const fn as_millis_floor(&self) -> u64 {
        self.0 / 1_000_000
    }

    /// The start of the millisecond this timestamp falls in.
    #[inline(always)]
    pub const fn floor_to_millis(&self) -> Self {
        TimeStamp(self.0 - self.0 % 1_000_000)
    }

    /// Get the timestamp in Unix seconds.
    ///
    /// Rounds down to the nearest second.
    #[inline(always)]
    pub fn as_seconds_floor(&self) -> u64 {
        self.0 / 1_000_000_000
    }

    /// Get the timestamp in Unix seconds.
    ///
    /// Rounds up to the next whole second.
    #[inline(always)]
    pub fn as_seconds_ceil(&self) -> u64 {
        self.0.div_ceil(1_000_000_000)
    }

    /// Get the nanosecond component within the current second.
    #[inline(always)]
    pub fn subsec_nanos(&self) -> u32 {
        (self.0 % 1_000_000_000) as u32
    }

    /// Convert to a `chrono::DateTime<Utc>`, truncating sub-second precision.
    ///
    /// Panics if the timestamp is outside the range representable by
    /// `chrono::DateTime<Utc>`.
    #[inline]
    #[cfg(any(test, feature = "chrono"))]
    pub fn to_utc_datetime_floor(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.as_seconds_floor() as i64, 0)
            .expect("TimeStamp out of range for chrono::DateTime<Utc>")
    }

    /// Try to convert to a `chrono::DateTime<Utc>` preserving sub-second precision.
    ///
    /// Returns `None` if the timestamp is outside the range representable by
    /// `chrono::DateTime<Utc>`.
    #[inline]
    #[cfg(any(test, feature = "chrono"))]
    pub fn try_to_utc_datetime(&self) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp(self.as_seconds_floor() as i64, self.subsec_nanos())
    }
}

/// A timestamp serialized as Unix milliseconds.
///
/// The wire-facing companion of [`TimeStamp`]: every timestamp serialized to
/// clients crosses as epoch milliseconds.
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(
    feature = "openapi",
    schema(
        value_type = u64,
        description = "Timestamp in Unix milliseconds.",
        example = 1_700_000_000_000_u64
    )
)]
pub struct TimeStampMillis(TimeStamp);

impl TimeStampMillis {
    /// The largest representable value: `u64::MAX` nanoseconds, floored to milliseconds.
    pub const MAX_MILLIS: u64 = u64::MAX / 1_000_000;

    /// Create from Unix milliseconds.
    ///
    /// Saturates at [`Self::MAX_MILLIS`]. Use [`Self::try_from_millis`] for a value that comes
    /// from a client.
    #[inline(always)]
    pub const fn from_millis(millis: u64) -> Self {
        TimeStampMillis(TimeStamp::from_millis(millis))
    }

    /// Create from Unix milliseconds, returning `None` above
    /// [`Self::MAX_MILLIS`] rather than saturating onto it.
    #[inline(always)]
    pub const fn try_from_millis(millis: u64) -> Option<Self> {
        if millis > Self::MAX_MILLIS {
            None
        } else {
            Some(Self::from_millis(millis))
        }
    }

    /// The current time. Serialization floors it to the millisecond.
    #[inline]
    pub fn now() -> Self {
        TimeStamp::now().into()
    }

    /// Unix milliseconds.
    #[inline(always)]
    pub fn as_millis(&self) -> u64 {
        self.0.as_millis_floor()
    }

    /// The instant as a `chrono::DateTime<Utc>`, preserving sub-millisecond precision carried
    /// over from a [`TimeStamp`].
    ///
    /// Total: the whole `u64` nanosecond range sits inside chrono's.
    #[inline]
    #[cfg(any(test, feature = "chrono"))]
    pub fn to_utc_datetime(&self) -> DateTime<Utc> {
        self.0
            .try_to_utc_datetime()
            .expect("every TimeStamp is in range for chrono::DateTime<Utc>")
    }
}

impl Serialize for TimeStampMillis {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.as_millis().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TimeStampMillis {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let millis = u64::deserialize(deserializer)?;
        Self::try_from_millis(millis).ok_or_else(|| {
            serde::de::Error::custom(format!("Invalid timestamp milliseconds: {millis}"))
        })
    }
}

impl From<TimeStamp> for TimeStampMillis {
    #[inline]
    fn from(ts: TimeStamp) -> Self {
        TimeStampMillis(ts)
    }
}

impl From<TimeStampMillis> for TimeStamp {
    #[inline]
    fn from(ms: TimeStampMillis) -> Self {
        ms.0
    }
}

/// A duration serialized as milliseconds.
///
/// The wire-facing companion of [`Duration`]: durations serialized to clients cross as
/// milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(
    feature = "openapi",
    schema(
        value_type = u64,
        description = "Duration in milliseconds.",
        example = 250_u64
    )
)]
pub struct DurationMillis(Duration);

impl DurationMillis {
    /// Create from milliseconds.
    #[inline(always)]
    pub const fn from_millis(millis: u64) -> Self {
        DurationMillis(Duration::from_millis(millis))
    }

    /// Milliseconds, rounded down.
    #[inline(always)]
    pub fn as_millis(&self) -> u64 {
        self.0.to_millis_floor()
    }
}

impl Serialize for DurationMillis {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.as_millis().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DurationMillis {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        u64::deserialize(deserializer).map(Self::from_millis)
    }
}

impl From<Duration> for DurationMillis {
    #[inline]
    fn from(duration: Duration) -> Self {
        DurationMillis(duration)
    }
}

impl From<DurationMillis> for Duration {
    #[inline]
    fn from(ms: DurationMillis) -> Self {
        ms.0
    }
}

#[cfg(any(test, feature = "test_utils"))]
impl TimeStamp {
    /// A fixed past `TimeStamp` for use in tests and benchmarks (2023-11-14 22:13:20 UTC).
    ///
    /// The exact instant is arbitrary; what matters is that it is stable across runs
    /// and comfortably after the Unix epoch.
    pub const SAMPLE: Self = TimeStamp::from_seconds(1_700_000_000);
}

#[cfg(any(test, feature = "test_utils"))]
impl TimeStampMillis {
    /// [`TimeStamp::SAMPLE`] floored to the millisecond.
    pub const SAMPLE: Self = TimeStampMillis::from_millis(1_700_000_000_000);

    /// True when `v` is plausibly epoch milliseconds from a current wall
    /// clock: after 2023-11-14, and below the nanosecond scale (a regression
    /// to nanoseconds is 10^6 too big and fails the upper bound).
    pub fn is_plausible_wire_value(v: u64) -> bool {
        (1_700_000_000_000..100_000_000_000_000).contains(&v)
    }
}

/// A duration in nanoseconds.
///
/// Usually obtained by subtracting two `TimeStamp`s.
#[derive(Default, PartialEq, Eq, Copy, Clone, Debug, PartialOrd, Ord)] // std stuff
#[derive(Serialize, Deserialize)] // serde stuff
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
pub struct Duration(u64);

impl Duration {
    /// A duration of zero nanoseconds.
    pub const ZERO: Duration = Duration(0);

    /// Create a new `Duration` from nanoseconds.
    #[inline(always)]
    pub const fn from_nanos(nanos: u64) -> Self {
        Duration(nanos)
    }

    /// Create a new `Duration` from milliseconds.
    ///
    /// If the conversion to nanoseconds overflows, return the maximum value.
    #[inline(always)]
    pub const fn from_millis(millis: u64) -> Self {
        Duration(millis.saturating_mul(1_000_000))
    }

    /// Create a new `Duration` from seconds.
    ///
    /// If the conversion to nanoseconds overflows, return the maximum value.
    #[inline(always)]
    pub const fn from_seconds(seconds: u64) -> Self {
        Duration(seconds.saturating_mul(1_000_000_000))
    }

    /// Create a new `Duration` from minutes.
    ///
    /// If the conversion to nanoseconds overflows, return the maximum value.
    #[inline(always)]
    pub const fn from_minutes(minutes: u64) -> Self {
        Self::from_seconds(minutes.saturating_mul(60))
    }

    /// Create a new `Duration` from hours.
    ///
    /// If the conversion to nanoseconds overflows, return the maximum value.
    #[inline(always)]
    pub const fn from_hours(hours: u64) -> Self {
        Self::from_seconds(hours.saturating_mul(60 * 60))
    }

    /// Get the duration in nanoseconds.
    #[inline(always)]
    pub const fn as_nanos(&self) -> u64 {
        self.0
    }

    /// Get the duration in milliseconds.
    ///
    /// Rounds down to the nearest millisecond.
    #[inline(always)]
    pub const fn to_millis_floor(&self) -> u64 {
        self.0 / 1_000_000
    }

    /// Get the timestamp in Unix milliseconds.
    #[inline(always)]
    pub fn as_millis(&self) -> f64 {
        self.0 as f64 / 1_000_000.0
    }

    /// Get the duration in seconds.
    ///
    /// Rounds down to the nearest second.
    #[inline(always)]
    pub fn to_seconds_floor(&self) -> u64 {
        self.0 / 1_000_000_000
    }

    /// Get the duration in seconds.
    ///
    /// Rounds up to the nearest second.
    #[inline(always)]
    pub fn to_seconds_ceil(&self) -> u64 {
        self.0.div_ceil(1_000_000_000)
    }
}

impl Display for TimeStamp {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ns", self.0)
    }
}

impl Add<Duration> for TimeStamp {
    type Output = TimeStamp;

    #[inline(always)]
    fn add(self, rhs: Duration) -> Self::Output {
        TimeStamp(self.0.saturating_add(rhs.0))
    }
}

impl Sub<Duration> for TimeStamp {
    type Output = TimeStamp;

    /// Subtract a `Duration` from a `TimeStamp`, returning a new `TimeStamp`.
    ///
    /// If the `Duration` is greater than the `TimeStamp`, returns a `TimeStamp` of zero.
    #[inline(always)]
    fn sub(self, rhs: Duration) -> Self::Output {
        TimeStamp(self.0.saturating_sub(rhs.0))
    }
}

impl Sub<Duration> for TimeStampMillis {
    type Output = TimeStampMillis;

    /// Subtract a `Duration` from a `TimeStampMillis`, returning a new `TimeStampMillis`.
    ///
    /// If the `Duration` is greater than the `TimeStampMillis`, returns a `TimeStampMillis` of
    /// zero.
    #[inline(always)]
    fn sub(self, rhs: Duration) -> Self::Output {
        TimeStampMillis(self.0 - rhs)
    }
}

impl Sub for TimeStamp {
    type Output = Duration;

    /// Subtract two `TimeStamp`s, returning a `Duration`.
    ///
    /// If the right-hand side is greater than the left-hand side, returns a `Duration` of zero.
    #[inline(always)]
    fn sub(self, rhs: TimeStamp) -> Self::Output {
        Duration(self.0.saturating_sub(rhs.0))
    }
}

impl Mul<u64> for Duration {
    type Output = Duration;

    /// Multiply a `Duration` by a scalar.
    ///
    /// If the multiplication would overflow, returns `Duration` with maximum value.
    #[inline(always)]
    fn mul(self, rhs: u64) -> Self::Output {
        Duration(self.0.saturating_mul(rhs))
    }
}

impl From<Duration> for StdDuration {
    /// Convert `Duration` into standard library `Duration`.
    #[inline(always)]
    fn from(duration: Duration) -> StdDuration {
        StdDuration::from_nanos(duration.0)
    }
}

#[cfg(any(test, feature = "chrono"))]
impl<Tz: TimeZone> From<DateTime<Tz>> for TimeStamp {
    /// Convert `chrono::DateTime` into `TimeStamp`.
    ///
    /// If the time is before the Unix Epoch, returns a `TimeStamp` of zero.
    /// If the time is after July 21, 2554, returns a `TimeStamp` with maximum value.
    #[inline]
    fn from(datetime: DateTime<Tz>) -> TimeStamp {
        // First convert to Utc to get consistent timestamp
        let datetime = datetime.with_timezone(&Utc);

        // Next, extract seconds and nanoseconds and combine into nanoseconds
        let timestamp_secs: u64 = datetime.timestamp().try_into().unwrap_or(0);
        let timestamp_nanos = datetime.timestamp_subsec_nanos() as u64;
        TimeStamp(
            timestamp_secs
                .saturating_mul(1_000_000_000)
                .saturating_add(timestamp_nanos),
        )
    }
}

#[cfg(any(test, feature = "chrono"))]
impl<Tz: TimeZone> From<DateTime<Tz>> for TimeStampMillis {
    /// Convert `chrono::DateTime` into `TimeStampMillis`, flooring to the
    /// millisecond (via [`TimeStamp`]'s clamping conversion).
    #[inline]
    fn from(datetime: DateTime<Tz>) -> TimeStampMillis {
        TimeStamp::from(datetime).into()
    }
}

impl TryFrom<UuidTimestamp> for TimeStamp {
    type Error = AccountingError;

    #[inline]
    fn try_from(value: UuidTimestamp) -> Result<Self, Self::Error> {
        let (seconds, subsec_nanos) = value.to_unix();
        let full_seconds_in_nanos = seconds
            .checked_mul(1_000_000_000)
            .ok_or(AccountingError::ValueOverflow)?;
        let nanos = full_seconds_in_nanos
            .checked_add(subsec_nanos as u64)
            .ok_or(AccountingError::ValueOverflow)?;
        Ok(TimeStamp::from_nanos(nanos))
    }
}

impl From<TimeStamp> for UuidTimestamp {
    #[inline]
    fn from(value: TimeStamp) -> Self {
        let seconds = value.as_seconds_floor();
        let subsec_nanos = (value.0 % 1_000_000_000) as u32;
        UuidTimestamp::from_unix_time(seconds, subsec_nanos, 0, 0)
    }
}

/// A `TimeStamp` paired with an item of any type.
///
/// Derives (Clone, Copy, Debug, ToSchema) and serialization are conditional on T
/// implementing the corresponding trait.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TimeStamped<T> {
    pub item: T,
    /// Full nanosecond precision internally; serialized as epoch milliseconds
    /// (the only JSON consumer is the client wire).
    #[cfg_attr(feature = "openapi", schema(value_type = TimeStampMillis))]
    pub timestamp: TimeStamp,
}

impl<T: Serialize> Serialize for TimeStamped<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct WireTimeStamped<'a, T> {
            #[serde(flatten)]
            item: &'a T,
            timestamp: TimeStampMillis,
        }

        WireTimeStamped {
            item: &self.item,
            timestamp: self.timestamp.into(),
        }
        .serialize(serializer)
    }
}

impl<T> TimeStamped<T> {
    #[inline]
    pub fn new(item: T, timestamp: TimeStamp) -> Self {
        TimeStamped { item, timestamp }
    }

    #[inline]
    pub fn now(item: T) -> TimeStamped<T> {
        TimeStamped {
            item,
            timestamp: TimeStamp::now(),
        }
    }

    /// Returns true if the timestamp of this item is later than the other's.
    #[inline]
    pub fn later_than(&self, other: &Self) -> bool {
        self.timestamp > other.timestamp
    }

    #[inline]
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> TimeStamped<U> {
        TimeStamped {
            item: f(self.item),
            timestamp: self.timestamp,
        }
    }
}

/// A flag indicating the time-in-force / expiry disposition of an order.
///
/// - Immediate-or-Cancel (IOC) orders correspond to `0`.
/// - Fill-or-Kill (FOK) orders correspond to `1`.
/// - No-expiry (GTC) orders correspond to `u64::MAX`.
/// - All other values are Good-Til-Time (GTT): the expiry time in Unix nanoseconds.
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(Serialize, Deserialize)] // serde stuff
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
#[repr(transparent)]
pub struct OrderExpiryFlag(u64);

impl OrderExpiryFlag {
    /// Immediate-or-Cancel: The order expires immediately and will never land on the books.
    pub const IOC: Self = Self(0);

    /// Fill-or-Kill: The order must fill in its entirety on placement or it is cancelled.
    pub const FOK: Self = Self(1);

    /// Good-Til-Cancelled: The order will never expire.
    pub const GTC: Self = Self(u64::MAX);

    /// The expiry timestamp. IOC, FOK, and GTC have no tracked expiry, so they
    /// report `None`; only GTT orders carry a timestamp.
    #[inline]
    pub fn order_expiry_time(&self) -> Option<TimeStamp> {
        if *self == Self::IOC || *self == Self::FOK || *self == Self::GTC {
            None
        } else {
            Some(TimeStamp(self.0))
        }
    }

    /// Construct a "good-till-time" flag expiring at `time`.
    #[inline]
    pub fn gtt(time: TimeStamp) -> Self {
        debug_assert!(time.0 != 0, "Timestamp is `0`. Use OrderExpiryFlag::IOC");
        debug_assert!(time.0 != 1, "Timestamp is `1`. Use OrderExpiryFlag::FOK");
        debug_assert!(
            time.0 != u64::MAX,
            "Timestamp is `u64::MAX`. Use OrderExpiryFlag::GTC"
        );
        Self(time.0)
    }

    #[inline]
    pub fn is_ioc(&self) -> bool {
        *self == Self::IOC
    }

    #[inline]
    pub fn is_fok(&self) -> bool {
        *self == Self::FOK
    }

    #[inline]
    pub fn is_gtc(&self) -> bool {
        *self == Self::GTC
    }

    /// Classify this flag into its time-in-force category.
    #[inline]
    pub fn time_in_force(&self) -> TimeInForce {
        if self.is_ioc() {
            TimeInForce::Ioc
        } else if self.is_fok() {
            TimeInForce::Fok
        } else if self.is_gtc() {
            TimeInForce::Gtc
        } else {
            TimeInForce::Gtt
        }
    }

    /// Little-endian byte encoding of the underlying value.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    /// Reconstructs an `OrderExpiryFlag` from its little-endian byte encoding.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 8]) -> Self {
        Self(u64::from_le_bytes(bytes))
    }
}

/// The time-in-force category of an order.
#[repr(u8)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(SchemaWrite, SchemaRead)] // wincode stuff
#[derive(EnumIter, FromRepr)] // strum stuff
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TimeInForce {
    /// Good-till-cancelled: the order rests until cancelled.
    #[default]
    Gtc = 0,
    /// Good-till-time: the order rests until the time value in **seconds** since the Unix
    /// epoch.
    Gtt = 1,
    /// Time-to-live: the order rests for the time value in **milliseconds** from when the
    /// engine processes it.
    Ttl = 2,
    /// Immediate-or-cancel: any unfilled remainder is cancelled; the order never rests.
    Ioc = 3,
    /// Fill-or-kill: the order fills in full immediately or is cancelled in full.
    Fok = 4,
}

impl TimeInForce {
    /// Whether an order under this policy can rest on the book, rather than being resolved
    /// entirely at submission.
    pub const fn can_rest(self) -> bool {
        match self {
            TimeInForce::Gtc | TimeInForce::Gtt | TimeInForce::Ttl => true,
            TimeInForce::Ioc | TimeInForce::Fok => false,
        }
    }

    /// Whether this policy carries a deadline.
    pub const fn is_timed(self) -> bool {
        match self {
            TimeInForce::Ttl | TimeInForce::Gtt => true,
            TimeInForce::Gtc | TimeInForce::Ioc | TimeInForce::Fok => false,
        }
    }
}

/// A flag indicating the expiry time for a session key.
///
/// - Non-expiring (GTC) session keys correspond to `u64::MAX`.
/// - All other values are treated as the expiry time (Unix nanoseconds).
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(Serialize, Deserialize)] // serde stuff
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
#[repr(transparent)]
pub struct SessionExpiryFlag(u64);

impl SessionExpiryFlag {
    /// The session will only expire if cancelled.
    pub const GTC: Self = Self(u64::MAX);

    /// The expiry timestamp for a *session key*. Only GTC means "never expires";
    /// every other value carries a concrete expiry time.
    #[inline]
    pub fn session_expiry_time(&self) -> Option<TimeStamp> {
        if *self == Self::GTC {
            None
        } else {
            Some(TimeStamp(self.0))
        }
    }

    /// Construct a "good-till-time" flag expiring at `time`.
    #[inline]
    pub fn gtt(time: TimeStamp) -> Self {
        debug_assert!(
            time.0 != u64::MAX,
            "Timestamp is `u64::MAX`. Use SessionExpiryFlag::GTC"
        );
        Self(time.0)
    }

    #[inline]
    pub fn is_gtc(&self) -> bool {
        *self == Self::GTC
    }

    /// Whether the deadline has passed as of `now`. Valid through the deadline inclusive, and
    /// GTC (`u64::MAX`) never expires; both fall out of the single comparison.
    #[inline]
    pub fn is_expired(&self, now: TimeStamp) -> bool {
        self.0 < now.0
    }

    /// Little-endian byte encoding of the underlying value.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    /// Big-endian byte encoding, for ABI-style (EIP-712) uint encoding.
    #[inline]
    pub const fn to_be_bytes(&self) -> [u8; 8] {
        self.0.to_be_bytes()
    }
}

/// A session expiry as carried in signed request bodies: Unix milliseconds,
/// with `u64::MAX` meaning the session never expires (GTC).
///
/// The wire form of a session expiry. It converts to the nanosecond [`SessionExpiryFlag`] once,
/// where a request body is read.
#[derive(IntoBytes, KnownLayout, Immutable)] // zerocopy stuff; decoded through `Invariant` to enforce `from_wire`
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
#[repr(transparent)]
pub struct SessionExpiryMillis(u64);

impl SessionExpiryMillis {
    /// The session will only expire if cancelled.
    pub const GTC: Self = Self(u64::MAX);

    /// Construct a "good-till-time" expiry at `time`.
    #[inline]
    pub fn gtt(time: TimeStampMillis) -> Self {
        debug_assert!(
            time.as_millis() != u64::MAX,
            "Timestamp is `u64::MAX`. Use SessionExpiryMillis::GTC"
        );
        Self(time.as_millis())
    }

    #[inline]
    pub fn is_gtc(&self) -> bool {
        *self == Self::GTC
    }

    /// The checked wire form: `u64::MAX` is GTC, and a finite value must fit the engine
    /// timestamp. Anything above [`TimeStampMillis::MAX_MILLIS`] would saturate onto the GTC
    /// sentinel when converted, turning a supposedly expiring session into one that never
    /// expires, so it is refused at decode time instead.
    #[inline]
    pub const fn from_wire(raw: u64) -> Option<Self> {
        if raw == u64::MAX || raw <= TimeStampMillis::MAX_MILLIS {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Whether the deadline has passed as of `now`; GTC never expires.
    #[inline]
    pub fn is_expired(&self, now: TimeStamp) -> bool {
        SessionExpiryFlag::from(*self).is_expired(now)
    }

    /// Little-endian byte encoding of the underlying value.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    /// Big-endian byte encoding, for ABI-style (EIP-712) uint encoding.
    #[inline]
    pub const fn to_be_bytes(&self) -> [u8; 8] {
        self.0.to_be_bytes()
    }
}

impl From<SessionExpiryMillis> for SessionExpiryFlag {
    #[inline]
    fn from(wire: SessionExpiryMillis) -> Self {
        if wire.is_gtc() {
            Self::GTC
        } else {
            Self::gtt(TimeStamp::from_millis(wire.0))
        }
    }
}

/// A flag indicating the expiry time for a conditional order.
///
/// - Non-expiring (GTC) conditional orders correspond to `u64::MAX`.
/// - All other values are treated as the expiry time (Unix nanoseconds).
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(Serialize, Deserialize)] // serde stuff
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
#[repr(transparent)]
pub struct ConditionalOrderExpiryFlag(u64);

impl ConditionalOrderExpiryFlag {
    /// The conditional order will only expire if cancelled.
    pub const GTC: Self = Self(u64::MAX);

    /// The expiry timestamp. GTC means "never expires"; every other value
    /// carries a concrete expiry time.
    #[inline]
    pub fn expiry_time(&self) -> Option<TimeStamp> {
        if *self == Self::GTC {
            None
        } else {
            Some(TimeStamp(self.0))
        }
    }

    /// Construct a "good-till-time" flag expiring at `time`.
    #[inline]
    pub fn gtt(time: TimeStamp) -> Self {
        debug_assert!(
            time.0 != u64::MAX,
            "Timestamp is `u64::MAX`. Use ConditionalOrderExpiryFlag::GTC"
        );
        Self(time.0)
    }

    #[inline]
    pub fn is_gtc(&self) -> bool {
        *self == Self::GTC
    }
}

/// Convert an optional Unix-millisecond timestamp into `Option<DateTime<Utc>>`, invoking
/// `err` (with the offending value) when the millis aren't a valid Unix time.
#[cfg(any(test, feature = "chrono"))]
pub fn parse_optional_unix_millis<E>(
    ms: Option<i64>,
    err: impl FnOnce(i64) -> E,
) -> Result<Option<DateTime<Utc>>, E> {
    ms.map(|v| DateTime::<Utc>::from_timestamp_millis(v).ok_or_else(|| err(v)))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_now_is_monotonically_non_decreasing() {
        let t1 = TimeStamp::now();
        let t2 = TimeStamp::now();
        assert!(t2 >= t1, "second timestamp should be >= first");
    }

    #[test]
    fn order_flag_time_in_force_classification() {
        assert_eq!(OrderExpiryFlag::IOC.time_in_force(), TimeInForce::Ioc);
        assert_eq!(OrderExpiryFlag::FOK.time_in_force(), TimeInForce::Fok);
        assert_eq!(OrderExpiryFlag::GTC.time_in_force(), TimeInForce::Gtc);
        assert_eq!(
            OrderExpiryFlag::gtt(TimeStamp::from_seconds(1_000)).time_in_force(),
            TimeInForce::Gtt
        );
    }

    #[test]
    fn timestamp_from_nanos_roundtrip() {
        let nanos = 1_234_567_890_123_456_789u64;
        let ts = TimeStamp::from_nanos(nanos);
        assert_eq!(ts.as_nanos(), nanos);
    }

    #[test]
    fn timestamp_serde_is_nanoseconds_and_lossless() {
        let ts = TimeStamp::from_nanos(1_700_000_000_123_456_789);
        let json = serde_json::to_value(ts).unwrap();
        assert_eq!(json, serde_json::json!(1_700_000_000_123_456_789_u64));
        let decoded: TimeStamp = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, ts);
    }

    #[test]
    fn timestamp_millis_wrapper_preserves_precision_and_renders_millis() {
        let ts = TimeStamp::from_nanos(1_700_000_000_123_456_789);
        let ms = TimeStampMillis::from(ts);
        assert_eq!(ms.as_millis(), 1_700_000_000_123);
        assert_eq!(TimeStamp::from(ms), ts);
        assert_eq!(
            serde_json::to_value(ms).unwrap(),
            serde_json::json!(1_700_000_000_123_u64)
        );
    }

    #[test]
    fn timestamp_millis_serde_is_symmetric() {
        let ms = TimeStampMillis::from_millis(1_700_000_000_123);
        let json = serde_json::to_value(ms).unwrap();
        assert_eq!(json, serde_json::json!(1_700_000_000_123_u64));
        let back: TimeStampMillis = serde_json::from_value(json).unwrap();
        assert_eq!(back, ms);
    }

    /// `MAX_MILLIS` is the last value the nanosecond representation holds without saturating, so
    /// it must round-trip while the millisecond above it has no representation.
    #[test]
    fn timestamp_millis_max_is_the_last_representable_millisecond() {
        let max = TimeStampMillis::try_from_millis(TimeStampMillis::MAX_MILLIS)
            .expect("MAX_MILLIS is representable");
        assert_eq!(max.as_millis(), TimeStampMillis::MAX_MILLIS);
        assert_eq!(
            TimeStampMillis::try_from_millis(TimeStampMillis::MAX_MILLIS + 1),
            None
        );
    }

    /// `TimeStamp::from_millis` saturates, so an unchecked conversion maps every out-of-range
    /// millisecond onto the same instant. `try_from_millis` must reject them instead.
    #[test]
    fn timestamp_millis_try_from_millis_rejects_what_would_saturate() {
        assert_eq!(TimeStampMillis::try_from_millis(u64::MAX), None);
        assert_eq!(
            TimeStampMillis::from_millis(u64::MAX),
            TimeStampMillis::from_millis(TimeStampMillis::MAX_MILLIS + 1),
            "from_millis saturates, which is what try_from_millis exists to catch"
        );
    }

    /// A deserializer that saturated would silently accept an out-of-range bound as the far
    /// future. It must fail, and the error must name the value the client sent.
    #[test]
    fn timestamp_millis_deserialize_rejects_an_unrepresentable_value() {
        let err = serde_json::from_value::<TimeStampMillis>(serde_json::json!(u64::MAX))
            .expect_err("u64::MAX milliseconds is not representable");
        assert!(err.to_string().contains(&u64::MAX.to_string()), "{err}");
    }

    /// The bound itself still deserializes: the rejection starts one millisecond above it.
    #[test]
    fn timestamp_millis_deserialize_accepts_the_maximum() {
        let max = serde_json::from_value::<TimeStampMillis>(serde_json::json!(
            TimeStampMillis::MAX_MILLIS
        ))
        .expect("MAX_MILLIS is representable");
        assert_eq!(max.as_millis(), TimeStampMillis::MAX_MILLIS);
    }

    /// Every representable `TimeStampMillis` converts to a `chrono` datetime, so the conversion
    /// needs no fallible variant: `MAX_MILLIS` is far inside chrono's range.
    #[test]
    fn timestamp_millis_to_utc_datetime_is_total() {
        let max = TimeStampMillis::from_millis(TimeStampMillis::MAX_MILLIS);
        assert_eq!(
            max.to_utc_datetime().timestamp_millis() as u64,
            TimeStampMillis::MAX_MILLIS
        );
        assert_eq!(
            TimeStampMillis::from_millis(1_700_000_000_123).to_utc_datetime(),
            DateTime::from_timestamp_millis(1_700_000_000_123).expect("in range")
        );
    }

    #[test]
    fn timestamped_serializes_timestamp_as_floored_millis() {
        #[derive(Serialize)]
        struct Item {
            v: u32,
        }

        let stamped = TimeStamped::new(
            Item { v: 7 },
            TimeStamp::from_nanos(1_700_000_000_123_456_789),
        );
        let json = serde_json::to_value(&stamped).unwrap();
        assert_eq!(json["v"], 7);
        assert_eq!(json["timestamp"], serde_json::json!(1_700_000_000_123_u64));
    }

    #[test]
    fn timestamp_as_millis() {
        let nanos = 5_000_000_000u64; // 5 seconds in nanos
        let ts = TimeStamp::from_nanos(nanos);
        assert_eq!(ts.as_millis_floor(), 5_000); // 5000 milliseconds
    }

    #[test]
    fn floor_to_millis_drops_the_part_of_a_millisecond() {
        let start = TimeStamp::from_millis(5_000);
        assert_eq!(start.floor_to_millis(), start);
        assert_eq!(
            TimeStamp::from_nanos(5_000_999_999).floor_to_millis(),
            start
        );

        let last = TimeStamp::from_nanos(u64::MAX);
        assert_eq!(
            last.floor_to_millis(),
            TimeStamp::from_millis(last.as_millis_floor())
        );
    }

    #[test]
    fn to_utc_datetime_preserves_sub_second() {
        // 2 seconds + 123_456_789 ns.
        let ts = TimeStamp::from_nanos(2_123_456_789);
        let dt = ts.try_to_utc_datetime().expect("timestamp should convert");
        assert_eq!(ts.subsec_nanos(), 123_456_789);
        assert_eq!(dt.timestamp(), 2);
        assert_eq!(dt.timestamp_subsec_nanos(), 123_456_789);

        // The floor variant drops the sub-second component.
        assert_eq!(ts.to_utc_datetime_floor().timestamp_subsec_nanos(), 0);
    }

    #[test]
    fn to_utc_datetime_keeps_same_second_events_distinct() {
        // Two fills 400ms apart within the same second must stay distinguishable;
        // this is why fills/orders must NOT use the second-flooring converter.
        let a = TimeStamp::from_nanos(5_000_000_000);
        let b = TimeStamp::from_nanos(5_400_000_000);
        assert_ne!(a.try_to_utc_datetime(), b.try_to_utc_datetime());
        // Flooring collapses them to the same instant (the bug we avoid).
        assert_eq!(a.to_utc_datetime_floor(), b.to_utc_datetime_floor());
    }

    #[test]
    fn uuid_timestamp_conversions() {
        // Test roundtrip: TimeStamp -> uuid::Timestamp -> TimeStamp
        let original = TimeStamp::from_nanos(1_234_567_890_123_456_789);
        let uuid_ts: UuidTimestamp = original.into();
        let recovered: TimeStamp = uuid_ts.try_into().unwrap();
        assert_eq!(original, recovered);

        // Test with a timestamp that has no subsecond component
        let whole_seconds = TimeStamp::from_nanos(5_000_000_000);
        let uuid_ts: UuidTimestamp = whole_seconds.into();
        let recovered: TimeStamp = uuid_ts.try_into().unwrap();
        assert_eq!(whole_seconds, recovered);

        // Test with the epoch (zero).
        let zero = TimeStamp::from_nanos(0);
        let uuid_ts: UuidTimestamp = zero.into();
        let recovered: TimeStamp = uuid_ts.try_into().unwrap();
        assert_eq!(zero, recovered);

        // Test with the maximum value.
        let never = TimeStamp::from_nanos(u64::MAX);
        let uuid_ts: UuidTimestamp = never.into();
        let recovered: TimeStamp = uuid_ts.try_into().unwrap();
        assert_eq!(never, recovered);
    }

    #[test]
    fn order_expiry_time_is_none_for_ioc_fok_and_gtc() {
        // Orders: IOC, FOK, and GTC have no expiry timestamp to track.
        assert_eq!(OrderExpiryFlag::IOC.order_expiry_time(), None);
        assert_eq!(OrderExpiryFlag::FOK.order_expiry_time(), None);
        assert_eq!(OrderExpiryFlag::GTC.order_expiry_time(), None);

        // GTT carries its timestamp through unchanged.
        let t = TimeStamp::from_seconds(1_000);
        assert_eq!(OrderExpiryFlag::gtt(t).order_expiry_time(), Some(t));
    }

    #[test]
    fn order_ioc_fok_and_gtc_predicates() {
        assert!(OrderExpiryFlag::IOC.is_ioc());
        assert!(!OrderExpiryFlag::IOC.is_gtc());

        assert!(OrderExpiryFlag::FOK.is_fok());
        assert!(!OrderExpiryFlag::FOK.is_ioc());
        assert!(!OrderExpiryFlag::FOK.is_gtc());

        assert!(OrderExpiryFlag::GTC.is_gtc());
        assert!(!OrderExpiryFlag::GTC.is_ioc());

        let gtt = OrderExpiryFlag::gtt(TimeStamp::from_seconds(1_000));
        assert!(!gtt.is_ioc());
        assert!(!gtt.is_fok());
        assert!(!gtt.is_gtc());
    }

    #[test]
    fn session_expiry_time_is_none_only_for_gtc() {
        // Sessions: only GTC means "never expires".
        assert_eq!(SessionExpiryFlag::GTC.session_expiry_time(), None);

        // GTT carries its timestamp through unchanged.
        let t = TimeStamp::from_seconds(1_000);
        assert_eq!(SessionExpiryFlag::gtt(t).session_expiry_time(), Some(t));
    }

    #[test]
    fn session_gtc_predicates() {
        assert!(SessionExpiryFlag::GTC.is_gtc());

        let gtt = SessionExpiryFlag::gtt(TimeStamp::from_seconds(1_000));
        assert!(!gtt.is_gtc());
    }

    #[test]
    fn conditional_order_expiry_time_is_none_only_for_gtc() {
        assert_eq!(ConditionalOrderExpiryFlag::GTC.expiry_time(), None);

        let t = TimeStamp::from_seconds(1_000);
        assert_eq!(ConditionalOrderExpiryFlag::gtt(t).expiry_time(), Some(t));
    }

    #[test]
    fn conditional_order_gtc_predicates() {
        assert!(ConditionalOrderExpiryFlag::GTC.is_gtc());

        let gtt = ConditionalOrderExpiryFlag::gtt(TimeStamp::from_seconds(1_000));
        assert!(!gtt.is_gtc());
    }

    /// Signed request bodies carry a session expiry in epoch milliseconds; the engine keeps its
    /// nanosecond flag, so the wire type converts into it exactly once.
    #[test]
    fn session_expiry_millis_converts_to_the_engine_flag() {
        let wire = SessionExpiryMillis::gtt(TimeStampMillis::from_millis(1_700_000_000_123));
        assert_eq!(
            SessionExpiryFlag::from(wire).session_expiry_time(),
            Some(TimeStamp::from_millis(1_700_000_000_123))
        );
        assert_eq!(
            SessionExpiryFlag::from(SessionExpiryMillis::GTC),
            SessionExpiryFlag::GTC
        );
        assert_eq!(wire.to_bytes(), 1_700_000_000_123_u64.to_le_bytes());
        assert!(wire.is_expired(TimeStamp::from_millis(1_700_000_000_124)));
        assert!(!wire.is_expired(TimeStamp::from_millis(1_700_000_000_123)));
    }

    /// A finite expiry past the engine timestamp's range would saturate onto the GTC sentinel,
    /// so the wire form refuses it; `u64::MAX` itself is GTC.
    #[test]
    fn session_expiry_millis_refuses_unrepresentable_finite_values() {
        assert_eq!(
            SessionExpiryMillis::from_wire(u64::MAX),
            Some(SessionExpiryMillis::GTC)
        );
        assert!(SessionExpiryMillis::from_wire(TimeStampMillis::MAX_MILLIS).is_some());
        assert!(SessionExpiryMillis::from_wire(TimeStampMillis::MAX_MILLIS + 1).is_none());
        assert!(SessionExpiryMillis::from_wire(u64::MAX - 1).is_none());
    }
}
