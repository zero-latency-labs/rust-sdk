mod ack;
mod status;

pub use ack::{
    AccountCreationAck, Ack, AdminKeyDisableAck, CreationAck, ExchangeAck, KeyAdditionAck,
    PortfolioCreationAck, ScopedKeyRevocationAck, SessionCreationAck, SessionRevocationAck,
    SubaccountCreationAck,
};
pub use status::{
    AccountStatus, Denied, InternalReject, MasterKeyStatus, Reject, SessionStatus, Status,
    VaultOperatorStatus,
};

use crate::requests::RequestBody;
use primitives::id::{AccountId, PortfolioIndex, SubaccountIndex};
use primitives::time::TimeStamp;
use zerocopy::{FromBytes, I32, Immutable, IntoBytes, KnownLayout, LittleEndian, U32, U64};

/// The response to every request. It always contains a status, the time the exchange processed
/// the request and the account's remaining rate-limit quota. There is also a fixed-size field
/// which can contain request-specific information.
///
/// A response is one of:
/// - A *nack*: the exchange did not process the request.
/// - An *ack*: the exchange processed the request. Its [`Status`] says whether the request was
///   applied, rejected or denied.
#[derive(IntoBytes, FromBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct GenericResponse {
    /// The code of the ack's [`Status`], or of the nack.
    pub status: I32<LittleEndian>,
    _pad: u32,
    /// The request's time, in epoch nanoseconds: see [`GenericResponse::processed_at`]. Zero on a
    /// nack.
    processed_at: U64<LittleEndian>,
    /// The request's [`ResponseBody`]: read it with [`GenericResponse::ack`].
    body: [u8; RESPONSE_BODY_LEN],
    /// Remaining rate-limit quota for the account. Filled on acks for requests that place,
    /// replace, reduce or cancel orders (including conditional orders); zero on other acks.
    pub rate_limit: AckRateLimitInfo,
}

impl GenericResponse {
    /// A response that carries `body`. `processed_at` is `None` on a nack.
    pub fn new<B: ResponseBody>(
        status: i32,
        processed_at: Option<TimeStamp>,
        body: B,
        rate_limit: AckRateLimitInfo,
    ) -> Self {
        Self {
            status: I32::new(status),
            _pad: 0,
            processed_at: U64::new(processed_at.map_or(0, |time| time.as_nanos())),
            body: body.to_bytes(),
            rate_limit,
        }
    }

    /// The response that carries `ack`, for a request the exchange processed at `processed_at`.
    pub fn acking<A: Ack>(ack: A, processed_at: TimeStamp, rate_limit: AckRateLimitInfo) -> Self {
        Self {
            status: I32::new(ack.status().code()),
            _pad: 0,
            processed_at: U64::new(processed_at.as_nanos()),
            body: ack.body(),
            rate_limit,
        }
    }

    /// The request's time. The exchange stamps each request with the current time when it sequences
    /// it. `None` on a nack.
    pub fn processed_at(&self) -> Option<TimeStamp> {
        let nanos = self.processed_at.get();
        (nanos != 0).then(|| TimeStamp::from_nanos(nanos))
    }

    /// The ack this response holds, read as an `A`. `None` if the response is a nack, or its
    /// status is not one of `A`'s.
    pub fn ack<A: Ack>(&self) -> Option<A> {
        A::read(Status::from_code(self.status.get())?, self.body)
    }

    /// [`GenericResponse::ack`] of the response to a `T`.
    pub fn ack_for<T: RequestBody>(&self) -> Option<T::Ack> {
        self.ack()
    }

    /// The body of this response, read as a `B`.
    ///
    /// This does not check the status: on a status that carries no `B`, it reads whatever the
    /// bytes hold. Prefer [`GenericResponse::ack`] wherever the request's type is known.
    pub fn body<B: ResponseBody>(&self) -> B {
        B::from_bytes(self.body)
    }
}

/// Bytes a response has for its [`ResponseBody`].
pub const RESPONSE_BODY_LEN: usize = 8;

/// Any extra data the response to a request carries beyond the standard information.
///
/// A body is at most [`RESPONSE_BODY_LEN`] bytes. A response carries the body's bytes followed by
/// zero padding. Thus `from_bytes(body.to_bytes())` is `body`, while `from_bytes(bytes).to_bytes()`
/// drops whatever `bytes` held past the body.
pub trait ResponseBody: FromBytes + IntoBytes + Immutable + Copy {
    /// The body as the response carries it.
    fn to_bytes(self) -> [u8; RESPONSE_BODY_LEN] {
        const { assert!(size_of::<Self>() <= RESPONSE_BODY_LEN) };
        let mut bytes = [0; RESPONSE_BODY_LEN];
        bytes[..size_of::<Self>()].copy_from_slice(self.as_bytes());
        bytes
    }

    /// The body a response carries as `bytes`.
    fn from_bytes(bytes: [u8; RESPONSE_BODY_LEN]) -> Self {
        const { assert!(size_of::<Self>() <= RESPONSE_BODY_LEN) };
        let mut body = Self::new_zeroed();
        body.as_mut_bytes()
            .copy_from_slice(&bytes[..size_of::<Self>()]);
        body
    }
}

/// A response that carries its status alone.
impl ResponseBody for () {}

/// The account a create-or-login request resolved to.
///
/// Carried on [`AccountCreationAck::Created`] and [`AccountCreationAck::CreatedSessionFailed`].
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct CreatedAccount {
    pub account_id: AccountId,
}

impl ResponseBody for CreatedAccount {}

/// The subaccount a [`CreateSubaccount`](crate::CreateSubaccount) allocated, and the main
/// portfolio created with it.
///
/// Carried on [`CreationAck::Created`].
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct CreatedSubaccount {
    pub subaccount_index: SubaccountIndex,
    pub main_portfolio_index: PortfolioIndex,
}

impl ResponseBody for CreatedSubaccount {}

/// The portfolio a [`CreatePortfolio`](crate::CreatePortfolio) allocated.
///
/// Carried on [`CreationAck::Created`].
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct CreatedPortfolio {
    pub portfolio_index: PortfolioIndex,
}

impl ResponseBody for CreatedPortfolio {}

/// What a [`ScheduleCancelAll`](crate::ScheduleCancelAll) found on the portfolio.
///
/// Carried on [`ExchangeAck::Completed`].
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ScheduledCancelAll {
    was_armed: u8,
}

impl ScheduledCancelAll {
    pub fn new(was_armed: bool) -> Self {
        Self {
            was_armed: was_armed.into(),
        }
    }

    /// Whether a dead-man's-switch was already armed on the portfolio.
    pub fn was_armed(&self) -> bool {
        self.was_armed != 0
    }
}

impl ResponseBody for ScheduledCancelAll {}

/// An account's remaining order rate-limit quota, as carried on a [`GenericResponse`].
#[derive(IntoBytes, FromBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct AckRateLimitInfo {
    /// Orders admissible back-to-back right now.
    pub remaining: U32<LittleEndian>,
    /// Seconds (rounded up) until the account's budget is fully recovered.
    pub reset_after_secs: U32<LittleEndian>,
}

impl AckRateLimitInfo {
    /// Whether the response reports a remaining quota, distinguishing it from the all-zero default
    /// when no quota was attached. Unambiguous: an exhausted bucket reads `remaining == 0` with a
    /// non-zero recovery time, so a reported quota is never all-zero.
    pub fn has_quota(&self) -> bool {
        self.remaining.get() != 0 || self.reset_after_secs.get() != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_is_fixed_size_and_round_trips_the_quota() {
        // The response is a fixed-size wire struct; the remaining quota is the trailing 8 bytes.
        assert_eq!(size_of::<GenericResponse>(), 32);
        assert_eq!(size_of::<AckRateLimitInfo>(), 8);
        let response = GenericResponse::new(
            7,
            Some(TimeStamp::from_nanos(42)),
            (),
            AckRateLimitInfo {
                remaining: U32::new(950),
                reset_after_secs: U32::new(12),
            },
        );
        let parsed = GenericResponse::read_from_bytes(response.as_bytes()).expect("parses");
        assert_eq!(parsed.status.get(), 7);
        assert_eq!(parsed.processed_at(), Some(TimeStamp::from_nanos(42)));
        assert_eq!(parsed.rate_limit.remaining.get(), 950);
        assert_eq!(parsed.rate_limit.reset_after_secs.get(), 12);
    }

    /// The little-endian integer a response carrying `body` holds in its body bytes.
    fn result_of(body: impl ResponseBody) -> i64 {
        i64::from_le_bytes(GenericResponse::new(0, None, body, AckRateLimitInfo::default()).body)
    }

    /// Each body took over from an integer packed into those bytes. A reader built before the
    /// bodies still finds that integer.
    #[test]
    fn a_body_is_on_the_wire_as_the_integer_it_replaced() {
        assert_eq!(result_of(()), 0);

        let account_id = AccountId::new(u64::MAX - 1);
        assert_eq!(
            result_of(CreatedAccount { account_id }),
            u64::from(account_id) as i64
        );

        // Subaccount index in the low half, portfolio index in the high half.
        let created = CreatedSubaccount {
            subaccount_index: SubaccountIndex::new(7),
            main_portfolio_index: PortfolioIndex::new(u32::MAX),
        };
        assert_eq!(result_of(created), ((u32::MAX as u64) << 32 | 7) as i64);

        assert_eq!(
            result_of(CreatedPortfolio {
                portfolio_index: PortfolioIndex::new(u32::MAX)
            }),
            u32::MAX as i64
        );

        assert_eq!(result_of(ScheduledCancelAll::new(false)), 0);
        assert_eq!(result_of(ScheduledCancelAll::new(true)), 1);
    }

    #[test]
    fn a_body_reads_back_from_its_response() {
        let created = CreatedSubaccount {
            subaccount_index: SubaccountIndex::new(7),
            main_portfolio_index: PortfolioIndex::new(3),
        };
        let response = GenericResponse::new(0, None, created, AckRateLimitInfo::default());
        assert_eq!(response.body::<CreatedSubaccount>(), created);

        // A response that carries no body reads as the all-zero one.
        let empty = GenericResponse::new(0, None, (), AckRateLimitInfo::default());
        assert!(!empty.body::<ScheduledCancelAll>().was_armed());
    }

    #[test]
    fn absent_quota_is_all_zero() {
        let none = AckRateLimitInfo::default();
        assert_eq!(none.remaining.get(), 0);
        assert_eq!(none.reset_after_secs.get(), 0);
        assert!(none.as_bytes().iter().all(|b| *b == 0));
        assert!(!none.has_quota());
        // An exhausted bucket still recovers, so a reported quota is never all-zero.
        let exhausted = AckRateLimitInfo {
            remaining: U32::new(0),
            reset_after_secs: U32::new(1),
        };
        assert!(exhausted.has_quota());
    }
}
