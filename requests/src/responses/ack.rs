//! The acks the exchange can return for each request.

use super::status::{AccountStatus, Denied, MasterKeyStatus, Reject, SessionStatus, Status};
use super::{CreatedAccount, CreatedPortfolio, CreatedSubaccount, RESPONSE_BODY_LEN, ResponseBody};

/// What the exchange returns after processing a request.
///
/// A request names its ack type, so the exchange can only return a status the request has.
pub trait Ack: Copy {
    /// The statuses this ack can have. For every request a client makes, that is [`Status`].
    ///
    /// A status converts to the code a response carries in its status field, and back.
    type Status: Copy + Into<i32> + TryFrom<i32>;

    /// The status of this ack.
    fn status(&self) -> Self::Status;

    /// The body this ack carries. A response is a fixed-size frame, so a status with no body
    /// carries zeros.
    fn body(&self) -> [u8; RESPONSE_BODY_LEN] {
        [0; RESPONSE_BODY_LEN]
    }

    /// Create an ack for the request with a given `status` and `body`.
    ///
    /// `None` if the request cannot return the given status.
    fn read(status: Self::Status, body: [u8; RESPONSE_BODY_LEN]) -> Option<Self>;
}

/// The ack of a request the exchange applies, rejects or denies. `B` is what the response carries
/// if it is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeAck<B = ()> {
    Completed(B),
    Rejected(Reject),
    Denied(Denied),
}

impl<B: ResponseBody> Ack for ExchangeAck<B> {
    type Status = Status;

    fn status(&self) -> Status {
        match *self {
            Self::Completed(_) => Status::Completed,
            Self::Rejected(reject) => Status::Rejected(reject),
            Self::Denied(denied) => Status::Denied(denied),
        }
    }

    fn body(&self) -> [u8; RESPONSE_BODY_LEN] {
        match *self {
            Self::Completed(body) => body.to_bytes(),
            Self::Rejected(_) | Self::Denied(_) => [0; RESPONSE_BODY_LEN],
        }
    }

    fn read(status: Status, body: [u8; RESPONSE_BODY_LEN]) -> Option<Self> {
        match status {
            Status::Completed => Some(Self::Completed(B::from_bytes(body))),
            Status::Rejected(reject) => Some(Self::Rejected(reject)),
            Status::Denied(denied) => Some(Self::Denied(denied)),
            _ => None,
        }
    }
}

impl<B> From<Denied> for ExchangeAck<B> {
    fn from(denied: Denied) -> Self {
        Self::Denied(denied)
    }
}

/// The ack of a create-or-login request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountCreationAck {
    /// The account exists and the request's session was registered.
    Created(CreatedAccount),
    /// The account exists but the request's session was not registered.
    CreatedSessionFailed(CreatedAccount),
    Rejected,
    /// The signing master key is disabled.
    MasterKeyDisabled,
}

impl Ack for AccountCreationAck {
    type Status = Status;

    fn status(&self) -> Status {
        Status::Account(match self {
            Self::Created(_) => AccountStatus::CreatedWithSession,
            Self::CreatedSessionFailed(_) => AccountStatus::CreatedSessionFailed,
            Self::Rejected => AccountStatus::CreationRejected,
            Self::MasterKeyDisabled => AccountStatus::RejectedMasterKeyDisabled,
        })
    }

    fn body(&self) -> [u8; RESPONSE_BODY_LEN] {
        match *self {
            Self::Created(account) | Self::CreatedSessionFailed(account) => account.to_bytes(),
            Self::Rejected | Self::MasterKeyDisabled => [0; RESPONSE_BODY_LEN],
        }
    }

    fn read(status: Status, body: [u8; RESPONSE_BODY_LEN]) -> Option<Self> {
        let Status::Account(status) = status else {
            return None;
        };
        Some(match status {
            AccountStatus::CreatedWithSession => Self::Created(CreatedAccount::from_bytes(body)),
            AccountStatus::CreatedSessionFailed => {
                Self::CreatedSessionFailed(CreatedAccount::from_bytes(body))
            }
            AccountStatus::CreationRejected => Self::Rejected,
            AccountStatus::RejectedMasterKeyDisabled => Self::MasterKeyDisabled,
        })
    }
}

/// The ack of a request that creates a subaccount or a portfolio. `B` is what the response
/// carries if it is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreationAck<B> {
    Created(B),
    Rejected,
    Denied(Denied),
}

/// The ack of a [`CreateSubaccount`](crate::CreateSubaccount).
pub type SubaccountCreationAck = CreationAck<CreatedSubaccount>;

/// The ack of a [`CreatePortfolio`](crate::CreatePortfolio).
pub type PortfolioCreationAck = CreationAck<CreatedPortfolio>;

impl<B: ResponseBody> Ack for CreationAck<B> {
    type Status = Status;

    fn status(&self) -> Status {
        match *self {
            Self::Created(_) => Status::Completed,
            Self::Rejected => Status::Account(AccountStatus::CreationRejected),
            Self::Denied(denied) => Status::Denied(denied),
        }
    }

    fn body(&self) -> [u8; RESPONSE_BODY_LEN] {
        match *self {
            Self::Created(created) => created.to_bytes(),
            Self::Rejected | Self::Denied(_) => [0; RESPONSE_BODY_LEN],
        }
    }

    fn read(status: Status, body: [u8; RESPONSE_BODY_LEN]) -> Option<Self> {
        match status {
            Status::Completed => Some(Self::Created(B::from_bytes(body))),
            Status::Denied(denied) => Some(Self::Denied(denied)),
            Status::Account(AccountStatus::CreationRejected) => Some(Self::Rejected),
            _ => None,
        }
    }
}

impl<B> From<Denied> for CreationAck<B> {
    fn from(denied: Denied) -> Self {
        Self::Denied(denied)
    }
}

/// The ack of a [`CreateSession`](crate::CreateSession).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCreationAck {
    Created,
    Rejected,
    /// The master key's session cap is full.
    MaxSessions,
}

impl Ack for SessionCreationAck {
    type Status = Status;

    fn status(&self) -> Status {
        match self {
            Self::Created => Status::Completed,
            Self::Rejected => Status::Session(SessionStatus::Rejected),
            Self::MaxSessions => Status::Session(SessionStatus::RejectedMaxSessions),
        }
    }

    fn read(status: Status, _body: [u8; RESPONSE_BODY_LEN]) -> Option<Self> {
        match status {
            Status::Completed => Some(Self::Created),
            Status::Session(status) => Some(match status {
                SessionStatus::Rejected => Self::Rejected,
                SessionStatus::RejectedMaxSessions => Self::MaxSessions,
            }),
            _ => None,
        }
    }
}

/// The ack of a [`RevokeSession`](crate::RevokeSession).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRevocationAck {
    Revoked,
    Rejected,
}

impl Ack for SessionRevocationAck {
    type Status = Status;

    fn status(&self) -> Status {
        match self {
            Self::Revoked => Status::Completed,
            Self::Rejected => Status::Session(SessionStatus::Rejected),
        }
    }

    fn read(status: Status, _body: [u8; RESPONSE_BODY_LEN]) -> Option<Self> {
        match status {
            Status::Completed => Some(Self::Revoked),
            Status::Session(status) => match status {
                SessionStatus::Rejected => Some(Self::Rejected),
                SessionStatus::RejectedMaxSessions => None,
            },
            _ => None,
        }
    }
}

/// The ack of a request that adds a master key to an account, admin or scoped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAdditionAck {
    Added,
    /// The key was on the account, disabled, and is enabled again.
    Reenabled,
    Invalid,
    Denied(Denied),
}

impl Ack for KeyAdditionAck {
    type Status = Status;

    fn status(&self) -> Status {
        match *self {
            Self::Added => Status::Completed,
            Self::Reenabled => Status::MasterKey(MasterKeyStatus::Reenabled),
            Self::Invalid => Status::MasterKey(MasterKeyStatus::RejectedInvalid),
            Self::Denied(denied) => Status::Denied(denied),
        }
    }

    fn read(status: Status, _body: [u8; RESPONSE_BODY_LEN]) -> Option<Self> {
        match status {
            Status::Completed => Some(Self::Added),
            Status::Denied(denied) => Some(Self::Denied(denied)),
            Status::MasterKey(status) => match status {
                MasterKeyStatus::Reenabled => Some(Self::Reenabled),
                MasterKeyStatus::RejectedInvalid => Some(Self::Invalid),
                _ => None,
            },
            _ => None,
        }
    }
}

impl From<Denied> for KeyAdditionAck {
    fn from(denied: Denied) -> Self {
        Self::Denied(denied)
    }
}

/// The ack of a request that disables an admin master key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminKeyDisableAck {
    Disabled,
    Invalid,
    /// A key cannot disable itself.
    SelfDisable,
    /// An account's last admin key cannot be disabled.
    LastKey,
    Denied(Denied),
}

impl Ack for AdminKeyDisableAck {
    type Status = Status;

    fn status(&self) -> Status {
        match *self {
            Self::Disabled => Status::Completed,
            Self::Invalid => Status::MasterKey(MasterKeyStatus::RejectedInvalid),
            Self::SelfDisable => Status::MasterKey(MasterKeyStatus::RejectedSelfDisable),
            Self::LastKey => Status::MasterKey(MasterKeyStatus::RejectedLastKey),
            Self::Denied(denied) => Status::Denied(denied),
        }
    }

    fn read(status: Status, _body: [u8; RESPONSE_BODY_LEN]) -> Option<Self> {
        match status {
            Status::Completed => Some(Self::Disabled),
            Status::Denied(denied) => Some(Self::Denied(denied)),
            Status::MasterKey(status) => match status {
                MasterKeyStatus::RejectedInvalid => Some(Self::Invalid),
                MasterKeyStatus::RejectedSelfDisable => Some(Self::SelfDisable),
                MasterKeyStatus::RejectedLastKey => Some(Self::LastKey),
                MasterKeyStatus::Reenabled => None,
            },
            _ => None,
        }
    }
}

impl From<Denied> for AdminKeyDisableAck {
    fn from(denied: Denied) -> Self {
        Self::Denied(denied)
    }
}

/// The ack of a request that revokes a scoped master key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedKeyRevocationAck {
    Revoked,
    Invalid,
    Denied(Denied),
}

impl Ack for ScopedKeyRevocationAck {
    type Status = Status;

    fn status(&self) -> Status {
        match *self {
            Self::Revoked => Status::Completed,
            Self::Invalid => Status::MasterKey(MasterKeyStatus::RejectedInvalid),
            Self::Denied(denied) => Status::Denied(denied),
        }
    }

    fn read(status: Status, _body: [u8; RESPONSE_BODY_LEN]) -> Option<Self> {
        match status {
            Status::Completed => Some(Self::Revoked),
            Status::Denied(denied) => Some(Self::Denied(denied)),
            Status::MasterKey(MasterKeyStatus::RejectedInvalid) => Some(Self::Invalid),
            _ => None,
        }
    }
}

impl From<Denied> for ScopedKeyRevocationAck {
    fn from(denied: Denied) -> Self {
        Self::Denied(denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::responses::ScheduledCancelAll;
    use primitives::id::{AccountId, PortfolioIndex, SubaccountIndex};
    use strum::IntoEnumIterator;

    /// `ack` reads back from its own status and body.
    fn assert_round_trips<A: Ack<Status = Status> + PartialEq + std::fmt::Debug>(ack: A) {
        assert_eq!(A::read(ack.status(), ack.body()), Some(ack));
    }

    /// An `A` read from a status has that status, so no status reads as the ack of another.
    fn assert_reads_no_status_as_another<A: Ack<Status = Status>>() {
        for status in Status::iter() {
            if let Some(ack) = A::read(status, [0; RESPONSE_BODY_LEN]) {
                assert_eq!(ack.status(), status);
            }
        }
    }

    #[test]
    fn an_ack_reads_back_from_its_status_and_body() {
        let denials = Denied::iter();
        let created_account = CreatedAccount {
            account_id: AccountId::new(u64::MAX - 1),
        };
        let created_subaccount = CreatedSubaccount {
            subaccount_index: SubaccountIndex::new(7),
            main_portfolio_index: PortfolioIndex::new(3),
        };
        let created_portfolio = CreatedPortfolio {
            portfolio_index: PortfolioIndex::new(u32::MAX),
        };

        assert_round_trips(ExchangeAck::Completed(()));
        assert_round_trips(ExchangeAck::Completed(ScheduledCancelAll::new(true)));
        for reject in Reject::iter() {
            assert_round_trips(ExchangeAck::<()>::Rejected(reject));
        }

        assert_round_trips(AccountCreationAck::Created(created_account));
        assert_round_trips(AccountCreationAck::CreatedSessionFailed(created_account));
        assert_round_trips(AccountCreationAck::Rejected);
        assert_round_trips(AccountCreationAck::MasterKeyDisabled);

        assert_round_trips(SubaccountCreationAck::Created(created_subaccount));
        assert_round_trips(SubaccountCreationAck::Rejected);
        assert_round_trips(PortfolioCreationAck::Created(created_portfolio));
        assert_round_trips(PortfolioCreationAck::Rejected);

        assert_round_trips(SessionCreationAck::Created);
        assert_round_trips(SessionCreationAck::Rejected);
        assert_round_trips(SessionCreationAck::MaxSessions);
        assert_round_trips(SessionRevocationAck::Revoked);
        assert_round_trips(SessionRevocationAck::Rejected);

        assert_round_trips(KeyAdditionAck::Added);
        assert_round_trips(KeyAdditionAck::Reenabled);
        assert_round_trips(KeyAdditionAck::Invalid);
        assert_round_trips(AdminKeyDisableAck::Disabled);
        assert_round_trips(AdminKeyDisableAck::Invalid);
        assert_round_trips(AdminKeyDisableAck::SelfDisable);
        assert_round_trips(AdminKeyDisableAck::LastKey);
        assert_round_trips(ScopedKeyRevocationAck::Revoked);
        assert_round_trips(ScopedKeyRevocationAck::Invalid);

        for denied in denials {
            assert_round_trips(ExchangeAck::<()>::Denied(denied));
            assert_round_trips(SubaccountCreationAck::Denied(denied));
            assert_round_trips(PortfolioCreationAck::Denied(denied));
            assert_round_trips(KeyAdditionAck::Denied(denied));
            assert_round_trips(AdminKeyDisableAck::Denied(denied));
            assert_round_trips(ScopedKeyRevocationAck::Denied(denied));
        }
    }

    #[test]
    fn an_ack_does_not_read_from_a_status_its_request_cannot_return() {
        assert_reads_no_status_as_another::<ExchangeAck>();
        assert_reads_no_status_as_another::<AccountCreationAck>();
        assert_reads_no_status_as_another::<SubaccountCreationAck>();
        assert_reads_no_status_as_another::<PortfolioCreationAck>();
        assert_reads_no_status_as_another::<SessionCreationAck>();
        assert_reads_no_status_as_another::<SessionRevocationAck>();
        assert_reads_no_status_as_another::<KeyAdditionAck>();
        assert_reads_no_status_as_another::<AdminKeyDisableAck>();
        assert_reads_no_status_as_another::<ScopedKeyRevocationAck>();

        let body = [0; RESPONSE_BODY_LEN];
        assert_eq!(AccountCreationAck::read(Status::Completed, body), None);
        assert_eq!(
            SessionRevocationAck::read(Status::Session(SessionStatus::RejectedMaxSessions), body),
            None
        );
        assert_eq!(
            ExchangeAck::<()>::read(Status::Session(SessionStatus::Rejected), body),
            None
        );
        assert_eq!(
            ScopedKeyRevocationAck::read(Status::MasterKey(MasterKeyStatus::RejectedLastKey), body),
            None
        );
    }
}
