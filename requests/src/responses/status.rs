//! The status codes an [`Ack`](super::Ack) puts in a response's status field.
//!
//! Each family of statuses has a range of codes of its own, so no statuses share a code:
//!
//! | Codes     | Family                                           |
//! |-----------|--------------------------------------------------|
//! | 0         | [`Status::Completed`]                            |
//! | 1–99      | Nacks: the exchange did not process the request. |
//! | 100–199   | [`Denied`]                                       |
//! | 200–299   | [`MasterKeyStatus`]                              |
//! | 300–399   | [`SessionStatus`]                                |
//! | 400–499   | [`AccountStatus`]                                |
//! | 1000–1999 | [`Reject`]                                       |
//!
//! A client request can return any status below 2000. The codes from 2000 up are reserved for
//! internal use.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use strum::{EnumIter, FromRepr, IntoEnumIterator};

/// The status of an [`Ack`](super::Ack): what the exchange did with a request it processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The exchange applied the request.
    Completed,
    /// The exchange rejected the request.
    Rejected(Reject),
    /// The signer may not make the request.
    Denied(Denied),
    MasterKey(MasterKeyStatus),
    Session(SessionStatus),
    Account(AccountStatus),
    /// The exchange rejected a request one of its own services made.
    InternalRejected(InternalReject),
    VaultOperator(VaultOperatorStatus),
}

impl Status {
    const COMPLETED: i32 = 0;

    /// The code this status puts in a response's status field.
    pub const fn code(self) -> i32 {
        match self {
            Self::Completed => Self::COMPLETED,
            Self::Rejected(reject) => reject as i32,
            Self::Denied(denied) => denied as i32,
            Self::MasterKey(status) => status as i32,
            Self::Session(status) => status as i32,
            Self::Account(status) => status as i32,
            Self::InternalRejected(reject) => reject as i32,
            Self::VaultOperator(status) => status as i32,
        }
    }

    /// The status `code` names. `None` for a nack's code, or a code this build does not know.
    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            Self::COMPLETED => Some(Self::Completed),
            100..=199 => Denied::from_repr(code).map(Self::Denied),
            200..=299 => MasterKeyStatus::from_repr(code).map(Self::MasterKey),
            300..=399 => SessionStatus::from_repr(code).map(Self::Session),
            400..=499 => AccountStatus::from_repr(code).map(Self::Account),
            1000..=1999 => Reject::from_repr(code).map(Self::Rejected),
            2000..=2099 => InternalReject::from_repr(code).map(Self::InternalRejected),
            2100..=2199 => VaultOperatorStatus::from_repr(code).map(Self::VaultOperator),
            _ => None,
        }
    }

    /// The name of this status in the public API.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Completed => "request_completed",
            Self::Rejected(reject) => reject.label(),
            Self::Denied(denied) => denied.label(),
            Self::MasterKey(status) => status.label(),
            Self::Session(status) => status.label(),
            Self::Account(status) => status.label(),
            Self::InternalRejected(reject) => reject.label(),
            Self::VaultOperator(status) => status.label(),
        }
    }

    /// Whether the exchange applied the request.
    pub const fn is_success(self) -> bool {
        match self {
            Self::Completed => true,
            Self::Rejected(_) | Self::Denied(_) | Self::InternalRejected(_) => false,
            Self::MasterKey(status) => status.is_success(),
            Self::Session(status) => status.is_success(),
            Self::Account(status) => status.is_success(),
            Self::VaultOperator(status) => status.is_success(),
        }
    }

    /// The status the public API names `label`.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::iter().find(|status| status.label() == label)
    }

    /// An iterator over every status.
    pub fn iter() -> impl Iterator<Item = Self> {
        std::iter::once(Self::Completed)
            .chain(Reject::iter().map(Self::Rejected))
            .chain(Denied::iter().map(Self::Denied))
            .chain(MasterKeyStatus::iter().map(Self::MasterKey))
            .chain(SessionStatus::iter().map(Self::Session))
            .chain(AccountStatus::iter().map(Self::Account))
            .chain(InternalReject::iter().map(Self::InternalRejected))
            .chain(VaultOperatorStatus::iter().map(Self::VaultOperator))
    }
}

/// A status is its [`label`](Status::label) in the public API.
impl Serialize for Status {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.label())
    }
}

impl<'de> Deserialize<'de> for Status {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let label = String::deserialize(deserializer)?;
        Self::from_label(&label)
            .ok_or_else(|| de::Error::custom(format_args!("unknown status `{label}`")))
    }
}

/// Why the exchange rejected a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr, EnumIter)]
#[repr(i32)]
pub enum Reject {
    // Any request.
    InvalidPortfolioId = 1000,
    /// The request triggered an error that should be considered unreachable.
    Unreachable = 1001,

    // The market's status does not allow the request.
    MarketHalted = 1100,
    MarketPostOnly = 1101,
    // 1102 and 1103 are free for `MarketUnstable` and `MarketActive`. No request is rejected
    // for either status today.
    /// The request could not be completed as the market is `Closed`.
    MarketClosed = 1104,

    // What the request asks for is not valid.
    InvalidPrice = 1200,
    InvalidSize = 1201,
    /// The order size was zero.
    SizeZero = 1202,
    /// The order price is not a whole multiple of the market's tick size.
    PriceNotTickAligned = 1203,
    /// The order size is not a whole (nonzero) multiple of the market's step size.
    SizeNotStepAligned = 1204,
    /// The order size is smaller than the minimum notional and the order is not a reduce only
    /// order that closes the whole position.
    NotionalBelowMinimum = 1205,
    /// The order carried an invalid set of flags (e.g. post-only combined with an IOC/FOK expiry).
    InvalidOrderFlags = 1206,
    /// The order asked for more than the protocol's maximum slippage.
    SlippageExceedsMaximum = 1207,
    /// A dead-man's-switch arm named a ttl beyond the allowed maximum.
    InvalidTtl = 1208,
    /// A cash transfer was rejected because the source and destination portfolios are identical.
    SelfTransfer = 1209,

    // The order book, or an order already on it.
    /// The order was not found in the order book.
    OrderNotFound = 1300,
    /// In an order update, the order on the books did not have the expected size.
    SizeNotEqual = 1301,
    /// A reduce-by-shortfall replacement's shortfall consumed the entire new order.
    ReplacementOverfilled = 1302,
    /// A post-only order that would have taken liquidity (crossed the book) was rejected.
    PostOnlyWouldCrossBook = 1303,
    /// The fill-or-kill order could not be filled entirely due to insufficient liquidity
    /// and so was rejected.
    FOKNotFullyFilledLowLiquidity = 1304,

    // What the portfolio can support: margin, free equity, cash, position and open interest.
    /// The portfolio's margin cannot support the request.
    InsufficientMargin = 1400,
    /// The withdrawal was rejected because the portfolio does not have enough free equity.
    InsufficientFreeEquity = 1401,
    /// The paying portfolio has insufficient cash.
    InsufficientCash = 1402,
    /// The portfolio has no position to support the request, e.g. a reduce-only order with
    /// nothing to reduce.
    InsufficientPosition = 1403,
    /// The order would open more position than the market's open-interest cap has room for.
    OpenInterestCapExceeded = 1404,

    // Conditional orders.
    /// The per-portfolio conditional order limit has been reached.
    MaxConditionalOrdersExceeded = 1500,
    /// The trigger condition is already satisfied by the current mark price.
    TriggerAlreadySatisfied = 1501,
    /// The conditional order was triggered and is sitting on the book as a limit order.
    OrderOnBooks = 1502,
    /// The conditional order's valid_until timestamp is in the past.
    ConditionalOrderExpired = 1503,
    /// The conditional order's trigger is invalid (zero trigger price or zero trailing offset).
    InvalidTrigger = 1504,

    // The vault.
    /// A vault deposit was rejected because the vault's NAV could not be accurately estimated: it
    /// holds too much exposure to markets with stale mark prices.
    VaultNavUncertain = 1600,
    /// The withdrawal has asked for more shares than the account holds.
    InsufficientShares = 1601,
    /// The requested max slippage for a vault withdrawal was unable to be met.
    VaultSlippageExceeded = 1602,
}

impl Reject {
    const fn label(self) -> &'static str {
        match self {
            Self::InvalidPortfolioId => "rejected_invalid_portfolio_id",
            Self::Unreachable => "rejected_unreachable",
            Self::MarketHalted => "rejected_market_halted",
            Self::MarketPostOnly => "rejected_market_post_only",
            Self::MarketClosed => "rejected_market_closed",
            Self::InvalidPrice => "rejected_invalid_price",
            Self::InvalidSize => "rejected_invalid_size",
            Self::SizeZero => "rejected_size_zero",
            Self::PriceNotTickAligned => "rejected_price_not_tick_aligned",
            Self::SizeNotStepAligned => "rejected_size_not_step_aligned",
            Self::NotionalBelowMinimum => "rejected_notional_below_minimum",
            Self::InvalidOrderFlags => "rejected_invalid_order_flags",
            Self::SlippageExceedsMaximum => "rejected_slippage_exceeds_maximum",
            Self::InvalidTtl => "rejected_invalid_ttl",
            Self::SelfTransfer => "rejected_self_transfer",
            Self::OrderNotFound => "rejected_order_not_found",
            Self::SizeNotEqual => "rejected_size_not_equal",
            Self::ReplacementOverfilled => "rejected_replacement_overfilled",
            Self::PostOnlyWouldCrossBook => "rejected_post_only_would_cross_book",
            Self::FOKNotFullyFilledLowLiquidity => "rejected_fok_not_fully_filled_low_liquidity",
            Self::InsufficientMargin => "rejected_insufficient_margin",
            Self::InsufficientFreeEquity => "rejected_insufficient_free_equity",
            Self::InsufficientCash => "rejected_insufficient_cash",
            Self::InsufficientPosition => "rejected_insufficient_position",
            Self::OpenInterestCapExceeded => "rejected_open_interest_cap_exceeded",
            Self::MaxConditionalOrdersExceeded => "rejected_max_conditional_orders_exceeded",
            Self::TriggerAlreadySatisfied => "rejected_trigger_already_satisfied",
            Self::OrderOnBooks => "conditional_order_on_books",
            Self::ConditionalOrderExpired => "rejected_conditional_order_expired",
            Self::InvalidTrigger => "rejected_invalid_trigger",
            Self::VaultNavUncertain => "rejected_vault_nav_uncertain",
            Self::InsufficientShares => "rejected_insufficient_shares",
            Self::VaultSlippageExceeded => "rejected_vault_slippage_exceeded",
        }
    }
}

/// Why the exchange rejected a request one of its own services made, where the reason is one no
/// client request meets. Its codes are 2000 to 2099.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr, EnumIter)]
#[repr(i32)]
pub enum InternalReject {
    /// A market-status change was rejected because the requested transition is not
    /// permitted from the current status, or a required price is missing.
    InvalidMarketStatusTransition = 2000,
    /// The deposit's recipient account does not exist.
    UnknownDepositRecipient = 2001,
    /// The deposit's index was already credited.
    DepositAlreadyCredited = 2002,
    /// The exchange holds no pending deposit under the request's receipt index.
    NoPendingDeposit = 2003,
    /// The request differs from the pending deposit the exchange holds under its receipt index.
    PendingDepositMismatch = 2004,
    /// The exchange consumed this item of the forced-request queue already.
    ForcedRequestAlreadyConsumed = 2005,
    /// A forced-request queue item with an index past the next one.
    ForcedRequestOutOfOrder = 2006,
}

impl InternalReject {
    const fn label(self) -> &'static str {
        match self {
            Self::InvalidMarketStatusTransition => "rejected_invalid_market_status_transition",
            Self::UnknownDepositRecipient => "rejected_unknown_deposit_recipient",
            Self::DepositAlreadyCredited => "rejected_deposit_already_credited",
            Self::NoPendingDeposit => "rejected_no_pending_deposit",
            Self::PendingDepositMismatch => "rejected_pending_deposit_mismatch",
            Self::ForcedRequestAlreadyConsumed => "rejected_forced_request_already_consumed",
            Self::ForcedRequestOutOfOrder => "rejected_forced_request_out_of_order",
        }
    }
}

/// Why a signer may not make a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr, EnumIter)]
#[repr(i32)]
pub enum Denied {
    /// The signing key does not have permission to act on this subaccount.
    Unauthorized = 100,
    /// The key's role does not permit the request.
    InsufficientKeyPermissions = 101,
}

impl Denied {
    const fn label(self) -> &'static str {
        match self {
            Self::Unauthorized => "rejected_unauthorized",
            Self::InsufficientKeyPermissions => "rejected_insufficient_key_permissions",
        }
    }
}

/// The statuses of the requests that manage an account's master keys.
///
/// A key that was added or disabled is a [`Status::Completed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr, EnumIter)]
#[repr(i32)]
pub enum MasterKeyStatus {
    /// The request failed validation.
    RejectedInvalid = 200,
    /// A key cannot disable itself.
    RejectedSelfDisable = 201,
    /// An account's last admin key cannot be disabled.
    RejectedLastKey = 202,
    /// The key was on the account, disabled, and is enabled again.
    Reenabled = 203,
}

impl MasterKeyStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::RejectedInvalid => "master_key_rejected_invalid",
            Self::RejectedSelfDisable => "master_key_rejected_self_disable",
            Self::RejectedLastKey => "master_key_rejected_last_key",
            Self::Reenabled => "master_key_reenabled",
        }
    }

    const fn is_success(self) -> bool {
        match self {
            Self::Reenabled => true,
            Self::RejectedInvalid | Self::RejectedSelfDisable | Self::RejectedLastKey => false,
        }
    }
}

/// The statuses of the requests that create and revoke sessions.
///
/// A session that was created or revoked is a [`Status::Completed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr, EnumIter)]
#[repr(i32)]
pub enum SessionStatus {
    /// The session request was rejected.
    Rejected = 300,
    /// The session was not created: the master key's session cap is full.
    RejectedMaxSessions = 301,
}

impl SessionStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::Rejected => "session_rejected",
            Self::RejectedMaxSessions => "session_rejected_max_sessions",
        }
    }

    const fn is_success(self) -> bool {
        match self {
            Self::Rejected | Self::RejectedMaxSessions => false,
        }
    }
}

/// The statuses of the requests that create accounts, subaccounts and portfolios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr, EnumIter)]
#[repr(i32)]
pub enum AccountStatus {
    /// The account exists and the session was registered.
    CreatedWithSession = 400,
    /// The account, subaccount or portfolio was not created.
    CreationRejected = 401,
    /// The account exists but the session was not registered.
    CreatedSessionFailed = 402,
    /// The signing master key is disabled, so it can neither log in nor create an account.
    RejectedMasterKeyDisabled = 403,
}

impl AccountStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::CreatedWithSession => "account_created_with_session",
            Self::CreationRejected => "creation_rejected",
            Self::CreatedSessionFailed => "account_created_session_failed",
            Self::RejectedMasterKeyDisabled => "account_rejected_master_key_disabled",
        }
    }

    const fn is_success(self) -> bool {
        match self {
            Self::CreatedWithSession | Self::CreatedSessionFailed => true,
            Self::CreationRejected | Self::RejectedMasterKeyDisabled => false,
        }
    }
}

/// The statuses of the vault operator events the exchange takes from the settlement contract.
/// Its codes are 2100 to 2199.
///
/// A key that was added to the vault is a [`Status::Completed`]. A key that was enabled again,
/// or an event the vault could not apply, is the [`MasterKeyStatus`] of the same meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRepr, EnumIter)]
#[repr(i32)]
pub enum VaultOperatorStatus {
    /// An event with a number the exchange applied already.
    AlreadyApplied = 2100,
    /// An event with a number past the next one.
    OutOfOrder = 2101,
    /// The settlement contract's first vault key is not the vault's genesis key.
    GenesisKeyMismatch = 2102,
    /// A removal applied: the key left the vault with its sessions.
    Removed = 2103,
}

impl VaultOperatorStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::AlreadyApplied => "vault_master_key_already_applied",
            Self::OutOfOrder => "vault_master_key_out_of_order",
            Self::GenesisKeyMismatch => "vault_genesis_key_mismatch",
            Self::Removed => "vault_master_key_removed",
        }
    }

    const fn is_success(self) -> bool {
        match self {
            Self::Removed => true,
            Self::AlreadyApplied | Self::OutOfOrder | Self::GenesisKeyMismatch => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Status;

    /// Holds only if no two statuses share a code or a label.
    #[test]
    fn a_status_reads_back_from_its_code_and_its_label() {
        for status in Status::iter() {
            assert_eq!(Status::from_code(status.code()), Some(status));
            assert_eq!(Status::from_label(status.label()), Some(status));
        }
    }
}
