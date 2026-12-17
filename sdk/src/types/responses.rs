//! The JSON response types returned by the exchange.

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::types::{
    AccountId, DurationMillis, FillLiquidity, KeyRole, PortfolioId, PortfolioIndex, RequestId,
    Shares, SubaccountIndex, TimeInForce, TimeStampMillis, TransferRole,
};

/// The session listing writes a key's role as `full_access` or `trading_only`. Left to its
/// own serde, [`KeyRole`] would read and write `FullAccess` and `TradingOnly` instead.
mod key_role_json {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    use super::KeyRole;

    const VARIANTS: &[&str] = &["full_access", "trading_only"];

    pub fn serialize<S: Serializer>(role: &KeyRole, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match role {
            KeyRole::FullAccess => "full_access",
            KeyRole::TradingOnly => "trading_only",
        })
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<KeyRole, D::Error> {
        let role = String::deserialize(deserializer)?;
        match role.as_str() {
            "full_access" => Ok(KeyRole::FullAccess),
            "trading_only" => Ok(KeyRole::TradingOnly),
            other => Err(D::Error::unknown_variant(other, VARIANTS)),
        }
    }
}

/// The exchange's per-request outcomes, carried in [`RequestAck`] as
/// `{"status": "...", "reason": ...}`. Success variants and rejection
/// variants share the enum; [`Acknowledgment::is_success`] separates them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason", rename_all = "snake_case")]
pub enum Acknowledgment {
    RequestCompleted,
    RejectedUnauthorized,
    RejectedInvalidPortfolioId,
    RejectedInvalidPrice,
    RejectedInvalidSize,
    RejectedMarketHalted,
    RejectedMarketPostOnly,
    /// A post-only order that would have crossed the book.
    RejectedPostOnlyWouldCrossBook,
    RejectedSizeZero,
    /// The portfolio's margin cannot support the request.
    RejectedInsufficientMargin,
    /// An order update's expected size did not match the resting order.
    RejectedSizeNotEqual,
    RejectedOrderNotFound,
    /// The portfolio has no position to support the request.
    RejectedInsufficientPosition,
    #[serde(rename = "rejected_fok_not_fully_filled_low_liquidity")]
    RejectedFOKNotFullyFilledLowLiquidity,
    RejectedInsufficientFreeEquity,
    RejectedInsufficientCash,
    RejectedSelfTransfer,
    RejectedSlippageExceedsMaximum,
    RejectedInvalidOrderFlags,
    RejectedMaxConditionalOrdersExceeded,
    RejectedTriggerAlreadySatisfied,
    ConditionalOrderOnBooks,
    RejectedConditionalOrderExpired,
    RejectedInvalidTrigger,
    RejectedVaultNavUncertain,
    RejectedPriceNotTickAligned,
    RejectedSizeNotStepAligned,
    RejectedInsufficientKeyPermissions,
    RejectedInvalidTtl,
    /// A reduce-by-shortfall replacement's shortfall consumed the entire new order.
    RejectedReplacementOverfilled,
    /// The order would open more position than the market's open-interest cap has room for.
    RejectedOpenInterestCapExceeded,
    /// The order size is smaller than the minimum notional and the order is not a reduce only
    /// order that closes the whole position.
    RejectedNotionalBelowMinimum,
    /// The request could not be completed as the market is `Closed`.
    RejectedMarketClosed,
    /// The request triggered an error that should be considered unreachable.
    RejectedUnreachable,
    /// The withdrawal has asked for more shares than the account holds.
    RejectedInsufficientShares,
    /// The requested max slippage for a vault withdrawal was unable to be met.
    RejectedVaultSlippageExceeded,
    MasterKeyRejectedInvalid,
    MasterKeyRejectedSelfDisable,
    MasterKeyRejectedLastKey,
    /// The key was on the account but disabled, and it is now enabled again
    MasterKeyReenabled,
    SessionRejected,
    SessionRejectedMaxSessions,
    AccountCreatedWithSession,
    CreationRejected,
    AccountCreatedSessionFailed,
    /// The signing master key is disabled on its account, so it neither logs in nor creates one.
    AccountRejectedMasterKeyDisabled,
}

impl Acknowledgment {
    /// True iff this ack indicates the request was successfully processed.
    #[inline]
    pub fn is_success(self) -> bool {
        matches!(
            self,
            Self::RequestCompleted
                | Self::MasterKeyReenabled
                | Self::AccountCreatedWithSession
                | Self::AccountCreatedSessionFailed
        )
    }
}

/// Synchronous acknowledgment for signed trading requests. A rejection is
/// still HTTP 200; `status` carries the outcome and `request_id` echoes the
/// id you signed, so replies can be matched to requests.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RequestAck {
    #[serde(flatten)]
    pub status: Acknowledgment,
    pub request_id: RequestId,
    pub processed_at: TimeStampMillis,
}

/// Synchronous acknowledgment for a `schedule_cancel_all`. The armed switch fires at
/// `processed_at` plus the requested `ttl_seconds`. `was_armed` reports whether the request
/// replaced a switch that was still live.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ScheduleCancelAllAck {
    #[serde(flatten)]
    pub status: Acknowledgment,
    pub request_id: RequestId,
    pub processed_at: TimeStampMillis,
    pub was_armed: bool,
}

/// RFC 9457 problem-details body carried by non-200 responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProblemDetails {
    #[serde(rename = "type", default)]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    /// Stable machine code, e.g. `invalid_signature`, `rate_limited`.
    pub code: String,
}

/// Side of an order, fill, or position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Long,
    Short,
}

/// What produced a fill. `Liquidation` marks the liquidated account's own leg of a forced close;
/// the maker it crossed sees `Order`. `Adl` marks either half of an auto-deleverage crossing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionType {
    Order,
    Liquidation,
    Adl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderType {
    Market,
    Limit,
    StopLimit,
    StopMarket,
    TakeProfit,
    TakeProfitMarket,
    Liquidate,
    AutoDeleverage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    Open,
    Filled,
    Canceled,
    Rejected,
    Untriggered,
    PartiallyFilled,
}

/// Why a cancelled order left the book. `None` unless the status is a cancellation, and on
/// orders cancelled before the exchange recorded reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    UserRequested,
    SelfTradePrevention,
    InsufficientMargin,
    ReduceOnlyViolation,
    MarketClosed,
    Expired,
    Liquidation,
    ScheduledCancelAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortfolioStatus {
    Active,
    InLiquidation,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalOrderStatus {
    Pending,
    Triggered,
    Canceled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    Price,
    TrailingDelta,
    TrailingPercent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggeredType {
    Limit,
    Market,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerDirection {
    Above,
    Below,
}

/// The response from the `GET /api/v1/orders` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivateOrder`](crate::private_feed::PrivateOrder).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderResponse {
    pub portfolio: PortfolioId,
    pub order_id: RequestId,
    pub status: OrderStatus,
    /// Why the order was canceled; `None` unless `status` is `Canceled`.
    pub cancel_reason: Option<CancelReason>,
    pub side: Side,
    pub r#type: OrderType,
    pub time_in_force: TimeInForce,
    pub post_only: bool,
    pub reduce_only: bool,
    pub market: String,
    /// The size the order was placed with, in base-asset units.
    pub order_size: Decimal,
    /// Limit price in quote-asset units. For a market order, the limit its slippage tolerance
    /// resolved to.
    pub price: Decimal,
    /// Expiry instant; `None` unless the order is GTT.
    pub expires_at: Option<TimeStampMillis>,
    /// Remaining size in base-asset units.
    pub remaining_size: Decimal,
}

/// The response from the `GET /api/v1/conditional-orders` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivateOrder`](crate::private_feed::PrivateOrder).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConditionalOrderResponse {
    pub portfolio: PortfolioId,
    pub order_id: RequestId,
    pub status: ConditionalOrderStatus,
    /// Why the conditional was canceled; `None` unless `status` is `Canceled`.
    pub cancel_reason: Option<CancelReason>,
    pub side: Side,
    pub trigger_kind: TriggerKind,
    pub trigger_direction: TriggerDirection,
    pub triggered_type: TriggeredType,
    pub triggered_time_in_force: TimeInForce,
    pub reduce_only: bool,
    pub market: String,
    /// Order size in base-asset units; direction is carried by `side`.
    pub order_size: Decimal,
    pub trigger_price: Option<Decimal>,
    pub trailing_delta: Option<Decimal>,
    /// Trailing retracement as a fraction of the watermark (0.0200 = 2%); placed as a percent
    /// (`2.00`).
    pub trailing_ratio: Option<Decimal>,
    pub limit_price: Option<Decimal>,
    /// A trailing limit's signed offset from the fire-time mark, as a fraction of it
    /// (0.01000 = 1%; negative = the limit rests on the passive side of the mark); placed in
    /// deci-basis-points (`1000`). `None` for fixed-limit and market rows, and when the
    /// exchange default applies.
    pub limit_offset_ratio: Option<Decimal>,
    /// A market-type conditional's slippage cap, as a fraction of the mark price (0.01000 =
    /// 1%); placed in deci-basis-points (`1000`). `None` for limit rows, and when the exchange
    /// default applies.
    pub max_slippage_ratio: Option<Decimal>,
    /// The instant the trigger deadline elapses; `None` means good-till-cancelled.
    pub expires_at: Option<TimeStampMillis>,
    /// The instant the triggered order expires; `None` except for GTT legs.
    pub triggered_expires_at: Option<TimeStampMillis>,
    /// How long the triggered order lives once triggered, in **milliseconds**; `None` except
    /// for TTL legs.
    pub triggered_ttl_millis: Option<DurationMillis>,
    /// The mark price that fired the trigger; `None` until triggered.
    pub trigger_mark_price: Option<Decimal>,
    pub created_at: TimeStampMillis,
    /// When the conditional order last changed.
    pub time: TimeStampMillis,
}

/// The response from the `GET /api/v1/fills` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivateFill`](crate::private_feed::PrivateFill).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FillResponse {
    pub portfolio: PortfolioId,
    pub fill_id: Uuid,
    /// The engine match id, shared by both legs of the trade.
    pub match_id: Uuid,
    pub liquidity: FillLiquidity,
    /// What produced the fill.
    pub execution: ExecutionType,
    pub side: Side,
    /// The id of the order that filled. `None` if `execution` is not `Order`.
    pub order_id: Option<RequestId>,
    /// The public aggregated trade this fill belongs to, as a decimal string.
    pub agg_trade_id: Option<String>,
    pub market: String,
    /// Filled size in base-asset units; direction is carried by `side`.
    pub size: Decimal,
    /// Execution price in quote-asset units.
    pub price: Decimal,
    /// Fee paid in USDC.
    pub fee: Decimal,
    /// Realized PnL in USDC, excluding fees.
    pub realized_pnl: Decimal,
    pub time: TimeStampMillis,
}

/// The response from the `GET /api/v1/positions` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivatePosition`](crate::private_feed::PrivatePosition), which adds a risk view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PositionResponse {
    pub portfolio: PortfolioId,
    pub position_id: Uuid,
    pub market: String,
    /// Signed position size in base-asset units: positive long, negative short.
    pub size: Decimal,
    /// Average entry price in quote-asset units.
    pub entry_price: Decimal,
    /// Realized PnL over the position's current lifecycle in USDC, excluding fees and funding.
    pub realized_pnl: Decimal,
    /// Net funding accrued in USDC.
    pub net_funding: Decimal,
}

/// The response from the `GET /api/v1/funding-payments` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivateFundingPayment`](crate::private_feed::PrivateFundingPayment).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FundingPaymentResponse {
    pub portfolio: PortfolioId,
    pub funding_payment_id: Uuid,
    pub market: String,
    /// Start of the funding period the payment settles.
    pub period_start: TimeStampMillis,
    /// Signed position size at settlement, in base-asset units.
    pub position_size: Decimal,
    /// Settled funding rate for the period.
    pub funding_rate: String,
    /// Signed payment in USDC; positive = received.
    pub payment: Decimal,
    pub time: TimeStampMillis,
}

/// The response from the `GET /api/v1/deposits` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivateCashMovement`](crate::private_feed::PrivateCashMovement), of the deposit type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepositResponse {
    pub portfolio: PortfolioId,
    pub transfer_id: Uuid,
    /// Deposited amount in USDC.
    pub amount: Decimal,
    pub time: TimeStampMillis,
}

/// The account's deposit address: USDC sent to it on `chain_id` is credited to subaccount 0,
/// portfolio 0 of the account. It is shown until the master key it belongs to is disabled, and
/// keeps crediting the account after that.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DepositAddressResponse {
    /// The address to send USDC to. It changes only when its master key is disabled, and an
    /// address shown before keeps crediting the account.
    pub address: String,
    pub chain_id: u64,
    /// The USDC token contract the address accepts.
    pub token: String,
    /// The smallest balance, in USDC, that is credited. A smaller balance stays at the address
    /// until later transfers bring it to the minimum.
    pub min_deposit: Decimal,
    /// The settlement contract that moves the address's balance into the exchange.
    pub contract: String,
    /// Base64 of the master public key the address belongs to: the account's oldest admin master
    /// key that is not disabled.
    pub master_public_key: String,
}

/// Where a deposit the exchange has not credited yet stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingDepositStatus {
    /// In a block with fewer than `confirmations_required` blocks on top. A chain reorganization
    /// can still move or remove it.
    Confirming,
    /// Confirmed on Ethereum and on its way to the account.
    Processing,
    /// The depositor asked for it back; it can be refunded from `refundable_from`.
    CancelRequested,
}

/// A deposit the settlement contract has received and the exchange has not credited yet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingDepositResponse {
    pub status: PendingDepositStatus,
    /// With `log_index`, identifies the deposit.
    pub tx_hash: String,
    pub log_index: u64,
    pub block_number: u64,
    /// The depositor, or the deposit address the funds arrived at.
    pub source: String,
    /// Deposited amount in USDC.
    pub amount: Decimal,
    /// When the exchange first saw the deposit.
    pub time: TimeStampMillis,
    /// Set while `confirming`.
    pub confirmations: Option<u64>,
    /// Set while `confirming`.
    pub confirmations_required: Option<u64>,
    /// Set while `cancel_requested`.
    pub refundable_from: Option<TimeStampMillis>,
}

/// The account's deposits the exchange has not credited yet, newest block first, as returned by
/// [`RestClient::get_pending_deposits`](crate::rest::RestClient::get_pending_deposits). The
/// amounts are not part of any balance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingDepositsResponse {
    pub deposits: Vec<PendingDepositResponse>,
}

/// The response from the `GET /api/v1/withdrawals` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivateCashMovement`](crate::private_feed::PrivateCashMovement), of the withdrawal type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithdrawalResponse {
    pub portfolio: PortfolioId,
    pub transfer_id: Uuid,
    /// The Ethereum address the withdrawal pays out to.
    pub to_address: Option<String>,
    /// Withdrawn amount in USDC.
    pub amount: Decimal,
    pub time: TimeStampMillis,
}

/// The response from the `GET /api/v1/transfers` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivateCashMovement`](crate::private_feed::PrivateCashMovement), of the transfer type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferResponse {
    /// The portfolio whose leg of the transfer this record is.
    pub portfolio: PortfolioId,
    /// The same on both legs of the transfer.
    pub transfer_id: Uuid,
    pub role: TransferRole,
    /// The portfolio on the other end of the transfer.
    pub counterparty: PortfolioId,
    /// Transferred amount in USDC. Always positive: the source is debited and the destination
    /// is credited.
    pub amount: Decimal,
    pub time: TimeStampMillis,
}

/// One position a risk transfer took from the portfolio.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskTransferPositionResponse {
    pub market: String,
    /// Signed size in base-asset units: positive long, negative short.
    pub size: Decimal,
    /// Average entry price in quote-asset units.
    pub entry_price: Decimal,
    /// The mark price the position was valued and transferred at.
    pub mark_price: Decimal,
}

/// The response from the `GET /api/v1/risk-transfers` REST endpoint.
///
/// One risk transfer out of a portfolio: a backstop liquidation that moved its positions and
/// cash to the vault at mark, leaving it empty.
///
/// #### Paired WebSocket Row:
/// - [`PrivateRiskTransfer`](crate::private_feed::PrivateRiskTransfer).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskTransferResponse {
    /// The portfolio the transfer emptied.
    pub portfolio: PortfolioId,
    /// The transfer's request id.
    pub transfer_id: Uuid,
    /// Cash before the transfer in USDC. Signed.
    pub cash_before: Decimal,
    /// Equity at the transfer marks in USDC; negative when the portfolio was bankrupt.
    pub equity_transferred: Decimal,
    /// One per market.
    pub positions: Vec<RiskTransferPositionResponse>,
    pub time: TimeStampMillis,
}

/// The response from the `GET /api/v1/position-transfers` REST endpoint.
///
/// One leg of a position transfer between two of your portfolios.
///
/// #### Paired WebSocket Row:
/// - [`PrivatePositionTransfer`](crate::private_feed::PrivatePositionTransfer).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PositionTransferResponse {
    pub portfolio: PortfolioId,
    /// The transfer's request id, shared by both legs.
    pub transfer_id: Uuid,
    pub role: TransferRole,
    /// The portfolio on the other end of the transfer.
    pub counterparty: PortfolioId,
    pub market: String,
    /// The signed change to this portfolio's position, in base-asset units.
    pub size: Decimal,
    /// The moved position's entry price, carried across unchanged.
    pub entry_price: Decimal,
    /// The signed cash the transfer moved into this portfolio in USDC.
    pub cash_transferred: Decimal,
    /// The signed equity the transfer moved into this portfolio in USDC. Zero when the transfer
    /// was equity neutral.
    pub equity_transferred: Decimal,
    pub resulting_size: Decimal,
    /// `None` when the transfer left the portfolio flat.
    pub resulting_entry_price: Option<Decimal>,
    /// PnL realised from netting the moved position against an opposite one; zero on the `source`
    /// leg.
    pub realized_pnl: Decimal,
    /// Cash after the transfer in USDC, `cash_transferred` and `realized_pnl` applied.
    pub cash_balance: Decimal,
    pub time: TimeStampMillis,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PnlHistoryPoint {
    /// Bucket start, Unix milliseconds.
    pub time: i64,
    /// Equity at this point, in USDC.
    pub equity: Decimal,
    /// Cumulative PnL since the range start, in USDC.
    pub cumulative_pnl: Decimal,
    pub prices_complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PnlHistoryResponse {
    /// `None` for an account-wide aggregate.
    pub subaccount_index: Option<SubaccountIndex>,
    /// `None` when aggregating over a subaccount or account.
    pub portfolio_index: Option<PortfolioIndex>,
    pub start_time: i64,
    pub end_time: i64,
    pub granularity_seconds: i64,
    pub points: Vec<PnlHistoryPoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountResponse {
    pub id: AccountId,
    pub status: AccountStatus,
    pub label: Option<String>,
    pub fee_tier: i16,
    /// Taker fee rate as a decimal fraction (0.00045 = 4.5 bps).
    pub taker_rate: Decimal,
    pub maker_rate: Decimal,
    /// 14-day trailing volume in USDC.
    pub volume_14d: Decimal,
    /// Subaccount indices are dense: enumerate as `0..subaccount_count`.
    pub subaccount_count: u32,
}

/// The response from the `GET /api/v1/portfolio/balance` REST endpoint.
///
/// #### Paired WebSocket Row:
/// - [`PrivatePortfolio`](crate::private_feed::PrivatePortfolio), which adds the risk figures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioBalanceResponse {
    pub portfolio: PortfolioId,
    pub status: PortfolioStatus,
    pub name: String,
    /// Free cash in USDC.
    pub cash_balance: Decimal,
}

/// The response from the `GET /api/v1/portfolio/risk` REST endpoint.
///
/// One portfolio's risk, valued at one instant against the exchange's live margin tiers.
///
/// #### Paired WebSocket Row:
/// - [`PrivatePortfolio`](crate::private_feed::PrivatePortfolio).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioRiskSummaryResponse {
    pub portfolio: PortfolioId,
    /// The cash held, before anything the positions are worth, in USDC.
    pub cash_balance: Decimal,
    /// The cash you would hold having closed every position at its mark price, in USDC.
    pub equity: Decimal,
    /// The cash gain/loss of closing every position at its mark price, in USDC.
    pub unrealized_pnl: Decimal,
    /// The total market exposure of the portfolio, in USDC.
    pub total_notional_value: Decimal,
    /// The margin the positions consume when checking whether new ones may be opened, in USDC.
    pub total_imr: Decimal,
    /// The margin the positions consume when checking whether the portfolio should be liquidated,
    /// in USDC.
    pub total_mmr: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubaccountSummaryResponse {
    pub subaccount_index: SubaccountIndex,
    pub status: AccountStatus,
    /// Non-closed portfolios under this subaccount.
    pub portfolio_count: u32,
    /// Aggregate free cash across non-closed portfolios, in USDC.
    pub total_cash: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeTierResponse {
    pub tier: i16,
    /// Minimum 14-day volume in USDC to qualify.
    pub min_volume: Decimal,
    pub taker_rate: Decimal,
    pub maker_rate: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeverageSettingResponse {
    pub portfolio: PortfolioId,
    pub market: String,
    pub leverage: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum PortfolioCreationResponse {
    #[serde(rename = "created")]
    Created {
        portfolio: PortfolioId,
        /// Server-generated default name.
        name: String,
    },
    /// Creation was rejected; `reason` is the engine acknowledgment's status, in the same
    /// vocabulary as [`Acknowledgment`] (e.g. `rejected_insufficient_key_permissions`).
    #[serde(rename = "rejected")]
    Rejected { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum SubaccountCreationResponse {
    #[serde(rename = "created")]
    Created {
        subaccount_index: SubaccountIndex,
        main_portfolio_index: PortfolioIndex,
    },
    /// Creation was rejected; `reason` is the engine acknowledgment's status, in the same
    /// vocabulary as [`Acknowledgment`] (e.g. `rejected_insufficient_key_permissions`).
    #[serde(rename = "rejected")]
    Rejected { reason: String },
}

/// Result of an account creation request.
///
/// The success arms carry the allocated account id; a rejection passes the engine
/// acknowledgment through verbatim as `reason`, in [`Acknowledgment`]'s status vocabulary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum CreateAccountResponse {
    /// Account and its first session were both registered.
    #[serde(rename = "created")]
    Created { account_id: AccountId },
    /// Account created, but the bundled session registration failed.
    #[serde(rename = "created_session_failed")]
    CreatedSessionFailed { account_id: AccountId },
    /// Creation accepted; the account activates when the first deposit routed to
    /// `public_key` arrives. Poll
    /// [`RestClient::registration`](crate::rest::RestClient::registration) with the
    /// bundled session key to learn when it did.
    #[serde(rename = "awaiting_deposit")]
    AwaitingDeposit {
        /// Base64 of the master public key the deposit must be routed to.
        public_key: String,
        /// USDC sent to the deposit address of `public_key` activates the account. `None` when
        /// it could not be read.
        deposit_address: Option<DepositAddressResponse>,
    },
    /// Account creation was rejected.
    #[serde(rename = "rejected")]
    Rejected { reason: String },
}

/// The registration of a master key's latest account creation request, as returned by
/// [`RestClient::registration`](crate::rest::RestClient::registration).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum RegistrationResponse {
    /// The account exists. `session_registered` is false when the bundled session expired
    /// before the deposit arrived; repeat `create_account` with the master key to install a
    /// new session.
    #[serde(rename = "active")]
    Active {
        account_id: AccountId,
        session_registered: bool,
    },
    /// The creation was accepted; the account activates when the first deposit routed to
    /// `public_key` arrives.
    #[serde(rename = "awaiting_deposit")]
    AwaitingDeposit {
        /// Base64 of the master public key the deposit must be routed to.
        public_key: String,
        /// USDC sent to the deposit address of `public_key` activates the account. `None` when
        /// it could not be read.
        deposit_address: Option<DepositAddressResponse>,
        /// The deposits routed to `public_key` that the exchange has not credited yet. `None`
        /// when they could not be read.
        pending_deposits: Option<PendingDepositsResponse>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionKeyResponse {
    pub id: Uuid,
    /// Base64-encoded ed25519 session public key.
    pub public_key: String,
    #[serde(with = "key_role_json")]
    pub role: KeyRole,
    pub valid_until: Option<TimeStampMillis>,
    /// Subaccount pin; `None` inherits the parent key's reach.
    pub subaccount_index: Option<SubaccountIndex>,
    /// Base64-encoded parent master public key.
    pub master_public_key: String,
    pub created_at: TimeStampMillis,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreateApiKeyResponse {
    pub id: Uuid,
    /// The raw API key. Returned exactly once.
    pub api_key: String,
    pub key_name: String,
    pub created_at: TimeStampMillis,
}

impl std::fmt::Debug for CreateApiKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateApiKeyResponse")
            .field("id", &self.id)
            .field("api_key", &"[REDACTED]")
            .field("key_name", &self.key_name)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyResponse {
    pub id: Uuid,
    /// First 8 characters of the key.
    pub key_prefix: String,
    pub key_name: String,
    /// Subaccount pin; `None` for an account-wide key.
    pub subaccount_index: Option<SubaccountIndex>,
    pub created_at: TimeStampMillis,
    pub last_used_at: Option<TimeStampMillis>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteApiKeyResponse {
    pub id: Uuid,
    pub key_name: String,
    pub deleted_at: TimeStampMillis,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub ready: bool,
}

/// One completed deposit into the vault.
///
/// #### Paired WebSocket Row:
/// - [`PrivateCashMovement`](crate::private_feed::PrivateCashMovement), of the vault deposit type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultDepositResponse {
    /// The portfolio that paid for the shares. The shares belong to its account, not the
    /// portfolio.
    pub portfolio: PortfolioId,
    /// The request id the deposit was signed with.
    pub transfer_id: Uuid,
    /// The shares the deposit minted.
    pub shares: Shares,
    /// What the shares cost, in USDC.
    pub amount: Decimal,
    /// When the exchange processed the deposit.
    pub time: TimeStampMillis,
}

/// One completed withdrawal from the vault.
///
/// #### Paired WebSocket Row:
/// - [`PrivateCashMovement`](crate::private_feed::PrivateCashMovement), of the vault withdrawal
///   type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultWithdrawalResponse {
    /// The portfolio that received the payout.
    pub portfolio: PortfolioId,
    /// The request id the withdrawal was signed with.
    pub transfer_id: Uuid,
    /// The shares the withdrawal burned.
    pub shares: Shares,
    /// What the shares paid out, in USDC, after `slippage`.
    pub amount: Decimal,
    /// The slippage taken off the payout, in USDC.
    pub slippage: Decimal,
    /// When the exchange processed the withdrawal.
    pub time: TimeStampMillis,
}

/// The account's share lockup in the vault.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct VaultLockupResponse {
    /// The time when the account's shares unlock. It stays set after it has passed. `None` if
    /// the account has never deposited.
    pub unlock_at: Option<TimeStampMillis>,
}

/// Whether the vault takes deposits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultStatus {
    /// Deposits and withdrawals are both accepted.
    Open,
    /// Deposits are refused. Withdrawals are accepted.
    WithdrawOnly,
}

/// Whether the vault is taking deposits.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct VaultStatusResponse {
    pub status: VaultStatus,
}

/// The account's vault shares.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct VaultSharesResponse {
    /// The shares the account holds now: minted less burned.
    pub shares: Shares,
    /// The total value of the account's deposits, in USDC.
    pub deposited: Decimal,
    /// The total value of the account's withdrawals, in USDC, after slippage.
    pub withdrawn: Decimal,
    /// The time of the account's first deposit. `None` if it has never deposited.
    pub first_deposit_at: Option<TimeStampMillis>,
    /// The time when the account's shares unlock. It stays set after it has passed. `None` if
    /// the account has never deposited.
    pub unlock_at: Option<TimeStampMillis>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_api_key_response_debug_redacts_secret() {
        let resp = CreateApiKeyResponse {
            id: Uuid::nil(),
            api_key: "super-secret-api-key-value".to_string(),
            key_name: "trading-bot".to_string(),
            created_at: TimeStampMillis::from_millis(1_700_000_000_000),
        };
        let rendered = format!("{resp:?}");
        assert!(!rendered.contains("super-secret-api-key-value"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("trading-bot"));
    }
}
