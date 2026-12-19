//! Client for the exchange's private, per-account data stream
//! (e.g. `ws://host:8082/ws/v1/api`).
//!
//! [`PrivateFeed::connect`] authenticates with your API key and returns once
//! the server confirms. When the connection ends, [`PrivateFeed::reconnect`] replaces it.
//!
//! Channel semantics to honor:
//! - `positions` / `open_orders` / `portfolios` are state channels: adopt the confirmation's
//!   `initial_message` array as the baseline, then apply last-write-wins updates. A `reset: true`
//!   frame replaces everything held for that subscription.
//! - `order_updates` is a pure event stream with no snapshot. A `gap` error terminates the
//!   subscription: resubscribe `order_updates` first, then reconcile from a fresh `open_orders`
//!   snapshot.
//! - `fills` is append-only: the confirmation's `initial_message` is recent history (oldest first);
//!   updates append.
//! - A row opens with its key: `portfolio`, then the channel's own key fields. On a state channel a
//!   row replaces the one held with the same key; on an append-only channel the key dedups.
//!   `vault_shares` has one row per account, so its row has no key.
//! - `fills` dedups by `(portfolio, match_id, liquidity)`.
//! - `cash_movements` is append-only like `fills`: one immutable row per deposit, withdrawal or
//!   transfer leg, each carrying the cash balance after it. Dedup by `(portfolio, transfer_id)`; a
//!   row whose `type` parses as `Unknown` should be ignored, not rejected.
//! - `risk_transfers` is append-only like `fills`: one immutable summary per risk transfer that
//!   moved one of your portfolios into the vault. Dedup by `(portfolio, transfer_id)`.
//! - `risk_transfers` recovers like `fills`: the snapshot is the recent ring and live rows follow
//!   it. After a longer gap, page REST history newest first until reaching a record already held,
//!   then dedup.
//! - `funding_payments` is append-only like `fills`: one immutable row per held market at each
//!   funding settlement, each carrying the cash balance after it. Dedup by `(portfolio, market,
//!   period_start)`.
//! - `position_transfers` is append-only like `fills`: one immutable row per leg of a position
//!   transfer between two of your portfolios, each carrying the resulting position and the cash
//!   balance after it. Dedup by `(portfolio, transfer_id)`.
//! - `vault_shares` is the vault shares the account holds: one row, replaced on each vault deposit
//!   or withdrawal. It takes no arguments, and a subaccount-pinned credential is refused it.
//! - `retry_after_ms` on `rate_limited` / `backlogged` / `syncing` errors must be honored.

use futures::{SinkExt, StreamExt};
use primitives::private_feed_limits::{COMMAND_BURST, COMMANDS_PER_SECOND};
use rust_decimal::Decimal;
use serde::de::{Deserializer, Error as DeError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::time::{Duration, sleep};
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use crate::error::{Result, SdkError};
use crate::types::{AccountId, Shares, TransferRole};

/// The private channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateChannel {
    Positions,
    OpenOrders,
    OrderUpdates,
    Portfolios,
    Fills,
    CashMovements,
    RiskTransfers,
    FundingPayments,
    PositionTransfers,
    VaultShares,
}

/// Subscription filters. All optional: omitted means "everything the
/// credential's scope covers". `market` is rejected on `portfolios`,
/// `cash_movements` and `risk_transfers`. `vault_shares` rejects every
/// field: subscribe to it with `PrivateArgs::default()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PrivateArgs {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub market: Option<String>,
}

/// The authenticated identity, from the auth reply.
#[derive(Debug, Clone, Copy)]
pub struct PrivateAuth {
    pub account_id: AccountId,
    /// Present iff the credential is pinned to a subaccount.
    pub subaccount_index: Option<u32>,
}

/// Status received in the server's WebSocket close frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateClose {
    pub code: u16,
    pub reason: String,
}

/// One decoded private feed event.
#[derive(Debug)]
pub enum PrivateEvent {
    /// A data frame on a subscribed channel.
    Data {
        channel: PrivateChannel,
        scope: Value,
        /// Engine timestamp, in Unix milliseconds.
        time: u64,
        /// Per-topic sequence number, when the server emits one.
        seq: Option<u64>,
        data: Value,
    },
    /// Subscribe confirmation. `initial` is the snapshot array for state
    /// channels, `None` for `order_updates`. `syncing` means the
    /// server is still catching up; a reset follows once live.
    Subscribed {
        channel: PrivateChannel,
        scope: Value,
        initial: Option<Value>,
        syncing: bool,
        /// Subscription baseline; the next sequenced frame is `seq + 1`.
        seq: Option<u64>,
        /// Engine time the snapshot reflects, in Unix milliseconds (the first watermark
        /// for reconciliation). `None` while `syncing` (the reset carries it) and
        /// from servers predating the field.
        time: Option<u64>,
    },
    Unsubscribed {
        channel: PrivateChannel,
        scope: Value,
    },
    /// State replacement: discard everything held for the subscription and
    /// adopt `data`.
    Reset {
        channel: PrivateChannel,
        time: u64,
        scope: Value,
        data: Value,
        /// An in-band reset consumes this subscription sequence number.
        seq: Option<u64>,
        /// A connection-lag reset replaces the baseline; next is `as_of_seq + 1`.
        as_of_seq: Option<u64>,
    },
    /// Terminating per-subscription error (`gap`, `feed_failed`); nothing
    /// more arrives until resubscribed.
    ChannelError {
        channel: PrivateChannel,
        time: u64,
        scope: Value,
        code: String,
        /// Sequence of an in-band termination.
        seq: Option<u64>,
        /// Subscription head at a connection-lag termination.
        as_of_seq: Option<u64>,
    },
    /// A rejected command; the connection stays open.
    CommandError {
        code: String,
        message: String,
        retry_after_ms: Option<u64>,
    },
    /// Connection-scoped control frame, e.g. `going_away`. Ignore unknown
    /// control values.
    Control {
        control: String,
        close_in_ms: Option<u64>,
        time: Option<u64>,
    },
}

/// An open-order row on the `open_orders` / `order_updates` channels.
/// Sizes and prices are decimals, sent as decimal strings in human units.
///
/// #### Paired REST Rows:
/// - [`OrderResponse`](crate::types::OrderResponse).
/// - [`ConditionalOrderResponse`](crate::types::ConditionalOrderResponse) for a pending conditional
///   order.
#[derive(Debug, Clone, Deserialize)]
pub struct PrivateOrder {
    pub portfolio: PrivatePortfolioId,
    /// The order's id: the request that placed it, kept by a conditional order through its
    /// trigger.
    pub order_id: String,
    /// `pending`, `triggered`, `open`, `partially_filled`, `filled`,
    /// `canceled`, or `rejected`. Terminal statuses remove the order from
    /// the `open_orders` state.
    pub status: String,
    /// Why the order was canceled. `None` unless `status` is `canceled`.
    pub cancel_reason: Option<String>,
    /// `"long"` or `"short"`.
    pub side: String,
    /// `"limit"` or `"market"`. `None` while the row is a pending conditional, whose
    /// `conditional` block names the type of the order it becomes.
    #[serde(rename = "type")]
    pub order_type: Option<String>,
    /// `gtc`, `gtt`, `ioc` or `fok`. `None` while the row is a pending conditional: `expires_at`
    /// is then its own validity and the `conditional` block carries the triggered order's time
    /// in force.
    pub time_in_force: Option<String>,
    pub reduce_only: bool,
    pub market: String,
    pub order_size: Decimal,
    pub price: Decimal,
    /// Expiry time in Unix milliseconds. `None` if the order has no expiry time.
    pub expires_at: Option<u64>,
    pub remaining_size: Decimal,
    /// What the order has filled since it was placed, as a taker on entry and
    /// as a maker while resting. A market order's `remaining_size` is zero
    /// even when it filled short of `order_size`, so this is how to tell.
    /// `None` when the server does not know: an order that was resting, and
    /// already smaller than placed, when the server last restarted.
    pub filled_size: Option<Decimal>,
    /// The volume-weighted average price of those fills. `None` until the
    /// order fills, and whenever `filled_size` is.
    pub avg_fill_price: Option<Decimal>,
    /// The trigger and the order it becomes, while `status` is `pending`; `None` otherwise.
    pub conditional: Option<Value>,
    /// Engine time of the update, in Unix milliseconds.
    pub time: u64,
}

/// A position row on the `positions` channel. A zero size deletes the
/// position from the state.
///
/// The six risk fields are all-or-nothing: `None` together while any market
/// the portfolio holds lacks a mark price, and on a zero-size deletion. They
/// are as of the last event that touched the portfolio, not as of now: a fill,
/// a cash change, a funding settlement or a leverage change re-sends every
/// open row, a mark tick alone sends none. Take live marks from the public
/// `ticker` channel.
///
/// #### Paired REST Row:
/// - [`PositionResponse`](crate::types::PositionResponse).
#[derive(Debug, Clone, Deserialize)]
pub struct PrivatePosition {
    pub portfolio: PrivatePortfolioId,
    pub market: String,
    /// Signed, in base-asset units.
    pub size: Decimal,
    pub entry_price: Decimal,
    /// The mark price the risk fields below were computed against.
    pub mark_price: Option<Decimal>,
    /// This position's unrealized PnL at `mark_price`, in USDC.
    pub unrealized_pnl: Option<Decimal>,
    /// Approximate price at which this position's equity falls to its
    /// maintenance margin. Depends on the whole portfolio, so it moves when
    /// your other positions do. Also `None` on a priced row when no price
    /// liquidates the position; a `Some` `mark_price` tells the two apart.
    pub liquidation_price: Option<Decimal>,
    /// Initial margin requirement for this position, in USDC.
    pub imr: Option<Decimal>,
    /// Maintenance margin requirement for this position, in USDC.
    pub mmr: Option<Decimal>,
    /// Your selected leverage for this market; the effective leverage is
    /// `min(selected, tier max)`.
    pub leverage: Option<u32>,
}

/// One execution on the `fills` channel. Sizes, prices, the fee and the
/// realized PnL are decimals, sent as decimal strings in human units.
///
/// #### Paired REST Row:
/// - [`FillResponse`](crate::types::FillResponse).
#[derive(Debug, Clone, Deserialize)]
pub struct PrivateFill {
    pub portfolio: PrivatePortfolioId,
    /// Shared by both legs of the match.
    pub match_id: String,
    /// `"maker"` or `"taker"`.
    pub liquidity: String,
    /// What produced the fill: `"order"`, `"liquidation"` (your leg of a forced liquidation
    /// close) or `"adl"` (an auto-deleveraging close).
    pub execution: String,
    /// `"long"` or `"short"`.
    pub side: String,
    /// The owner's order id; `None` unless `execution` is `order`.
    pub order_id: Option<String>,
    /// The public print this fill belongs to.
    pub agg_trade_id: Option<String>,
    pub market: String,
    /// Unsigned, in base-asset units; `side` carries the direction.
    pub size: Decimal,
    pub price: Decimal,
    pub fee: Decimal,
    /// PnL realized against the position's average entry price, in USDC and
    /// excluding the fee. Zero on a fill that only opens or extends the
    /// position.
    pub realized_pnl: Decimal,
    /// Unix milliseconds.
    pub time: u64,
}

/// One row on the `cash_movements` channel: a deposit, a withdrawal, or one
/// leg of a transfer, from the owning portfolio's perspective. Money values
/// are USDC decimals sent as decimal strings.
///
/// #### Paired REST Rows:
/// - [`DepositResponse`](crate::types::DepositResponse) for a deposit.
/// - [`WithdrawalResponse`](crate::types::WithdrawalResponse) for a withdrawal.
/// - [`TransferResponse`](crate::types::TransferResponse) for a transfer leg.
/// - [`VaultDepositResponse`](crate::types::VaultDepositResponse) for a vault deposit.
/// - [`VaultWithdrawalResponse`](crate::types::VaultWithdrawalResponse) for a vault withdrawal.
#[derive(Debug, Clone, Deserialize)]
pub struct PrivateCashMovement {
    pub portfolio: PrivatePortfolioId,
    /// The engine request id.
    pub transfer_id: String,
    /// What moved the cash. Open-ended: a row whose type this version does not
    /// know parses as [`Unknown`](PrivateCashMovementType::Unknown) and should be
    /// ignored, not treated as an error.
    #[serde(rename = "type")]
    pub movement_type: PrivateCashMovementType,
    /// Whether the portfolio is the `source` (cash was debited) or `destination` (cash was
    /// credited).
    pub role: TransferRole,
    /// The portfolio on the other end of a transfer, a vault deposit or a vault withdrawal; `None`
    /// on any other type.
    pub counterparty: Option<PrivatePortfolioId>,
    /// A withdrawal's payout address as signed in the request; `None` on any
    /// other type.
    pub to_address: Option<String>,
    /// Always positive: the source is debited and the destination is credited.
    #[serde(deserialize_with = "usdc_value")]
    pub amount: Decimal,
    /// The portfolio's cash after this movement.
    #[serde(deserialize_with = "usdc_value")]
    pub cash_balance: Decimal,
    /// Unix milliseconds.
    pub time: u64,
}

/// The `type` of a `cash_movements` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateCashMovementType {
    Deposit,
    Withdrawal,
    /// One leg of a transfer with another portfolio.
    Transfer,
    /// One leg of the transfer a vault deposit made from the depositor to the vault.
    VaultDeposit,
    /// One leg of the transfer a vault withdrawal made from the vault to the withdrawer.
    VaultWithdrawal,
    #[serde(other)]
    Unknown,
}

/// One row on the `funding_payments` channel: a portfolio's payment for one
/// market at one funding settlement. Sizes and prices are decimals in human
/// units; money values are USDC decimals sent as decimal strings.
///
/// #### Paired REST Row:
/// - [`FundingPaymentResponse`](crate::types::FundingPaymentResponse).
#[derive(Debug, Clone, Deserialize)]
pub struct PrivateFundingPayment {
    pub portfolio: PrivatePortfolioId,
    pub market: String,
    /// Start of the funding period the payment settles, in Unix milliseconds.
    pub period_start: u64,
    /// Signed position size at settlement, in base-asset units.
    pub position_size: Decimal,
    /// Settled funding rate for the period. Positive means longs pay shorts.
    pub funding_rate: String,
    /// The mark price the settlement valued the position at.
    pub mark_price: Decimal,
    /// Signed; positive means the portfolio received funding.
    #[serde(deserialize_with = "usdc_value")]
    pub payment: Decimal,
    /// The portfolio's cash after this payment.
    #[serde(deserialize_with = "usdc_value")]
    pub cash_balance: Decimal,
    /// Engine time the settlement applied at, in Unix milliseconds; shortly after the period
    /// ended.
    pub time: u64,
}

/// One row on the `risk_transfers` channel: a backstop liquidation moved the
/// portfolio into the vault, taking its positions and cash to zero. Money
/// values are USDC decimals sent as decimal strings.
///
/// #### Paired REST Row:
/// - [`RiskTransferResponse`](crate::types::RiskTransferResponse).
#[derive(Debug, Clone, Deserialize)]
pub struct PrivateRiskTransfer {
    pub portfolio: PrivatePortfolioId,
    /// The unique id of the risk transfer.
    pub transfer_id: String,
    /// The portfolio's cash before the transfer.
    #[serde(deserialize_with = "usdc_value")]
    pub cash_before: Decimal,
    /// The portfolio's equity when it was transferred.
    #[serde(deserialize_with = "usdc_value")]
    pub equity_transferred: Decimal,
    /// Each position the transfer moved.
    pub positions: Vec<PrivateTransferredPosition>,
    /// Unix milliseconds.
    pub time: u64,
}

/// A position a [`PrivateRiskTransfer`] moved.
#[derive(Debug, Clone, Deserialize)]
pub struct PrivateTransferredPosition {
    pub market: String,
    /// Signed, in base-asset units.
    pub size: Decimal,
    pub entry_price: Decimal,
    /// The mark price when the position moved.
    pub mark_price: Decimal,
}

/// The row on the `vault_shares` channel: the vault shares the account holds. They are worth
/// `(shares * nav) / shares_outstanding`, with both from the public `vault_nav` channel
/// ([`VaultNav`](crate::public_feed::VaultNav)).
///
/// #### Paired REST Row:
/// - `GET /api/v1/vault/shares`.
#[derive(Debug, Clone, Deserialize)]
pub struct PrivateVaultShares {
    /// Shares held now: minted less burned.
    pub shares: Shares,
}

/// One row on the `position_transfers` channel: one leg of a position transfer
/// between two portfolios of the account, from the owning portfolio's
/// perspective. A transfer writes one row per leg and no fill. Sizes and
/// prices are decimals in human units; money values are USDC decimals sent as
/// decimal strings.
///
/// #### Paired REST Row:
/// - [`PositionTransferResponse`](crate::types::PositionTransferResponse).
#[derive(Debug, Clone, Deserialize)]
pub struct PrivatePositionTransfer {
    pub portfolio: PrivatePortfolioId,
    /// The unique id of the position transfer, shared by both legs.
    pub transfer_id: String,
    /// `source` for the portfolio that gave up the lot, `destination` for the one that received
    /// it.
    pub role: TransferRole,
    /// The portfolio on the other end.
    pub counterparty: PrivatePortfolioId,
    pub market: String,
    /// Signed change to this portfolio's position, in base-asset units.
    pub size: Decimal,
    /// The lot's entry price, carried across unchanged.
    pub entry_price: Decimal,
    /// Signed cash the transfer moved into this portfolio.
    #[serde(deserialize_with = "usdc_value")]
    pub cash_transferred: Decimal,
    /// This portfolio's position after the transfer, in base-asset units.
    pub resulting_size: Decimal,
    /// The entry price of that position; `None` when the portfolio was left flat.
    pub resulting_entry_price: Option<Decimal>,
    /// PnL realized where the lot netted against an opposite position the
    /// receiving portfolio held. Always zero on the `source` leg.
    #[serde(deserialize_with = "usdc_value")]
    pub realized_pnl: Decimal,
    /// The portfolio's cash after the transfer.
    #[serde(deserialize_with = "usdc_value")]
    pub cash_balance: Decimal,
    /// Unix milliseconds.
    pub time: u64,
}

/// A portfolio row on the `portfolios` channel. Money values are USDC
/// decimal strings; risk fields are `None` while any subscribed market
/// lacks a mark price.
///
/// #### Paired REST Rows:
/// - [`PortfolioRiskSummaryResponse`](crate::types::PortfolioRiskSummaryResponse).
/// - [`PortfolioBalanceResponse`](crate::types::PortfolioBalanceResponse) for the cash balance
///   alone.
#[derive(Debug, Clone, Deserialize)]
pub struct PrivatePortfolio {
    pub portfolio: PrivatePortfolioId,
    pub in_liquidation: bool,
    #[serde(deserialize_with = "usdc_value")]
    pub cash_balance: Decimal,
    #[serde(deserialize_with = "opt_usdc_value")]
    pub equity: Option<Decimal>,
    #[serde(deserialize_with = "opt_usdc_value")]
    pub unrealized_pnl: Option<Decimal>,
    #[serde(deserialize_with = "opt_usdc_value")]
    pub total_notional_value: Option<Decimal>,
    #[serde(deserialize_with = "opt_usdc_value")]
    pub total_imr: Option<Decimal>,
    #[serde(deserialize_with = "opt_usdc_value")]
    pub total_mmr: Option<Decimal>,
    #[serde(deserialize_with = "opt_usdc_value")]
    pub free_collateral: Option<Decimal>,
    pub margin_ratio: Option<f64>,
}

/// Parses a money field from a USDC decimal string, e.g. `"1.2345"`.
fn usdc_value<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Decimal, D::Error> {
    let text = String::deserialize(deserializer)
        .map_err(|_| DeError::custom("expected a USDC decimal string"))?;
    text.parse()
        .map_err(|_| DeError::custom(format!("invalid USDC decimal string {text:?}")))
}

fn opt_usdc_value<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Decimal>, D::Error> {
    let Some(text) = Option::<String>::deserialize(deserializer)
        .map_err(|_| DeError::custom("expected a USDC decimal string or null"))?
    else {
        return Ok(None);
    };
    text.parse()
        .map(Some)
        .map_err(|_| DeError::custom(format!("invalid USDC decimal string {text:?}")))
}

/// A portfolio on the private channels: the row's own `portfolio`, a transfer's
/// `counterparty`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub struct PrivatePortfolioId {
    pub account_id: AccountId,
    pub subaccount_index: u32,
    pub portfolio_index: u32,
}

/// A connected, authenticated private feed.
///
/// # Examples
///
/// ```no_run
/// use sdk::{PrivateArgs, PrivateChannel, PrivateEvent, PrivateFeed};
///
/// # async fn run() -> sdk::Result<()> {
/// let mut feed = PrivateFeed::connect("ws://localhost:8082/ws/v1/api", "<your API key>").await?;
/// feed.subscribe(PrivateChannel::Positions, PrivateArgs::default())
///     .await?;
///
/// while let Some(event) = feed.next().await? {
///     if let PrivateEvent::Data { data, .. } = event {
///         println!("{data}");
///     }
/// }
/// # Ok(())
/// # }
/// ```
pub struct PrivateFeed {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    auth: PrivateAuth,
    close_info: Option<PrivateClose>,
    url: String,
    api_key: String,
    /// The subscriptions to send again on a new connection.
    subscriptions: Vec<(PrivateChannel, PrivateArgs)>,
}

/// The close code the server sends after its auth error reply when it refuses the key.
const AUTH_FAILED_CLOSE_CODE: u16 = 4001;

/// The wait before the subscribe command at position `sent`, counted from 0, on a new connection.
/// The server takes [`COMMAND_BURST`] commands at once and then [`COMMANDS_PER_SECOND`], so the
/// burst goes at once and the later commands go slower than that rate.
fn resubscribe_wait(sent: usize) -> Duration {
    /// How much longer than the server's refill time the feed waits, so that a frame that
    /// arrives late does not find the server's budget empty.
    const HEADROOM: f64 = 1.6;
    if sent < COMMAND_BURST as usize {
        Duration::ZERO
    } else {
        Duration::from_secs(1).mul_f64(HEADROOM) / COMMANDS_PER_SECOND
    }
}

impl PrivateFeed {
    /// Connects to `url` (e.g. `ws://localhost:8082/ws/v1/api`) and
    /// authenticates with the API key. Returns once the server confirms.
    ///
    /// # Errors
    ///
    /// Fails if the server rejects the API key or the connection cannot be
    /// established. [`SdkError::Auth`] means that the server refused the key (close code 4001).
    /// Every other failure during auth gives [`SdkError::Protocol`], and a new dial can succeed
    /// after it.
    pub async fn connect(url: &str, api_key: &str) -> Result<Self> {
        let (mut stream, _) = connect_async(url).await?;

        let auth_command = serde_json::json!({
            "method": "auth",
            "args": { "api_key": api_key },
        });
        stream
            .send(Message::Text(serde_json::to_string(&auth_command)?.into()))
            .await?;

        // The auth reply is the first text frame.
        while let Some(frame) = stream.next().await {
            match frame? {
                Message::Text(text) => {
                    let value: Value = serde_json::from_str(&text)?;
                    if value.get("result").and_then(|r| r.as_str()) == Some("authenticated") {
                        let account_id = value
                            .get("account_id")
                            .and_then(|a| serde_json::from_value::<AccountId>(a.clone()).ok())
                            .ok_or_else(|| {
                                SdkError::Protocol(format!("auth reply without account_id: {text}"))
                            })?;
                        let subaccount_index = value
                            .get("subaccount_index")
                            .and_then(|s| s.as_u64())
                            .map(|s| s as u32);
                        return Ok(Self {
                            stream,
                            close_info: None,
                            auth: PrivateAuth {
                                account_id,
                                subaccount_index,
                            },
                            url: url.to_string(),
                            api_key: api_key.to_string(),
                            subscriptions: Vec::new(),
                        });
                    }
                    let reason = value
                        .get("error")
                        .and_then(|e| e.as_str())
                        .unwrap_or("unexpected reply")
                        .to_string();
                    // The close after the reply tells a refused key from a server failure.
                    return Err(match close_code(&mut stream).await {
                        Some(AUTH_FAILED_CLOSE_CODE) => SdkError::Auth(reason),
                        _ => SdkError::Protocol(reason),
                    });
                }
                Message::Close(frame) => {
                    return Err(SdkError::Protocol(format!(
                        "connection closed during auth: {frame:?}"
                    )));
                }
                _ => continue,
            }
        }
        Err(SdkError::Protocol("connection ended during auth".into()))
    }

    pub fn auth(&self) -> PrivateAuth {
        self.auth
    }

    /// Close status received by `next()`, or `None` if no close status was received.
    pub fn close_info(&self) -> Option<&PrivateClose> {
        self.close_info.as_ref()
    }

    /// Subscribes; the confirmation arrives as [`PrivateEvent::Subscribed`].
    /// At most 64 subscriptions per connection.
    ///
    /// The feed keeps the subscription until you unsubscribe from it, and [`Self::reconnect`]
    /// sends it again. It keeps it also when this send fails.
    pub async fn subscribe(&mut self, channel: PrivateChannel, args: PrivateArgs) -> Result<()> {
        if !self.keeps(channel, &args) {
            self.subscriptions.push((channel, args.clone()));
        }
        self.send_command("subscribe", channel, &args).await
    }

    pub async fn unsubscribe(&mut self, channel: PrivateChannel, args: PrivateArgs) -> Result<()> {
        let pinned = self.auth.subaccount_index;
        self.subscriptions.retain(|(kept_channel, kept_args)| {
            !same_subscription(pinned, (*kept_channel, kept_args), (channel, &args))
        });
        self.send_command("unsubscribe", channel, &args).await
    }

    /// Whether the feed already keeps the subscription that `channel` and `args` name.
    fn keeps(&self, channel: PrivateChannel, args: &PrivateArgs) -> bool {
        let pinned = self.auth.subaccount_index;
        self.subscriptions.iter().any(|(kept_channel, kept_args)| {
            same_subscription(pinned, (*kept_channel, kept_args), (channel, args))
        })
    }

    async fn send_command(
        &mut self,
        method: &str,
        channel: PrivateChannel,
        args: &PrivateArgs,
    ) -> Result<()> {
        let command = serde_json::json!({
            "channel": channel,
            "method": method,
            "args": args,
        });
        self.stream
            .send(Message::Text(serde_json::to_string(&command)?.into()))
            .await?;
        Ok(())
    }

    /// The next feed event, or `None` when the server closes the connection: call
    /// [`Self::reconnect`] to continue.
    /// Any received close code and reason remain available through [`Self::close_info`].
    /// The stack answers the server's 30-second pings during polling, so
    /// consume this continuously to stay connected.
    pub async fn next(&mut self) -> Result<Option<PrivateEvent>> {
        while let Some(frame) = self.stream.next().await {
            match frame? {
                Message::Text(text) => match parse_event(&text)? {
                    Some(event) => return Ok(Some(event)),
                    None => continue,
                },
                Message::Close(frame) => {
                    self.close_info = frame.map(|frame| PrivateClose {
                        code: frame.code.into(),
                        reason: frame.reason.to_string(),
                    });
                    return Ok(None);
                }
                _ => continue,
            }
        }
        Ok(None)
    }

    /// Replaces the connection with a new one: it authenticates with the same API key, and sends
    /// each kept subscription again. `order_updates` goes first, so the `open_orders` snapshot
    /// after it is the baseline for the order state. Each subscription
    /// confirms as [`PrivateEvent::Subscribed`] with a fresh snapshot and `seq` baseline. The
    /// server can refuse one with a [`PrivateEvent::CommandError`] that carries
    /// `retry_after_ms`: subscribe to it again after that wait.
    ///
    /// The server limits the commands on a connection, so the feed sends the first 32
    /// subscriptions at once and each later one 100 ms after the one before.
    ///
    /// This is one dial with no time limit. Wait before you call it again after a failure, and
    /// wrap it in a timeout if you need one.
    ///
    /// # Errors
    ///
    /// Fails when the dial, the auth or a send fails. The feed then keeps its old connection.
    /// [`SdkError::Auth`] means that the server refused the API key, and each new dial gets the
    /// same answer.
    pub async fn reconnect(&mut self) -> Result<()> {
        let mut feed = Self::connect(&self.url, &self.api_key).await?;
        let mut subscriptions: Vec<_> = self.subscriptions.iter().collect();
        subscriptions.sort_by_key(|(channel, _)| *channel != PrivateChannel::OrderUpdates);
        for (sent, (channel, args)) in subscriptions.into_iter().enumerate() {
            sleep(resubscribe_wait(sent)).await;
            feed.send_command("subscribe", *channel, args).await?;
        }
        (self.stream, self.auth, self.close_info) = (feed.stream, feed.auth, None);
        Ok(())
    }
}

/// Whether `a` and `b` name one subscription on the server. A key pinned to the subaccount
/// `pinned` reaches only that subaccount, so args that name no subaccount mean the pinned one.
fn same_subscription(
    pinned: Option<u32>,
    a: (PrivateChannel, &PrivateArgs),
    b: (PrivateChannel, &PrivateArgs),
) -> bool {
    let subaccount = |args: &PrivateArgs| args.subaccount_index.or(pinned);
    a.0 == b.0 && subaccount(a.1) == subaccount(b.1) && a.1.market == b.1.market
}

/// The code of the next close frame, or `None` when the connection ends without one.
async fn close_code(stream: &mut WebSocketStream<MaybeTlsStream<TcpStream>>) -> Option<u16> {
    while let Some(Ok(frame)) = stream.next().await {
        if let Message::Close(frame) = frame {
            return frame.map(|frame| frame.code.into());
        }
    }
    None
}

/// `Ok(None)` for a channel name this SDK does not know; such frames are
/// skipped rather than failing the read loop.
fn parse_channel(value: &Value) -> Result<Option<PrivateChannel>> {
    if !value.is_string() {
        return Err(SdkError::Protocol(format!("malformed channel: {value}")));
    }
    Ok(serde_json::from_value(value.clone()).ok())
}

/// `Ok(None)`: a frame on a channel this SDK does not know; the caller skips it.
fn parse_event(text: &str) -> Result<Option<PrivateEvent>> {
    let value: Value = serde_json::from_str(text)?;

    if let Some(control) = value.get("control").and_then(|c| c.as_str()) {
        return Ok(Some(PrivateEvent::Control {
            control: control.to_string(),
            close_in_ms: value.get("close_in_ms").and_then(|v| v.as_u64()),
            time: value.get("time").and_then(|v| v.as_u64()),
        }));
    }

    // Command replies carry a top-level `result`.
    if let Some(result) = value.get("result").and_then(|r| r.as_str()) {
        let Some(channel) = parse_channel(value.get("channel").unwrap_or(&Value::Null))? else {
            return Ok(None);
        };
        let scope = value.get("data").cloned().unwrap_or(Value::Null);
        return Ok(Some(match result {
            "subscribed" => PrivateEvent::Subscribed {
                channel,
                scope,
                initial: value
                    .get("initial_message")
                    .filter(|v| !v.is_null())
                    .cloned(),
                syncing: value.get("state").and_then(|s| s.as_str()) == Some("syncing"),
                seq: value.get("seq").and_then(|s| s.as_u64()),
                time: value.get("time").and_then(|t| t.as_u64()),
            },
            "unsubscribed" => PrivateEvent::Unsubscribed { channel, scope },
            other => {
                return Err(SdkError::Protocol(format!("unknown result: {other}")));
            }
        }));
    }

    // Command rejections: `{"error": ..., "code": ...}` with no channel.
    if let Some(error) = value.get("error").and_then(|e| e.as_str())
        && value.get("channel").is_none()
    {
        return Ok(Some(PrivateEvent::CommandError {
            code: value
                .get("code")
                .and_then(|c| c.as_str())
                .unwrap_or_default()
                .to_string(),
            message: error.to_string(),
            retry_after_ms: value.get("retry_after_ms").and_then(|v| v.as_u64()),
        }));
    }

    let Some(channel) = parse_channel(value.get("channel").unwrap_or(&Value::Null))? else {
        return Ok(None);
    };
    let time = value.get("time").and_then(|t| t.as_u64()).unwrap_or(0);
    let scope = value.get("scope").cloned().unwrap_or(Value::Null);

    // Broadcast channel errors: `{"channel", "time", "scope", "error": {"code"}}`.
    if let Some(error) = value.get("error") {
        return Ok(Some(PrivateEvent::ChannelError {
            channel,
            time,
            scope,
            seq: value.get("seq").and_then(|s| s.as_u64()),
            as_of_seq: value.get("as_of_seq").and_then(|s| s.as_u64()),
            code: error
                .get("code")
                .and_then(|c| c.as_str())
                .unwrap_or_default()
                .to_string(),
        }));
    }

    let data = value.get("data").cloned().unwrap_or(Value::Null);
    if value.get("reset").and_then(|r| r.as_bool()) == Some(true) {
        return Ok(Some(PrivateEvent::Reset {
            channel,
            time,
            scope,
            data,
            seq: value.get("seq").and_then(|s| s.as_u64()),
            as_of_seq: value.get("as_of_seq").and_then(|s| s.as_u64()),
        }));
    }

    Ok(Some(PrivateEvent::Data {
        channel,
        scope,
        time,
        seq: value.get("seq").and_then(|s| s.as_u64()),
        data,
    }))
}

#[cfg(test)]
mod tests {
    use primitives::private_feed_limits::MAX_SUBSCRIPTIONS;
    use tokio::net::TcpListener;

    use super::*;
    use crate::test_server;

    /// Parses a frame that must be well-formed and on a known channel.
    fn parsed(text: &str) -> PrivateEvent {
        parse_event(text).unwrap().expect("frame was skipped")
    }

    #[test]
    fn parses_data_frame() {
        let text = r#"{"channel":"open_orders","time":1789234567123,"data":{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"order_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d8f","status":"open","cancel_reason":null,"side":"long","type":"limit","time_in_force":"gtt","reduce_only":false,"market":"BTC-PERP","order_size":"0.5","price":"65000","expires_at":1789234600000,"remaining_size":"0.5","filled_size":"0","avg_fill_price":null,"conditional":null,"time":1789234567123}}"#;
        let PrivateEvent::Data { channel, data, .. } = parsed(text) else {
            panic!("expected data");
        };
        assert_eq!(channel, PrivateChannel::OpenOrders);
        let order: PrivateOrder = serde_json::from_value(data).unwrap();
        assert_eq!(order.side, "long");
        assert_eq!(order.order_type.as_deref(), Some("limit"));
        assert_eq!(order.status, "open");
        assert_eq!(order.cancel_reason, None);
        assert_eq!(order.time_in_force.as_deref(), Some("gtt"));
        assert_eq!(order.expires_at, Some(1_789_234_600_000));
        assert!(order.conditional.is_none());
        assert_eq!(order.time, 1_789_234_567_123);
    }

    #[test]
    fn preserves_data_subscription_scope() {
        for scope in [
            serde_json::json!({"account_id": "1"}),
            serde_json::json!({"account_id": "1", "subaccount_index": 0, "market": "BTC-PERP"}),
        ] {
            let frame = serde_json::json!({
                "channel": "positions", "time": 5, "seq": 42, "scope": scope, "data": {}
            });
            let PrivateEvent::Data {
                scope: actual, seq, ..
            } = parsed(&frame.to_string())
            else {
                panic!("expected data");
            };
            assert_eq!(actual, scope);
            assert_eq!(seq, Some(42));
        }
        let PrivateEvent::Data { scope, .. } =
            parsed(r#"{"channel":"positions","time":5,"data":{}}"#)
        else {
            panic!("expected data");
        };
        assert!(scope.is_null());
    }

    #[tokio::test]
    async fn preserves_websocket_close_status() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;

        for status in [
            Some((1000, "normal closure")),
            Some((4001, "session expired")),
            None,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("ws://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut ws = accept_async(socket).await.unwrap();
                assert!(matches!(
                    ws.next().await.unwrap().unwrap(),
                    Message::Text(_)
                ));
                ws.send(Message::Text(
                    r#"{"result":"authenticated","account_id":"1"}"#.into(),
                ))
                .await
                .unwrap();
                ws.close(status.map(|(code, reason)| CloseFrame {
                    code: code.into(),
                    reason: reason.into(),
                }))
                .await
                .unwrap();
            });
            let mut feed = PrivateFeed::connect(&url, "test-key").await.unwrap();
            assert!(feed.close_info().is_none());
            assert!(feed.next().await.unwrap().is_none());
            assert_eq!(
                feed.close_info()
                    .map(|info| (info.code, info.reason.as_str())),
                status,
            );
            server.await.unwrap();
        }
    }

    #[test]
    fn parses_subscribe_reply_and_syncing() {
        let text = r#"{"result":"subscribed","channel":"positions","data":{"account_id":"1"},"initial_message":null,"state":"syncing","seq":42}"#;
        let PrivateEvent::Subscribed {
            channel,
            initial,
            syncing,
            seq,
            ..
        } = parsed(text)
        else {
            panic!("expected subscribed");
        };
        assert_eq!(channel, PrivateChannel::Positions);
        assert!(initial.is_none());
        assert!(syncing);
        assert_eq!(seq, Some(42));
    }

    #[test]
    fn parses_subscribe_reply_time() {
        let text = r#"{"result":"subscribed","channel":"open_orders","data":{"account_id":"1"},"initial_message":[],"seq":7,"time":1789234567123}"#;
        let PrivateEvent::Subscribed { time, syncing, .. } = parsed(text) else {
            panic!("expected subscribed");
        };
        assert!(!syncing);
        assert_eq!(time, Some(1_789_234_567_123));

        // A syncing confirmation (or an older server) carries none.
        let text = r#"{"result":"subscribed","channel":"positions","data":{"account_id":"1"},"initial_message":null,"state":"syncing","seq":42}"#;
        let PrivateEvent::Subscribed { time, .. } = parsed(text) else {
            panic!("expected subscribed");
        };
        assert_eq!(time, None);
    }

    #[test]
    fn preserves_subscription_sequence_boundaries() {
        for boundary in [
            serde_json::json!({}),
            serde_json::json!({"seq": 0}),
            serde_json::json!({"as_of_seq": u64::MAX}),
        ] {
            let seq = boundary.get("seq").and_then(Value::as_u64);
            let as_of_seq = boundary.get("as_of_seq").and_then(Value::as_u64);
            for termination in [false, true] {
                let mut frame = serde_json::json!({
                    "channel": "positions", "time": 5, "scope": {"account_id": "1"}
                });
                frame
                    .as_object_mut()
                    .unwrap()
                    .extend(boundary.as_object().unwrap().clone());
                if termination {
                    frame["error"] = serde_json::json!({"code": "gap"});
                } else {
                    frame["reset"] = Value::Bool(true);
                    frame["data"] = serde_json::json!([]);
                }
                let (actual_seq, actual_as_of) = match parsed(&frame.to_string()) {
                    PrivateEvent::Reset { seq, as_of_seq, .. } if !termination => (seq, as_of_seq),
                    PrivateEvent::ChannelError { seq, as_of_seq, .. } if termination => {
                        (seq, as_of_seq)
                    }
                    other => panic!("unexpected event: {other:?}"),
                };
                assert_eq!((actual_seq, actual_as_of), (seq, as_of_seq));
            }
        }
        let reply =
            r#"{"result":"subscribed","channel":"positions","data":{},"initial_message":[]}"#;
        assert!(matches!(
            parsed(reply),
            PrivateEvent::Subscribed { seq: None, .. }
        ));
    }

    #[test]
    fn parses_reset_and_gap() {
        let reset = r#"{"channel":"open_orders","time":5,"scope":{"account_id":"1"},"reset":true,"data":[]}"#;
        assert!(matches!(parsed(reset), PrivateEvent::Reset { .. }));

        let gap = r#"{"channel":"order_updates","time":5,"scope":{"account_id":"1"},"error":{"code":"gap"}}"#;
        let PrivateEvent::ChannelError { code, time, .. } = parsed(gap) else {
            panic!("expected channel error");
        };
        assert_eq!(code, "gap");
        assert_eq!(time, 5);
    }

    #[test]
    fn parses_command_error_with_retry() {
        let text = r#"{"error":"command rate limit exceeded; retry after 275 ms","code":"rate_limited","retry_after_ms":275}"#;
        let PrivateEvent::CommandError {
            code,
            retry_after_ms,
            ..
        } = parsed(text)
        else {
            panic!("expected command error");
        };
        assert_eq!(code, "rate_limited");
        assert_eq!(retry_after_ms, Some(275));
    }

    #[test]
    fn parses_fills_frame() {
        let text = r#"{"channel":"fills","time":1789234567123,"data":{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":2},"match_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d8f","liquidity":"taker","execution":"adl","side":"short","order_id":null,"agg_trade_id":null,"market":"BTC-PERP","size":"0.001","price":"50004","fee":"0.0225","realized_pnl":"-12.30","time":1789234567123}}"#;
        let PrivateEvent::Data { channel, data, .. } = parsed(text) else {
            panic!("expected data");
        };
        assert_eq!(channel, PrivateChannel::Fills);
        let fill: PrivateFill = serde_json::from_value(data).unwrap();
        assert_eq!(fill.market, "BTC-PERP");
        assert_eq!(fill.size, Decimal::new(1, 3));
        assert_eq!(fill.fee, Decimal::new(225, 4));
        // A forced close realizes PnL, and a loss keeps its sign.
        assert_eq!(fill.realized_pnl, Decimal::new(-1_230, 2));
        assert_eq!(fill.liquidity, "taker");
        assert_eq!(fill.execution, "adl");
        assert_eq!(fill.order_id, None);
        assert_eq!(fill.portfolio.portfolio_index, 2);
    }

    #[test]
    fn parses_cash_movements_frames() {
        let text = r#"{"channel":"cash_movements","time":1789234580000,"seq":3,"scope":{"account_id":"1234"},"data":{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"transfer_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d91","type":"transfer","role":"source","counterparty":{"account_id":"1234","subaccount_index":1,"portfolio_index":0},"to_address":null,"amount":"25","cash_balance":"975","time":1789234580000}}"#;
        let PrivateEvent::Data { channel, data, .. } = parsed(text) else {
            panic!("expected data");
        };
        assert_eq!(channel, PrivateChannel::CashMovements);
        let row: PrivateCashMovement = serde_json::from_value(data).unwrap();
        assert_eq!(row.amount, Decimal::new(25, 0));
        assert_eq!(row.cash_balance, Decimal::new(975, 0));
        assert_eq!(row.movement_type, PrivateCashMovementType::Transfer);
        assert_eq!(row.role, TransferRole::Source);
        assert_eq!(row.counterparty.map(|c| c.subaccount_index), Some(1));
        assert_eq!(row.to_address, None);

        // A withdrawal carries the recipient it was signed with.
        let text = r#"{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"transfer_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d90","type":"withdrawal","role":"source","counterparty":null,"to_address":"0x1111111111111111111111111111111111111111","amount":"250","cash_balance":"1000","time":1789234570000}"#;
        let row: PrivateCashMovement = serde_json::from_str(text).unwrap();
        assert_eq!(row.movement_type, PrivateCashMovementType::Withdrawal);
        assert_eq!(
            row.to_address.as_deref(),
            Some("0x1111111111111111111111111111111111111111")
        );

        // A vault deposit is a transfer leg under its own type.
        let text = r#"{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"transfer_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d8f","type":"vault_deposit","role":"source","counterparty":{"account_id":"18446744073709551614","subaccount_index":0,"portfolio_index":0},"to_address":null,"amount":"100","cash_balance":"900","time":1789234575000}"#;
        let row: PrivateCashMovement = serde_json::from_str(text).unwrap();
        assert_eq!(row.movement_type, PrivateCashMovementType::VaultDeposit);
        assert_eq!(row.role, TransferRole::Source);
        assert!(row.counterparty.is_some());

        // So is a vault withdrawal, credited to the withdrawer.
        let text = r#"{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"transfer_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d92","type":"vault_withdrawal","role":"destination","counterparty":{"account_id":"18446744073709551614","subaccount_index":0,"portfolio_index":0},"to_address":null,"amount":"40","cash_balance":"940","time":1789234576000}"#;
        let row: PrivateCashMovement = serde_json::from_str(text).unwrap();
        assert_eq!(row.movement_type, PrivateCashMovementType::VaultWithdrawal);
        assert_eq!(row.role, TransferRole::Destination);

        // A type from a later contract parses as Unknown.
        let text = r#"{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"transfer_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d8e","type":"fee_rebate","role":"destination","counterparty":null,"to_address":null,"amount":"1","cash_balance":"1251","time":1789234567124}"#;
        let row: PrivateCashMovement = serde_json::from_str(text).unwrap();
        assert_eq!(row.movement_type, PrivateCashMovementType::Unknown);
        assert_eq!(row.role, TransferRole::Destination);
    }

    #[test]
    fn parses_risk_transfers_frames() {
        let text = r#"{"channel":"risk_transfers","time":1789234580000,"seq":4,"scope":{"account_id":"1234"},"data":{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"transfer_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d92","cash_before":"-100","equity_transferred":"-600","positions":[{"market":"BTC-PERP","size":"-0.25","entry_price":"58000","mark_price":"60000"}],"time":1789234580000}}"#;
        let PrivateEvent::Data { channel, data, .. } = parsed(text) else {
            panic!("expected data");
        };
        assert_eq!(channel, PrivateChannel::RiskTransfers);
        let row: PrivateRiskTransfer = serde_json::from_value(data).unwrap();
        assert_eq!(row.portfolio.portfolio_index, 0);
        assert_eq!(row.cash_before, Decimal::new(-100, 0));
        assert_eq!(row.equity_transferred, Decimal::new(-600, 0));
        let [position] = row.positions.as_slice() else {
            panic!("expected one position, got {:?}", row.positions);
        };
        assert_eq!(position.market, "BTC-PERP");
        assert_eq!(position.size, Decimal::new(-25, 2));
        assert_eq!(position.entry_price, Decimal::new(58_000, 0));
        assert_eq!(position.mark_price, Decimal::new(60_000, 0));
    }

    #[test]
    fn parses_funding_payments_frames() {
        let text = r#"{"channel":"funding_payments","time":1789236000456,"seq":4,"scope":{"account_id":"1234"},"data":{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":2},"market":"BTC-PERP","period_start":1789232400000,"position_size":"-0.25","funding_rate":"0.0001","mark_price":"65000","payment":"1.625","cash_balance":"1251.625","time":1789236000456}}"#;
        let PrivateEvent::Data { channel, data, .. } = parsed(text) else {
            panic!("expected data");
        };
        assert_eq!(channel, PrivateChannel::FundingPayments);
        let row: PrivateFundingPayment = serde_json::from_value(data).unwrap();
        assert_eq!(row.portfolio.portfolio_index, 2);
        assert_eq!(row.market, "BTC-PERP");
        assert_eq!(row.position_size, Decimal::new(-25, 2));
        assert_eq!(row.funding_rate, "0.0001");
        assert_eq!(row.mark_price, Decimal::new(65_000, 0));
        assert_eq!(row.payment, Decimal::new(1_625, 3));
        assert_eq!(row.cash_balance, Decimal::new(1_251_625, 3));
        assert_eq!(row.period_start, 1_789_232_400_000);
        assert_eq!(row.time, 1_789_236_000_456);
    }

    #[test]
    fn parses_position_transfers_frames() {
        let text = r#"{"channel":"position_transfers","time":1789234580000,"seq":4,"scope":{"account_id":"1234"},"data":{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":2},"transfer_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d93","role":"source","counterparty":{"account_id":"1234","subaccount_index":1,"portfolio_index":0},"market":"BTC-PERP","size":"-0.25","entry_price":"58000","cash_transferred":"500","resulting_size":"0","resulting_entry_price":null,"realized_pnl":"0","cash_balance":"1750","time":1789234580000}}"#;
        let PrivateEvent::Data { channel, data, .. } = parsed(text) else {
            panic!("expected data");
        };
        assert_eq!(channel, PrivateChannel::PositionTransfers);
        let row: PrivatePositionTransfer = serde_json::from_value(data).unwrap();
        assert_eq!(row.role, TransferRole::Source);
        assert_eq!(row.counterparty.subaccount_index, 1);
        assert_eq!(row.market, "BTC-PERP");
        assert_eq!(row.size, Decimal::new(-25, 2));
        assert_eq!(row.entry_price, Decimal::new(58_000, 0));
        assert_eq!(row.cash_transferred, Decimal::new(500, 0));
        assert_eq!(row.resulting_size, Decimal::ZERO);
        assert_eq!(row.resulting_entry_price, None);
        assert_eq!(row.cash_balance, Decimal::new(1_750, 0));
    }

    #[test]
    fn parses_vault_shares_frames() {
        let text = r#"{"channel":"vault_shares","time":1789234580000,"seq":2,"scope":{"account_id":"1234"},"data":{"shares":"100099262"}}"#;
        let PrivateEvent::Data { channel, data, .. } = parsed(text) else {
            panic!("expected data");
        };
        assert_eq!(channel, PrivateChannel::VaultShares);
        let row: PrivateVaultShares = serde_json::from_value(data).unwrap();
        assert_eq!(row.shares, Shares::new_const(100_099_262));
    }

    #[test]
    fn position_parses_the_risk_view() {
        let text = r#"{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":2},"market":"BTC-PERP","size":"0.25","entry_price":"64998.50","mark_price":"65100","unrealized_pnl":"25.37","liquidation_price":"48210","imr":"1625","mmr":"812.5","leverage":10}"#;
        let position: PrivatePosition = serde_json::from_str(text).unwrap();
        assert_eq!(position.size, Decimal::new(25, 2));
        assert_eq!(position.unrealized_pnl, Some(Decimal::new(2_537, 2)));
        assert_eq!(position.liquidation_price, Some(Decimal::new(48_210, 0)));
        assert_eq!(position.mmr, Some(Decimal::new(8_125, 1)));
        assert_eq!(position.leverage, Some(10));
    }

    #[test]
    fn position_parses_an_unpriced_row() {
        // The six risk fields are null together while the portfolio lacks a mark.
        let text = r#"{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":2},"market":"BTC-PERP","size":"0.25","entry_price":"64998.50","mark_price":null,"unrealized_pnl":null,"liquidation_price":null,"imr":null,"mmr":null,"leverage":null}"#;
        let position: PrivatePosition = serde_json::from_str(text).unwrap();
        assert_eq!(position.entry_price, Decimal::new(6_499_850, 2));
        assert_eq!(position.mark_price, None);
        assert_eq!(position.liquidation_price, None);
        assert_eq!(position.leverage, None);
    }

    #[test]
    fn skips_frames_on_unknown_channels() {
        let data = r#"{"channel":"liquidations","time":1,"data":{}}"#;
        assert!(parse_event(data).unwrap().is_none());
        let reply =
            r#"{"result":"subscribed","channel":"liquidations","data":{},"initial_message":null}"#;
        assert!(parse_event(reply).unwrap().is_none());
        // A malformed channel value is still a protocol error, not a skip.
        assert!(parse_event(r#"{"channel":7,"time":1,"data":{}}"#).is_err());
    }

    #[test]
    fn portfolio_parses_decimal_string_money() {
        let text = r#"{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"in_liquidation":false,"cash_balance":"1.2345","equity":"1.5","unrealized_pnl":null,"total_notional_value":null,"total_imr":"0.1","total_mmr":null,"free_collateral":null,"margin_ratio":15.0}"#;
        let portfolio: PrivatePortfolio = serde_json::from_str(text).unwrap();
        assert_eq!(portfolio.cash_balance, Decimal::new(12_345, 4));
        assert_eq!(portfolio.equity, Some(Decimal::new(15, 1)));
        assert_eq!(portfolio.unrealized_pnl, None);
        assert_eq!(portfolio.total_imr, Some(Decimal::new(1, 1)));
        assert_eq!(portfolio.margin_ratio, Some(15.0));
    }

    #[test]
    fn portfolio_rejects_integer_money() {
        let text = r#"{"portfolio":{"account_id":"1234","subaccount_index":0,"portfolio_index":0},"in_liquidation":false,"cash_balance":12345,"equity":null,"unrealized_pnl":null,"total_notional_value":null,"total_imr":null,"total_mmr":null,"free_collateral":null,"margin_ratio":null}"#;
        let error = serde_json::from_str::<PrivatePortfolio>(text).unwrap_err();
        assert!(error.to_string().contains("expected a USDC decimal string"));
    }

    /// Accepts the next connection and confirms its auth command.
    async fn authenticate(listener: &TcpListener) -> test_server::ServerSocket {
        let reply = serde_json::json!({"result": "authenticated", "account_id": "1"});
        authenticate_with(listener, reply).await
    }

    /// Accepts the next connection and answers its auth command with `reply`.
    async fn authenticate_with(listener: &TcpListener, reply: Value) -> test_server::ServerSocket {
        let mut ws = test_server::accept(listener).await;
        assert_eq!(
            test_server::receive(&mut ws).await,
            serde_json::json!({"method": "auth", "args": {"api_key": "test-key"}})
        );
        test_server::send(&mut ws, reply).await;
        ws
    }

    /// A key pinned to a subaccount reaches only that subaccount, so args that name it and args
    /// that name none are one subscription on the server.
    #[tokio::test(start_paused = true)]
    async fn a_pinned_key_keeps_one_subscription_however_the_args_name_its_subaccount() {
        let (listener, url) = test_server::listen().await;
        let pinned = || serde_json::json!({"result": "authenticated", "account_id": "1", "subaccount_index": 3});
        let script = async move {
            let mut ws = authenticate_with(&listener, pinned()).await;
            for _ in 0..4 {
                test_server::receive(&mut ws).await;
            }
            test_server::close(&mut ws, 1012).await;

            // `positions` comes back once, and the unsubscribed `open_orders` not at all.
            let mut ws = authenticate_with(&listener, pinned()).await;
            let mut channels = Vec::new();
            for _ in 0..2 {
                channels.push(test_server::receive(&mut ws).await["channel"].clone());
            }
            assert_eq!(channels, ["positions", "fills"]);
            listener
        };

        test_server::run(script, async {
            let mut feed = PrivateFeed::connect(&url, "test-key").await.unwrap();
            let named = || PrivateArgs {
                subaccount_index: Some(3),
                ..PrivateArgs::default()
            };
            let unnamed = PrivateArgs::default;
            feed.subscribe(PrivateChannel::Positions, unnamed())
                .await
                .unwrap();
            feed.subscribe(PrivateChannel::Positions, named())
                .await
                .unwrap();
            feed.subscribe(PrivateChannel::OpenOrders, unnamed())
                .await
                .unwrap();
            feed.unsubscribe(PrivateChannel::OpenOrders, named())
                .await
                .unwrap();
            assert!(feed.next().await.unwrap().is_none());

            feed.reconnect().await.unwrap();
            // A marker after the kept subscriptions, so the script sees every command before it.
            feed.subscribe(PrivateChannel::Fills, unnamed())
                .await
                .unwrap();
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_authenticates_again_and_sends_order_updates_first() {
        let (listener, url) = test_server::listen().await;
        let script = async move {
            let mut ws = authenticate(&listener).await;
            for _ in 0..3 {
                test_server::receive(&mut ws).await;
            }
            test_server::close(&mut ws, 1012).await;

            let mut ws = authenticate(&listener).await;
            let mut channels = Vec::new();
            for _ in 0..3 {
                channels.push(test_server::receive(&mut ws).await["channel"].clone());
            }
            // `order_updates` first, then the `open_orders` snapshot.
            assert_eq!(channels, ["order_updates", "open_orders", "positions"]);
            test_server::send(
                &mut ws,
                serde_json::json!({"result": "subscribed", "channel": "order_updates", "seq": 5}),
            )
            .await;
            listener
        };

        let event = test_server::run(script, async {
            let mut feed = PrivateFeed::connect(&url, "test-key").await.unwrap();
            for channel in [
                PrivateChannel::OpenOrders,
                PrivateChannel::Positions,
                PrivateChannel::OrderUpdates,
            ] {
                feed.subscribe(channel, PrivateArgs::default())
                    .await
                    .unwrap();
            }
            assert!(feed.next().await.unwrap().is_none());
            feed.reconnect().await.unwrap();
            assert!(feed.close_info().is_none());
            feed.next().await.unwrap()
        })
        .await;
        assert!(
            matches!(
                event,
                Some(PrivateEvent::Subscribed {
                    channel: PrivateChannel::OrderUpdates,
                    seq: Some(5),
                    ..
                })
            ),
            "{event:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_sends_every_subscription_again_past_the_server_burst() {
        const SUBSCRIPTIONS: u32 = 40;
        let (listener, url) = test_server::listen().await;
        let script = async move {
            let mut ws = authenticate(&listener).await;
            for _ in 0..SUBSCRIPTIONS {
                test_server::receive(&mut ws).await;
            }
            test_server::close(&mut ws, 1012).await;

            let mut ws = authenticate(&listener).await;
            for subaccount_index in 0..SUBSCRIPTIONS {
                let command = test_server::receive(&mut ws).await;
                assert_eq!(command["args"]["subaccount_index"], subaccount_index);
            }
            test_server::send(
                &mut ws,
                serde_json::json!({"result": "subscribed", "channel": "positions", "seq": 5}),
            )
            .await;
            listener
        };

        let event = test_server::run(script, async {
            let mut feed = PrivateFeed::connect(&url, "test-key").await.unwrap();
            for subaccount_index in 0..SUBSCRIPTIONS {
                let args = PrivateArgs {
                    subaccount_index: Some(subaccount_index),
                    ..PrivateArgs::default()
                };
                feed.subscribe(PrivateChannel::Positions, args)
                    .await
                    .unwrap();
            }
            assert!(feed.next().await.unwrap().is_none());
            feed.reconnect().await.unwrap();
            feed.next().await.unwrap()
        })
        .await;
        assert!(
            matches!(event, Some(PrivateEvent::Subscribed { .. })),
            "{event:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_gives_an_auth_error_only_for_a_refused_key() {
        let (listener, url) = test_server::listen().await;
        let script = async move {
            let mut ws = authenticate(&listener).await;
            test_server::close(&mut ws, 1012).await;

            // A close during auth is not a refused key.
            let mut ws = test_server::accept(&listener).await;
            test_server::receive(&mut ws).await;
            test_server::close(&mut ws, 1012).await;

            // Nor is a server that could not check the key.
            let mut ws = test_server::accept(&listener).await;
            test_server::receive(&mut ws).await;
            let unavailable = "API key auth is temporarily unavailable";
            test_server::send(&mut ws, serde_json::json!({"error": unavailable})).await;
            test_server::close(&mut ws, 1011).await;

            // Nor is an error reply with no close frame after it.
            let mut ws = test_server::accept(&listener).await;
            test_server::receive(&mut ws).await;
            test_server::send(&mut ws, serde_json::json!({"error": "Invalid API Key"})).await;
            drop(ws);

            let mut ws = test_server::accept(&listener).await;
            test_server::receive(&mut ws).await;
            test_server::send(&mut ws, serde_json::json!({"error": "Invalid API Key"})).await;
            test_server::close(&mut ws, 4001).await;
            listener
        };

        test_server::run(script, async {
            let mut feed = PrivateFeed::connect(&url, "test-key").await.unwrap();
            assert!(feed.next().await.unwrap().is_none());
            for _ in 0..3 {
                let error = feed.reconnect().await.unwrap_err();
                assert!(matches!(error, SdkError::Protocol(_)), "{error:?}");
            }
            let error = feed.reconnect().await.unwrap_err();
            assert!(matches!(error, SdkError::Auth(_)), "{error:?}");
            // The feed keeps the connection that closed.
            assert_eq!(feed.close_info().map(|close| close.code), Some(1012));
        })
        .await;
    }

    /// The server's command limit: a bucket of the burst's size, refilled at the command rate,
    /// one token a command.
    #[test]
    fn paced_resubscribes_stay_within_the_server_command_limit() {
        let (burst, rate) = (f64::from(COMMAND_BURST), f64::from(COMMANDS_PER_SECOND));
        let mut tokens = burst;
        let mut waited = Duration::ZERO;
        for sent in 0..MAX_SUBSCRIPTIONS {
            let wait = resubscribe_wait(sent);
            waited += wait;
            tokens = (tokens + wait.as_secs_f64() * rate).min(burst);
            assert!(tokens >= 1.0, "command {sent} is rate limited");
            tokens -= 1.0;
        }
        assert!(waited <= Duration::from_secs(4), "{waited:?}");
    }
}
