//! Client for the exchange's public market data stream
//! (e.g. `ws://host:8080/ws/v0/stream`).
//!
//! The stream requires the permessage-deflate WebSocket extension, provided
//! by the bundled WebSocket transport. A subscription
//! is identified by its exact channel and argument strings; unsubscribe with
//! the same arguments you subscribed with.
//!
//! Channel semantics to honor:
//! - A subscribe confirms at the stream's next periodic refresh; the confirmation carries the
//!   initial snapshot.
//! - The server may re-send a confirmation with a fresh snapshot at any time. When it does, discard
//!   accumulated state and start over from the new snapshot.
//! - On a `going_away` control frame, reconnect before the deadline it carries: see
//!   [`PublicFeed::reconnect`].

use std::collections::HashMap;
use std::str::FromStr;

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, SdkError};
use crate::types::{MarketInfo, PerpMarket, Side, TimeStampMillis};
use crate::ws_client::{self, Incoming, WsSink, WsSource};

/// A subscribe/unsubscribe verb in the subscription command grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandMethod {
    Subscribe,
    Unsubscribe,
}

/// One client command frame: `{"channel", "method", "args"}` where every
/// arg value is a string. The server parses exactly this shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientCommand {
    pub channel: String,
    pub method: CommandMethod,
    pub args: HashMap<String, String>,
}

impl ClientCommand {
    fn new(channel: &str, method: CommandMethod, args: &[(&str, &str)]) -> Self {
        Self {
            channel: channel.to_string(),
            method,
            args: args
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }
}

/// One decoded feed event.
#[derive(Debug)]
pub enum PublicEvent {
    /// A data message on a subscribed stream.
    Message(PublicMessage),
    /// Subscribe confirmation; `initial` is the stream's snapshot payload
    /// (`null` for streams with no data yet). Arriving unsolicited, it is a
    /// state reset.
    Subscribed {
        channel: String,
        params: Value,
        initial: Value,
        /// The stream's sequence baseline as of `initial`: increments by 1 per data frame
        /// on this subscription unless a gap occurs.
        seq: u64,
        time: TimeStampMillis,
    },
    Unsubscribed {
        channel: String,
        params: Value,
        time: TimeStampMillis,
    },
    /// Per-subscription failure; the subscription is gone.
    SubscriptionError {
        channel: String,
        params: Value,
        reason: String,
        time: TimeStampMillis,
    },
    /// A command the server could not parse or resolve.
    CommandError { error: String },
    /// Connection-scoped control frame, e.g. `going_away` with a close
    /// deadline. Unknown control values must be ignored, not treated as
    /// errors.
    Control {
        control: String,
        close_in_ms: Option<u64>,
        time: Option<TimeStampMillis>,
    },
}

/// A data frame: `{"channel", ["params",] "time", ["seq",] "data"}`.
#[derive(Debug)]
pub struct PublicMessage {
    pub channel: String,
    pub params: Value,
    /// Engine timestamp.
    pub time: TimeStampMillis,
    /// Per-stream sequence number: contiguous within one `(channel, params)`
    /// stream.
    pub seq: u64,
    pub data: Value,
}

impl PublicMessage {
    /// Decodes `data` into the channel's typed payload.
    pub fn decode(&self) -> Result<ChannelData> {
        ChannelData::decode(&self.channel, &self.data)
    }

    /// The market this stream is parameterized by, from `params`.
    pub fn market(&self) -> Option<&str> {
        self.params.get("market").and_then(|m| m.as_str())
    }

    /// The stream's perp market, parsed from `params`.
    pub fn perp_market(&self) -> Option<PerpMarket> {
        PerpMarket::from_str(self.market()?).ok()
    }
}

/// Typed payloads for the served public channels.
#[derive(Debug)]
pub enum ChannelData {
    /// Live tick and step sizes, status, leverage tiers and slippage cap.
    MarketInfo(MarketInfo),
    Ticker(Box<Ticker>),
    /// `tickers`: only the markets that changed in the interval.
    Tickers(HashMap<String, Ticker>),
    /// Top-of-book snapshot; `None` when the book is empty.
    OrderBook(Option<Book>),
    /// Touched levels; a level with `quantity == 0` is removed.
    OrderBookDiff(Option<Book>),
    /// Executed trades, oldest first within a tick; `None` before any trade.
    AggTrades(Option<Vec<PublicAggTrade>>),
    Candle(Candle),
    IndexPrice(IndexPrice),
    /// `system`: the subscription's initial message, holding every announcement currently
    /// displayable. Ticks arrive as [`ChannelData::SystemMessagesDelta`].
    SystemMessages(Vec<SystemMessage>),
    /// `system`: what changed since the last frame. Apply `posted` as an upsert keyed by `id`,
    /// then drop the ids in `removed` (withdrawn, superseded, and expired alike).
    SystemMessagesDelta(SystemMessagesDelta),
    /// `liquidations`: closed totals buckets and records past their disclosure delay, as a
    /// boundary releases them, or the recent history of both on subscribe. Both arrays are
    /// appends; `None` before anything has been released.
    Liquidations(Option<LiquidationsFrame>),
    /// `adl_state`: each market's backstop capacity band, keyed by market symbol. A tick
    /// carries only the markets whose band changed; the subscribe snapshot carries every market.
    AdlState(HashMap<String, AdlMarketState>),
    /// `vault_nav`: the vault's net asset value and the value of one share, as the engine
    /// would price a deposit right now.
    VaultNav(VaultNav),
    /// `vault_trades`: the vault's disclosed trades, oldest first, as a boundary releases them,
    /// or the recent history on subscribe. Appends; `None` before anything has been released.
    VaultTrades(Option<Vec<VaultTrade>>),
    /// `vault_positions`: per-market rows of the vault's aggregate position, each disclosed 30
    /// minutes after the change or once the market has 1000 newer ones. A tick carries the
    /// markets whose position changed; the subscribe snapshot carries every market whose
    /// position has moved. A row replaces the entry for its market. `None` before anything has
    /// been disclosed.
    VaultPositions(Option<Vec<VaultPosition>>),
    /// A channel this SDK version doesn't know; raw payload preserved.
    Unknown(Value),
}

impl ChannelData {
    pub fn decode(channel: &str, data: &Value) -> Result<Self> {
        let parsed = match channel {
            "market_info" => ChannelData::MarketInfo(from_value(data)?),
            "ticker" => ChannelData::Ticker(Box::new(from_value(data)?)),
            "tickers" => ChannelData::Tickers(from_value(data)?),
            "order_book" => ChannelData::OrderBook(from_value(data)?),
            "order_book_diff" => ChannelData::OrderBookDiff(from_value(data)?),
            "agg_trades" => ChannelData::AggTrades(from_value(data)?),
            "candles" => ChannelData::Candle(from_value(data)?),
            "index_price" => ChannelData::IndexPrice(from_value(data)?),
            // The channel serves two shapes: the subscribe snapshot carries `messages`, every
            // tick after it carries `posted`/`removed`.
            "system" if data.get("messages").is_some() => {
                ChannelData::SystemMessages(from_value::<SystemMessages>(data)?.messages)
            }
            "system" => ChannelData::SystemMessagesDelta(from_value(data)?),
            "liquidations" => ChannelData::Liquidations(from_value(data)?),
            "adl_state" => ChannelData::AdlState(from_value(data)?),
            "vault_nav" => ChannelData::VaultNav(from_value(data)?),
            "vault_trades" => ChannelData::VaultTrades(from_value(data)?),
            "vault_positions" => ChannelData::VaultPositions(from_value(data)?),
            _ => ChannelData::Unknown(data.clone()),
        };
        Ok(parsed)
    }
}

fn from_value<T: serde::de::DeserializeOwned>(data: &Value) -> Result<T> {
    serde_json::from_value(data.clone()).map_err(SdkError::from)
}

/// The `system` channel's subscribe envelope: a single `messages` array.
#[derive(Debug, Deserialize)]
struct SystemMessages {
    messages: Vec<SystemMessage>,
}

/// The `system` channel's tick envelope: what changed since the last frame.
///
/// A supersede arrives as one delta naming the replacement in `posted` and the retired id in
/// `removed`, so a client that applies both in order never shows two banners for one event.
#[derive(Debug, Clone, Deserialize)]
pub struct SystemMessagesDelta {
    /// Announcements that appeared. Apply as an upsert keyed by `id`: a server restart
    /// re-sends active announcements.
    #[serde(default)]
    pub posted: Vec<SystemMessage>,
    /// Ids that left the displayable set (withdrawn, superseded, or past `display_until`).
    #[serde(default)]
    #[serde(deserialize_with = "de_u64_strings")]
    pub removed: Vec<u64>,
}

/// One operator announcement.
///
/// Drive logic from `kind`, `severity`, `scope`, and the timestamps; never match on
/// `text`, whose wording is not part of the protocol. `kind` and `severity` are strings, so an
/// unrecognised value parses instead of failing the whole frame.
#[derive(Debug, Clone, Deserialize)]
pub struct SystemMessage {
    /// Stable identifier, ascending; a decimal string on the wire. Reconcile against what you
    /// are already showing.
    #[serde(deserialize_with = "de_u64_string")]
    pub id: u64,
    /// `maintenance`, `incident`, or `info`.
    pub kind: String,
    /// `info`, `warning`, or `critical`. Independent of `kind`.
    pub severity: String,
    /// Affected surfaces: any of `order_entry`, `public_market_data`, `private_market_data`,
    /// `rest`. Never empty.
    pub scope: Vec<String>,
    /// Human-readable commentary.
    pub text: String,
    /// When the announcement was committed.
    pub posted_at: TimeStampMillis,
    /// When the announced event happens.
    pub effective_at: TimeStampMillis,
    /// When to stop displaying it.
    pub display_until: TimeStampMillis,
}

/// One price level: the price in quote units per base unit and the resting quantity in
/// base units, a positive magnitude on both sides (the side is the array the level sits
/// in). On the wire a level is the pair `["<price>", "<quantity>"]` of decimal strings.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(from = "(Decimal, Decimal)")]
pub struct BookLevel {
    pub price: Decimal,
    pub quantity: Decimal,
}

impl From<(Decimal, Decimal)> for BookLevel {
    fn from((price, quantity): (Decimal, Decimal)) -> Self {
        Self { price, quantity }
    }
}

/// Bids highest-first, asks lowest-first. In a diff, a level with `quantity == 0` means
/// removal.
#[derive(Debug, Clone, Deserialize)]
pub struct Book {
    pub bids: Vec<BookLevel>,
    pub asks: Vec<BookLevel>,
}

/// All prices are decimal strings in quote units; `null` until known.
#[derive(Debug, Clone, Deserialize)]
pub struct Ticker {
    pub index_price: Option<String>,
    pub mark_price: Option<String>,
    pub perp_index_price: Option<String>,
    pub last_price: Option<String>,
    pub bid: Option<String>,
    pub ask: Option<String>,
    pub high_24hr: Option<String>,
    pub low_24hr: Option<String>,
    pub volume_24hr: String,
    pub turnover_24hr: String,
    pub open_interest: String,
    pub price_change_24hr: Option<String>,
    pub price_change_percent_24hr: Option<String>,
    /// Predicted rate for the current period.
    pub funding_rate: Option<String>,
    pub next_funding_time: Option<TimeStampMillis>,
    pub previous_funding_rate: Option<String>,
    pub previous_funding_time: Option<TimeStampMillis>,
}

/// A public aggregated trade: the taker's side, the price in quote units per base unit
/// and the quantity in base units. The same row as the REST aggregated-trades endpoint.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct PublicAggTrade {
    /// Public aggregated-trade id: unique and strictly increasing per market, shared
    /// with the REST aggregated-trades endpoint. Carried as a decimal string on the wire
    /// (the value range exceeds JS-safe integers). `None` (`null` on the wire) only for
    /// trades from the first partial millisecond after a server restart.
    #[serde(deserialize_with = "de_opt_u64_string")]
    pub agg_trade_id: Option<u64>,
    /// `long` when the taker bought, `short` when the taker sold.
    pub side: Side,
    pub price: Decimal,
    pub quantity: Decimal,
    pub timestamp: TimeStampMillis,
}

/// One `liquidations` frame: a tick's releases, or the subscribe snapshot's history.
///
/// A liquidation spell runs from a portfolio's first forced fill until the engine reports it
/// healthy again or transfers it into the vault. Nothing is published while it is open. Its
/// notional counts in the 60-second bucket its end falls in (`totals`, published once the
/// bucket closes); its per-market record follows 60 minutes later (`records`). A tick may
/// arrive as two frames at one boundary, one per array.
#[derive(Debug, Clone, Deserialize)]
pub struct LiquidationsFrame {
    /// Closed buckets, oldest first.
    #[serde(default)]
    pub totals: Vec<LiquidationTotals>,
    /// Records past their disclosure delay, in disclosure order.
    #[serde(default)]
    pub records: Vec<LiquidationRecord>,
}

/// One market's liquidation totals over one closed 60-second bucket. Notionals are decimal
/// dollar strings; counts are of `liquidation` and `backstop` records by the closed side.
#[derive(Debug, Clone, Deserialize)]
pub struct LiquidationTotals {
    pub bucket_start: TimeStampMillis,
    pub liquidated_long_notional: String,
    pub liquidated_short_notional: String,
    pub backstop_notional: String,
    pub adl_notional: String,
    pub liquidated_long_count: u32,
    pub liquidated_short_count: u32,
}

/// One disclosed liquidation record: a spell's outcome in one market, a position transferred
/// into the vault, or an auto-deleveraging crossing.
///
/// `kind` and `liquidated_side` are strings so an unrecognised value parses instead of failing
/// the whole frame: `kind` is `liquidation`, `backstop`, or `adl`; `liquidated_side` is `long`
/// or `short`, the side of the position that was force-closed.
#[derive(Debug, Clone, Deserialize)]
pub struct LiquidationRecord {
    /// Unique within the market and strictly increasing in commit order; shared with the REST
    /// history.
    /// Carried as a decimal string on the wire (the value range exceeds JS-safe integers).
    #[serde(deserialize_with = "de_u64_string")]
    pub id: u64,
    pub kind: String,
    pub liquidated_side: String,
    /// Base units closed over the spell in this market.
    pub size: String,
    /// Dollar notional of `size` at the record's price.
    pub notional: String,
    /// `notional / size`: the fill VWAP, the mark at transfer, or the crossing price.
    pub avg_price: String,
    /// The account still held a position in this market when the spell ended.
    pub partial: bool,
    /// Legs: fills, counterparties, or 1 for a transfer.
    pub fills: u32,
    /// The `agg_trades` channel's aggregated-trade ids the legs printed as, in tape order.
    #[serde(deserialize_with = "de_u64_strings")]
    pub agg_trade_ids: Vec<u64>,
    pub started_at: TimeStampMillis,
    pub ended_at: TimeStampMillis,
    /// `ended_at` plus the disclosure delay.
    pub disclosed_at: TimeStampMillis,
}

/// One market's entry on the `adl_state` channel: roughly, the health of the backstop behind
/// the market's liquidation bucket. An approximate warning, not a prediction of the engine's
/// next action.
///
/// `state` is a string so an unrecognised value parses instead of failing the whole frame.
#[derive(Debug, Clone, Deserialize)]
pub struct AdlMarketState {
    /// One of:
    /// - `normal`: the backstop is whole;
    /// - `warning`: it has been drawn down;
    /// - `at_risk`: it is thin, and the next breach could end in a deleverage.
    ///
    /// A halted market may rarely read `unavailable`.
    pub state: String,
}

/// The `vault_nav` channel: the vault's net asset value and its shares outstanding. Cash is in
/// dollars; shares are integers.
#[derive(Debug, Clone, Deserialize)]
pub struct VaultNav {
    /// The vault's net asset value in dollars.
    pub nav: Decimal,
    /// Shares the vault has issued. One share is worth `nav` over this.
    #[serde(deserialize_with = "de_u64_string")]
    pub shares_outstanding: u64,
}

/// The vault's share of one aggregated trade on the `vault_trades` channel, published 30 minutes
/// after the trade or as soon as the market has 1000 newer vault trades. Nothing says which
/// vault portfolio traded.
#[derive(Debug, Clone, Deserialize)]
pub struct VaultTrade {
    /// The `agg_trades` channel's aggregated-trade id the record belongs to, and its id: unique
    /// within the market and strictly increasing in commit order.
    #[serde(deserialize_with = "de_u64_string")]
    pub agg_trade_id: u64,
    /// `long` when the vault bought, `short` when it sold.
    pub side: String,
    /// `maker` or `taker`.
    pub role: String,
    /// Traded quantity in base units.
    pub size: Decimal,
    /// Trade price in quote units per base unit.
    pub price: Decimal,
    /// Engine time of the trade.
    pub time: TimeStampMillis,
}

/// One market's aggregate vault position on the `vault_positions` channel, after the last entry
/// of a millisecond that moved it.
#[derive(Debug, Clone, Deserialize)]
pub struct VaultPosition {
    pub market: String,
    /// Engine time of the row's millisecond.
    pub time: TimeStampMillis,
    /// The vault's net position in base units: positive long, negative short, zero when flat.
    pub size: Decimal,
    /// The unrealised PnL of the vault's positions in the market at `mark_price`, in quote
    /// units; `None` before the market's first mark.
    pub unrealized_pnl: Option<Decimal>,
    /// The latest mark at the row; `None` before the market's first.
    pub mark_price: Option<Decimal>,
}

/// Deserialize a string-encoded u64 (e.g. `"5242883"`).
fn de_u64_string<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    let raw = String::deserialize(d)?;
    raw.parse::<u64>().map_err(serde::de::Error::custom)
}

/// Deserialize an array of string-encoded u64s.
fn de_u64_strings<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<u64>, D::Error> {
    let raw: Vec<String> = Vec::deserialize(d)?;
    raw.into_iter()
        .map(|s| s.parse::<u64>().map_err(serde::de::Error::custom))
        .collect()
}

/// Deserialize an optional string-encoded u64 (e.g. `"5242883"`).
fn de_opt_u64_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<u64>, D::Error> {
    let raw: Option<String> = Option::deserialize(d)?;
    raw.map(|s| s.parse::<u64>().map_err(serde::de::Error::custom))
        .transpose()
}

#[derive(Debug, Clone, Deserialize)]
pub struct Candle {
    pub open_time: TimeStampMillis,
    pub close_time: TimeStampMillis,
    pub open: String,
    pub high: String,
    pub low: String,
    pub close: String,
    pub volume: String,
    pub quote_volume: String,
    pub trade_count: u64,
    pub closed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IndexPrice {
    pub index_price: Option<String>,
}

/// A connected public feed.
///
/// # Examples
///
/// ```no_run
/// use sdk::{ChannelData, PublicEvent, PublicFeed};
///
/// # async fn run() -> sdk::Result<()> {
/// let mut feed = PublicFeed::connect("ws://localhost:8080/ws/v0/stream").await?;
/// feed.subscribe("agg_trades", &[("market", "BTC-PERP")]).await?;
///
/// while let Some(event) = feed.next().await? {
///     if let PublicEvent::Message(msg) = event {
///         if let (Some(market), ChannelData::AggTrades(Some(trades))) =
///             (msg.perp_market(), msg.decode()?)
///         {
///             for trade in trades {
///                 println!("{market} {:?} {} @ {}", trade.side, trade.quantity, trade.price);
///             }
///         }
///     }
/// }
/// # Ok(())
/// # }
/// ```
pub struct PublicFeed {
    sink: WsSink,
    source: WsSource,
    url: String,
    /// The subscribe commands to send again on a new connection.
    subscriptions: Vec<ClientCommand>,
}

// The feed crosses threads and lives in shared handles in caller code, so both auto traits are
// part of its API. The erased transport halves must keep declaring them.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PublicFeed>();
};

impl PublicFeed {
    /// Connects to the public feed, e.g. `ws://localhost:8080/ws/v0/stream`,
    /// or over TLS with a `wss://` URL.
    ///
    /// # Errors
    ///
    /// Fails on invalid URLs and on TLS or handshake failures.
    pub async fn connect(url: &str) -> Result<Self> {
        let (sink, source) = ws_client::connect(url).await?;
        Ok(Self {
            sink,
            source,
            url: url.to_string(),
            subscriptions: Vec::new(),
        })
    }

    /// Sends a subscribe command. Args are `(key, value)` string pairs, e.g.
    /// `[("market", "BTC-PERP"), ("limit", "20")]`. Confirmation arrives as
    /// [`PublicEvent::Subscribed`] at the stream's next refresh (within ~2 s;
    /// the server errors the subscription after 10 s unconfirmed).
    ///
    /// The feed keeps the subscription until you unsubscribe with the same args, and
    /// [`Self::reconnect`] sends it again. It keeps it also when this send fails.
    pub async fn subscribe(&mut self, channel: &str, args: &[(&str, &str)]) -> Result<()> {
        let command = ClientCommand::new(channel, CommandMethod::Subscribe, args);
        if !self.subscriptions.contains(&command) {
            self.subscriptions.push(command.clone());
        }
        self.send(&command).await
    }

    /// Sends an unsubscribe command; confirmed immediately, even if the
    /// stream was not subscribed.
    pub async fn unsubscribe(&mut self, channel: &str, args: &[(&str, &str)]) -> Result<()> {
        let command = ClientCommand::new(channel, CommandMethod::Unsubscribe, args);
        self.subscriptions
            .retain(|kept| kept.channel != command.channel || kept.args != command.args);
        self.send(&command).await
    }

    async fn send(&mut self, command: &ClientCommand) -> Result<()> {
        let text = serde_json::to_string(command)?;
        self.sink.send_text(&text).await?;
        Ok(())
    }

    /// The next feed event, or `None` when the server closes the connection: call
    /// [`Self::reconnect`] to continue. Answers the server's pings internally.
    pub async fn next(&mut self) -> Result<Option<PublicEvent>> {
        loop {
            match self.source.next().await? {
                Some(Incoming::Text(text)) => return Ok(Some(parse_event(&text)?)),
                Some(Incoming::Ping(payload)) => self.sink.send_pong(&payload).await?,
                Some(Incoming::Binary) => continue,
                Some(Incoming::Close) | None => return Ok(None),
            }
        }
    }

    /// Replaces the connection with a new one, and sends each kept subscription again. Each one
    /// confirms as [`PublicEvent::Subscribed`] with a fresh snapshot: discard the state held for
    /// it and start over.
    ///
    /// This is one dial with no time limit. Wait before you call it again after a failure, and
    /// wrap it in a timeout if you need one.
    ///
    /// # Errors
    ///
    /// Fails when the dial or a send fails. The feed then keeps its old connection.
    pub async fn reconnect(&mut self) -> Result<()> {
        let mut feed = Self::connect(&self.url).await?;
        for command in &self.subscriptions {
            feed.send(command).await?;
        }
        (self.sink, self.source) = (feed.sink, feed.source);
        Ok(())
    }
}

fn parse_event(text: &str) -> Result<PublicEvent> {
    let value: Value = serde_json::from_str(text)?;

    if let Some(error) = value.get("error").and_then(|e| e.as_str())
        && value.get("channel").is_none()
    {
        return Ok(PublicEvent::CommandError {
            error: error.to_string(),
        });
    }

    if let Some(control) = value.get("control").and_then(|c| c.as_str()) {
        return Ok(PublicEvent::Control {
            control: control.to_string(),
            close_in_ms: value.get("close_in_ms").and_then(|v| v.as_u64()),
            time: value
                .get("time")
                .and_then(|v| v.as_u64())
                .map(TimeStampMillis::from_millis),
        });
    }

    let channel = value
        .get("channel")
        .and_then(|c| c.as_str())
        .ok_or_else(|| SdkError::Protocol(format!("frame without channel: {text}")))?
        .to_string();
    let params = value.get("params").cloned().unwrap_or(Value::Null);
    let time =
        TimeStampMillis::from_millis(value.get("time").and_then(|t| t.as_u64()).unwrap_or(0));
    let data = value.get("data").cloned().unwrap_or(Value::Null);

    // Control replies carry `data.result`; plain data frames don't.
    match data.get("result").and_then(|r| r.as_str()) {
        Some("subscribed") => {
            // `initial_message` is the baseline wrapper `{"seq":N,"data":<snapshot-or-null>}`;
            // the server confirms only once it has the baseline, so the wrapper is always
            // present.
            let mut wrapper = match data.get("initial_message") {
                Some(Value::Object(w)) => w.clone(),
                _ => {
                    return Err(SdkError::Protocol(format!(
                        "confirmation without the initial_message baseline wrapper: {text}"
                    )));
                }
            };
            let seq = wrapper.get("seq").and_then(|s| s.as_u64()).ok_or_else(|| {
                SdkError::Protocol(format!("initial_message without a seq baseline: {text}"))
            })?;
            let initial = wrapper.remove("data").unwrap_or(Value::Null);
            Ok(PublicEvent::Subscribed {
                channel,
                params,
                initial,
                seq,
                time,
            })
        }
        Some("unsubscribed") => Ok(PublicEvent::Unsubscribed {
            channel,
            params,
            time,
        }),
        Some("error") => Ok(PublicEvent::SubscriptionError {
            channel,
            params,
            reason: data
                .get("reason")
                .and_then(|r| r.as_str())
                .unwrap_or_default()
                .to_string(),
            time,
        }),
        _ => Ok(PublicEvent::Message(PublicMessage {
            channel,
            params,
            time,
            seq: value
                .get("seq")
                .and_then(|s| s.as_u64())
                .ok_or_else(|| SdkError::Protocol(format!("data frame without seq: {text}")))?,
            data,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_server;
    use primitives::market::PERP_MARKETS;

    #[test]
    fn market_info_decodes_live_and_subscription_payloads() {
        let data = serde_json::json!({
            "status": "post_only", "tick_size": "0.25", "step_size": "0.00001234",
            "leverage_tiers": [{"notional_cap": null, "max_leverage": 40}],
            "max_slippage_ratio": "0.01251", "open_interest_cap": "0"
        });
        let frame = serde_json::json!({
            "channel": "market_info", "params": {"market": "BTC-PERP"},
            "time": 9, "seq": 8, "data": data
        });
        let PublicEvent::Message(message) = parse_event(&frame.to_string()).unwrap() else {
            panic!("expected market_info update");
        };
        let ChannelData::MarketInfo(info) = message.decode().unwrap() else {
            panic!("expected typed market_info");
        };
        assert_eq!(message.perp_market(), Some(PERP_MARKETS.btc));
        assert_eq!(info.status, crate::types::MarketStatus::PostOnly);
        assert_eq!(info.tick_size, Decimal::new(25, 2));
        assert_eq!(info.step_size, Decimal::new(1234, 8));
        assert_eq!(info.max_slippage_deci_bps(), 1251);
        assert_eq!(info.open_interest_cap, Decimal::ZERO);

        let subscribed = serde_json::json!({
            "channel": "market_info", "params": {"market": "BTC-PERP"}, "time": 9,
            "data": {"result": "subscribed", "initial_message": {"seq": 7, "data": data}}
        });
        let PublicEvent::Subscribed {
            channel, initial, ..
        } = parse_event(&subscribed.to_string()).unwrap()
        else {
            panic!("expected market_info subscription");
        };
        assert!(matches!(
            ChannelData::decode(&channel, &initial).unwrap(),
            ChannelData::MarketInfo(_)
        ));
        assert!(
            ChannelData::decode("market_info", &serde_json::json!({"status": "active"})).is_err()
        );
    }

    #[test]
    fn parses_data_frame_and_book() {
        let text = r#"{"channel":"order_book","params":{"market":"BTC-PERP","limit":20},"time":1700000000123,"seq":42,"data":{"bids":[["65000.5","0.25"]],"asks":[["65001","4"]]}}"#;
        let PublicEvent::Message(msg) = parse_event(text).unwrap() else {
            panic!("expected data message");
        };
        assert_eq!(msg.channel, "order_book");
        assert_eq!(msg.time, TimeStampMillis::from_millis(1_700_000_000_123));
        assert_eq!(msg.seq, 42);
        let ChannelData::OrderBook(Some(book)) = msg.decode().unwrap() else {
            panic!("expected book");
        };
        assert_eq!(book.bids[0].price, Decimal::new(650_005, 1));
        assert_eq!(book.bids[0].quantity, Decimal::new(25, 2));
        assert_eq!(book.asks[0].price, Decimal::new(65_001, 0));
        assert_eq!(book.asks[0].quantity, Decimal::new(4, 0));
    }

    #[test]
    fn parses_subscribe_confirmation() {
        let text = r#"{"channel":"ticker","data":{"initial_message":{"seq":7,"data":{"last_price":"1.0"}},"result":"subscribed"},"params":{"market":"BTC-PERP"},"time":9}"#;
        let PublicEvent::Subscribed {
            channel,
            initial,
            seq,
            ..
        } = parse_event(text).unwrap()
        else {
            panic!("expected confirmation");
        };
        assert_eq!(channel, "ticker");
        assert_eq!(initial["last_price"], "1.0");
        assert_eq!(seq, 7);
    }

    #[test]
    fn rejects_confirmation_without_baseline_wrapper() {
        // A bare snapshot in place of the {"seq":N,"data":...} wrapper is a
        // protocol violation, as is a data frame without seq.
        let text = r#"{"channel":"ticker","data":{"initial_message":{"last_price":"1.0"},"result":"subscribed"},"params":{"market":"BTC-PERP"},"time":9}"#;
        assert!(parse_event(text).is_err());

        let text = r#"{"channel":"ticker","params":{"market":"BTC-PERP"},"time":9,"data":{"last_price":"1.0"}}"#;
        assert!(parse_event(text).is_err());
    }

    #[test]
    fn parses_command_error_and_control() {
        let PublicEvent::CommandError { error } =
            parse_event(r#"{"error":"unknown channel or params"}"#).unwrap()
        else {
            panic!("expected command error");
        };
        assert_eq!(error, "unknown channel or params");

        let PublicEvent::Control {
            control,
            close_in_ms,
            ..
        } = parse_event(r#"{"close_in_ms":180000,"control":"going_away","time":1}"#).unwrap()
        else {
            panic!("expected control");
        };
        assert_eq!(control, "going_away");
        assert_eq!(close_in_ms, Some(180_000));
    }

    /// A trade row carries the taker's side, decimal strings, and a present-and-null id when
    /// the server had none to give.
    #[test]
    fn parses_trades_with_taker_side_and_null_id() {
        let text = r#"[{"agg_trade_id":"5123","side":"long","price":"65000.5","quantity":"0.25","timestamp":5},{"agg_trade_id":null,"side":"short","price":"65000","quantity":"0.5","timestamp":6}]"#;
        let trades: Vec<PublicAggTrade> = serde_json::from_str(text).unwrap();
        assert_eq!(trades[0].agg_trade_id, Some(5_123));
        assert_eq!(trades[0].side, Side::Long);
        assert_eq!(trades[0].price, Decimal::new(650_005, 1));
        assert_eq!(trades[0].quantity, Decimal::new(25, 2));
        assert_eq!(trades[0].timestamp, TimeStampMillis::from_millis(5));
        assert_eq!(trades[1].agg_trade_id, None);
        assert_eq!(trades[1].side, Side::Short);
        assert!(
            serde_json::from_str::<PublicAggTrade>(
                r#"{"side":"long","price":"1","quantity":"1","timestamp":1}"#
            )
            .is_err(),
            "the id key is always present"
        );
    }

    #[test]
    fn message_resolves_market_and_perp_market() {
        let text =
            r#"{"channel":"ticker","params":{"market":"BTC-PERP"},"time":1,"seq":1,"data":{}}"#;
        let PublicEvent::Message(msg) = parse_event(text).unwrap() else {
            panic!("expected data message");
        };
        assert_eq!(msg.market(), Some("BTC-PERP"));
        assert_eq!(msg.perp_market(), Some(PERP_MARKETS.btc));

        let unknown =
            r#"{"channel":"ticker","params":{"market":"NOPE-PERP"},"time":1,"seq":2,"data":{}}"#;
        let PublicEvent::Message(msg) = parse_event(unknown).unwrap() else {
            panic!("expected data message");
        };
        assert_eq!(msg.perp_market(), None);
    }

    #[test]
    fn parses_empty_book_as_none() {
        let text = r#"{"channel":"order_book_diff","params":{"market":"BTC-PERP"},"time":5,"seq":3,"data":null}"#;
        let PublicEvent::Message(msg) = parse_event(text).unwrap() else {
            panic!("expected data message");
        };
        let ChannelData::OrderBookDiff(book) = msg.decode().unwrap() else {
            panic!("expected diff");
        };
        assert!(book.is_none());
    }

    /// A level is exactly the pair `[price, quantity]`. Short, long, and object-shaped levels
    /// all fail to parse, matching the strictness the OpenAPI schema promises.
    #[test]
    fn rejects_malformed_book_levels() {
        for text in [
            r#"[["100"]]"#,
            r#"[["100","5","7"]]"#,
            r#"[{"price":"100","quantity":"5"}]"#,
        ] {
            assert!(
                serde_json::from_str::<Vec<BookLevel>>(text).is_err(),
                "{text} should not parse as book levels"
            );
        }
    }

    fn going_away() -> Value {
        serde_json::json!({"control": "going_away", "close_in_ms": 180_000, "time": 1})
    }

    fn ticker_subscribe() -> Value {
        serde_json::json!({"channel": "ticker", "method": "subscribe", "args": {"market": "BTC-PERP"}})
    }

    fn ticker_confirmation() -> Value {
        serde_json::json!({
            "channel": "ticker",
            "params": {"market": "BTC-PERP"},
            "time": 9,
            "data": {"result": "subscribed", "initial_message": {"seq": 7, "data": null}},
        })
    }

    #[tokio::test(start_paused = true)]
    async fn feed_passes_going_away_on_and_reconnect_sends_the_kept_subscriptions_again() {
        let (listener, url) = test_server::listen().await;
        let script = async move {
            let mut ws = test_server::accept(&listener).await;
            for _ in 0..3 {
                test_server::receive(&mut ws).await;
            }
            test_server::send(&mut ws, going_away()).await;
            test_server::close(&mut ws, 1012).await;

            // Only the subscription that is still kept comes back: no `agg_trades` before it.
            let mut ws = test_server::accept(&listener).await;
            assert_eq!(test_server::receive(&mut ws).await, ticker_subscribe());
            test_server::send(&mut ws, ticker_confirmation()).await;
            listener
        };

        test_server::run(script, async {
            let mut feed = PublicFeed::connect(&url).await.unwrap();
            feed.subscribe("agg_trades", &[("market", "BTC-PERP")])
                .await
                .unwrap();
            feed.subscribe("ticker", &[("market", "BTC-PERP")])
                .await
                .unwrap();
            feed.unsubscribe("agg_trades", &[("market", "BTC-PERP")])
                .await
                .unwrap();

            let event = feed.next().await.unwrap();
            assert!(
                matches!(&event, Some(PublicEvent::Control { control, .. }) if control == "going_away"),
                "{event:?}"
            );
            assert!(feed.next().await.unwrap().is_none());

            feed.reconnect().await.unwrap();
            let event = feed.next().await.unwrap();
            assert!(
                matches!(&event, Some(PublicEvent::Subscribed { channel, seq: 7, .. }) if channel == "ticker"),
                "{event:?}"
            );
        })
        .await;
    }
}

#[cfg(test)]
mod system_message_tests {
    use super::*;

    #[test]
    fn decodes_a_system_frame() {
        let data = serde_json::json!({"messages": [{
            "id": "7",
            "kind": "maintenance",
            "severity": "warning",
            "scope": ["order_entry", "private_market_data"],
            "text": "deploying at 14:00 UTC",
            "posted_at": 1_755_999_990_000u64,
            "effective_at": 1_756_008_000_000u64,
            "display_until": 1_756_011_600_000u64,
        }]});

        let ChannelData::SystemMessages(messages) =
            ChannelData::decode("system", &data).expect("decodes")
        else {
            panic!("expected a system payload");
        };
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, 7);
        assert_eq!(
            messages[0].scope,
            vec!["order_entry", "private_market_data"]
        );
        assert_eq!(
            messages[0].display_until,
            TimeStampMillis::from_millis(1_756_011_600_000)
        );
    }

    /// An empty set means "nothing to show" and must decode.
    #[test]
    fn decodes_an_empty_set() {
        let data = serde_json::json!({"messages": []});
        let ChannelData::SystemMessages(messages) =
            ChannelData::decode("system", &data).expect("decodes")
        else {
            panic!("expected a system payload");
        };
        assert!(messages.is_empty());
    }

    /// A tick carries the delta, not the set. Both shapes ride the same channel name, so the
    /// decode has to tell them apart on the payload alone.
    #[test]
    fn decodes_a_delta_frame() {
        let data = serde_json::json!({
            "posted": [{
                "id": "8412207",
                "kind": "maintenance",
                "severity": "warning",
                "scope": ["order_entry"],
                "text": "deploying at 14:00 UTC",
                "posted_at": 1_755_999_990_000u64,
                "effective_at": 1_756_008_000_000u64,
                "display_until": 1_756_011_600_000u64,
            }],
            "removed": ["8401119"],
        });

        let ChannelData::SystemMessagesDelta(delta) =
            ChannelData::decode("system", &data).expect("decodes")
        else {
            panic!("expected a delta payload");
        };
        assert_eq!(delta.posted.len(), 1);
        assert_eq!(delta.posted[0].id, 8_412_207);
        assert_eq!(delta.removed, vec![8_401_119]);
    }

    /// A delta that only removes carries no `posted` key at all; the absent side must default
    /// rather than fail the frame.
    #[test]
    fn decodes_a_removal_only_delta() {
        let data = serde_json::json!({ "removed": ["7"] });
        let ChannelData::SystemMessagesDelta(delta) =
            ChannelData::decode("system", &data).expect("decodes")
        else {
            panic!("expected a delta payload");
        };
        assert!(delta.posted.is_empty());
        assert_eq!(delta.removed, vec![7]);
    }

    /// An unrecognised `kind` or `severity` must not fail the whole frame.
    #[test]
    fn unknown_kind_and_severity_values_still_parse() {
        let data = serde_json::json!({"messages": [{
            "id": "1",
            "kind": "delisting",
            "severity": "emergency",
            "scope": ["rest"],
            "text": "hello",
            "posted_at": 1u64,
            "effective_at": 2u64,
            "display_until": 3u64,
        }]});
        let ChannelData::SystemMessages(messages) =
            ChannelData::decode("system", &data).expect("decodes")
        else {
            panic!("expected a system payload");
        };
        assert_eq!(messages[0].kind, "delisting");
        assert_eq!(messages[0].severity, "emergency");
    }
}
