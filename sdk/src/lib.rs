//! Rust SDK for the ZeroLatency exchange.
//!
//! Trade, move cash, manage accounts and keys, and stream public and
//! per-account market data over the exchange's HTTP and WebSocket APIs.
//! Prices, sizes, and cash amounts are [`rust_decimal::Decimal`] dollars and
//! units; the SDK handles wire encoding, request signing, and unit
//! conversion internally.
//!
//! # Getting started
//!
//! Trading needs a [`SessionKey`] and an API key (see
//! [Credentials](#credentials)). Build a [`RestClient`], build an order in
//! decimal units, and place it:
//!
//! ```no_run
//! use rust_decimal::Decimal;
//! use sdk::{
//!     AccountId, PERP_MARKETS, LimitOrder, OrderSide, PortfolioId, PortfolioIndex, RequestId,
//!     RestClient, SessionKey, SubaccountIndex,
//! };
//!
//! # async fn run() -> sdk::Result<()> {
//! let client = RestClient::builder("http://localhost:8000")
//!     .session_key(SessionKey::from_base64("<your session key>")?)
//!     .api_key("<your API key>")
//!     .build()?;
//!
//! // Account 42's default portfolio.
//! let portfolio = PortfolioId::new(
//!     AccountId::new(42),
//!     SubaccountIndex::new(0),
//!     PortfolioIndex::new(0),
//! );
//!
//! let order = LimitOrder::new(
//!     PERP_MARKETS.btc,
//!     OrderSide::Buy,
//!     Decimal::new(65_000, 0), // $65,000
//!     Decimal::new(25, 2),     // 0.25 BTC
//! )
//! .post_only()
//! .build(portfolio)?;
//!
//! // The request id is the order's id: keep it to query or cancel later.
//! let request_id = RequestId::now();
//! client.place_limit_order(request_id, order).await?;
//! let placed = client.get_order(request_id).await?;
//! println!("{:?}", placed.status);
//! # Ok(())
//! # }
//! ```
//!
//! # Clients
//!
//! One client per exchange surface:
//!
//! - [`RestClient`]: trading, cash movement, account and key management, and account-scoped reads
//!   over HTTP.
//! - [`TradingSocket`]: WebSocket order entry, a low-latency subset of the trading requests.
//! - [`PublicFeed`]: public market data (tickers, books, trades, candles).
//! - [`PrivateFeed`]: per-account streams (orders, positions, portfolios).
//!
//! The server ends feed connections from time to time. Each feed keeps your subscriptions, and
//! its `reconnect()` dials again and sends them: see [`PublicFeed::reconnect`] and
//! [`PrivateFeed::reconnect`].
//!
//! Orders are built in decimal units with [`LimitOrder`], [`MarketOrder`],
//! [`ReplaceOrder`], [`ReduceOrder`], [`ConditionalLimitOrder`], and
//! [`ConditionalMarketOrder`]; each type's documentation carries an example.
//!
//! # Credentials
//!
//! A fresh account needs three credentials, minted in order:
//! 1. a [`MasterKey`] (secp256k1): the account root, signs account and session management;
//! 2. a [`SessionKey`] (ed25519): registered at account creation, signs every trading request and
//!    the [`RestClient::logout`] that revokes it;
//! 3. an API key: minted with the session key, sent as `X-API-KEY` on reads and on every signed
//!    write but the logout, and used to authenticate the private feed and trading WebSocket.
//!
//! [`RestClient::create_account`] registers the master and session keys. On an exchange that
//! gates creation on a first deposit it answers `awaiting_deposit` with the key to fund, and
//! [`RestClient::registration`] reports when the account exists:
//!
//! ```no_run
//! use sdk::{
//!     CreateSecp256k1Account, KeyRole, MasterKey, RequestId, RestClient, SessionExpiryMillis,
//!     SessionKey,
//! };
//!
//! # async fn bootstrap() -> sdk::Result<()> {
//! let master = MasterKey::generate();
//! let session = SessionKey::generate();
//!
//! let client = RestClient::builder("http://localhost:8000")
//!     .session_key(session.clone())
//!     .build()?;
//!
//! let created = client
//!     .create_account(
//!         &master,
//!         RequestId::now(),
//!         CreateSecp256k1Account::new(
//!             session.public_key(),
//!             SessionExpiryMillis::GTC,
//!             KeyRole::FullAccess,
//!         ),
//!         None,
//!     )
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Crate organization
//!
//! [`types`] holds [`Asset`], [`Market`] and [`PerpMarket`], the identifiers ([`AccountId`],
//! [`PortfolioId`], [`RequestId`]), timestamps and expiry flags, and the
//! response types returned by reads and feeds. [`orders`] and
//! [`conditional_orders`] hold the order builders; [`conversions`] holds the
//! decimal-to-wire unit conversions. The signed request bodies and their
//! framing are the [`requests`] crate, and the types in [`types`] are the
//! [`primitives`] crate's; both are re-exported here so raw requests can be
//! built without adding them as dependencies.

pub mod conditional_orders;
pub mod conversions;
pub mod error;
pub mod keys;
pub mod orders;
pub mod private_feed;
pub mod public_feed;
pub mod rest;
#[cfg(test)]
mod test_server;
pub mod trading_socket;
pub mod transfers;
pub mod types;
pub(crate) mod ws_client;

#[cfg(test)]
mod wire_vectors;

pub use primitives;
pub use requests;

pub use conditional_orders::{
    ConditionalLimitOrder, ConditionalMarketOrder, ConditionalPlacement, LimitOffsetDeciBps,
    LimitPricing, Trigger,
};
pub use error::{Result, SdkError, WsError};
pub use keys::{MasterKey, SessionKey};
pub use orders::{LimitOrder, MarketOrder, OrderSide, ReduceOrder, ReplaceOrder};
pub use private_feed::{PrivateArgs, PrivateChannel, PrivateClose, PrivateEvent, PrivateFeed};
pub use public_feed::{ChannelData, PublicEvent, PublicFeed, PublicMessage};
pub use requests::{CreateSecp256k1Account, RejectPolicy, SizeMismatchPolicy};
pub use rest::RestClient;
pub use trading_socket::{TradingSocket, WsReply};
pub use transfers::TransferPosition;
pub use types::{
    ASSETS, AccountId, Asset, KeyRole, Market, PERP_MARKETS, PerpMarket, PortfolioId,
    PortfolioIndex, RequestAck, RequestId, SessionExpiryMillis, SubaccountIndex,
};

/// Compiles the README's code blocks as doctests so they can't rot.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}
