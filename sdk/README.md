A Rust client for the ZeroLatency exchange: typed order entry over HTTP and WebSocket, public market data, and per-account private streams.

Prices, sizes, and cash amounts cross the API as `rust_decimal::Decimal` dollars and units. The SDK handles request signing and unit conversions internally; the signed request bodies and the exchange's ids, units, assets, and markets come from the `requests` and `primitives` crates, re-exported at the crate root.

## Install

Add the SDK as a git dependency:

```toml
[dependencies]
sdk = { git = "https://github.com/zero-latency-labs/rust-sdk" }
```

Cargo finds `sdk` and the crates it depends on in the same repository. rust-sdk's `main` branch only holds releases, so this follows the latest release, and your `Cargo.lock` pins the one you built with. `cargo update -p sdk` moves to the newest. The exchange changes its request format from time to time, and testnet runs the latest exchange, so stay on the latest release. To pin one, add its tag, such as `tag = "vX.Y.Z"`.

## Clients

| Client | Surface | Authentication |
| --- | --- | --- |
| `RestClient` | HTTP API: trading, cash movement, account and key management, reads | Session key signs writes, API key on account reads; public metadata needs neither |
| `TradingSocket` | WebSocket order entry | API key to connect, session key signs each request |
| `PublicFeed` | Market data WebSocket: tickers, books, trades, candles | None |
| `PrivateFeed` | Per-account WebSocket: orders, positions, portfolios | API key |

Private subscribe confirmations preserve `seq`; resets and channel errors preserve both `seq`
and `as_of_seq`. The former is an in-band sequence number, the latter a lag-recovery baseline.
Data events preserve the subscription `scope`, and channel errors preserve `time`.
After `PrivateFeed::next()` returns `None` (see [Reconnects](#reconnects)), `close_info()` exposes the received WebSocket
close code and reason, if supplied.

## Credentials

The exchange uses three kinds of credentials, minted in order:

- A **master key** is a secp256k1 keypair and the root of an account. It signs account, session, and key management requests via EIP-712 typed-data hashing, the signing scheme wallets use, so a master key can live in a wallet rather than on a server.
- A **session key** is an ed25519 keypair registered with the account. It signs every trading and cash request, and the logout that revokes it.
- An **API key** is an opaque token minted with the session key. It is sent as the `X-API-KEY` header on reads and on every signed write but the logout, and it authenticates the private feed.

All signing happens locally; secret keys never leave your process. The `bootstrap_account` example mints all three credentials and prints them in the form the other examples expect.

## Quickstart

Create an account (generates a master key and a session key, then registers them):

```rust,no_run
use sdk::{
    CreateSecp256k1Account, KeyRole, MasterKey, RequestId, RestClient, SessionExpiryMillis,
    SessionKey, types::CreateAccountResponse,
};

#[tokio::main]
async fn main() -> sdk::Result<()> {
    let master = MasterKey::generate();
    let session = SessionKey::generate();

    let client = RestClient::builder("http://localhost:8000")
        .session_key(session.clone())
        .build()?;

    let created = client
        .create_account(
            &master,
            RequestId::now(),
            // The bundled session asks for full access; `KeyRole::TradingOnly` gives one that
            // can trade but cannot move funds off the account.
            CreateSecp256k1Account::new(
                session.public_key(),
                SessionExpiryMillis::GTC,
                KeyRole::FullAccess,
            ),
            None,
        )
        .await?;
    match created {
        CreateAccountResponse::Created { account_id } => println!("account: {account_id}"),
        CreateAccountResponse::CreatedSessionFailed { account_id } => {
            println!("account {account_id} created, but its session key did not register")
        }
        CreateAccountResponse::AwaitingDeposit {
            public_key,
            deposit_address,
        } => {
            // The first deposit to the master key creates the account. Poll
            // `client.registration(&master.public_key())` until it reports `active`.
            match deposit_address {
                Some(deposit) => println!("send USDC to {} to activate the account", deposit.address),
                None => println!("deposit to master key {public_key} to activate the account"),
            }
        }
        CreateAccountResponse::Rejected { reason } => println!("rejected: {reason}"),
    }
    Ok(())
}
```

Place a limit order and read it back:

```rust,no_run
use rust_decimal::Decimal;
use sdk::{
    AccountId, PERP_MARKETS, LimitOrder, OrderSide, PortfolioId, PortfolioIndex, RequestId, RestClient,
    SessionKey, SubaccountIndex,
};

#[tokio::main]
async fn main() -> sdk::Result<()> {
    let session = SessionKey::from_base64("<printed by bootstrap_account>")?;
    let client = RestClient::builder("http://localhost:8000")
        .session_key(session)
        .api_key("<printed by bootstrap_account>")
        .build()?;

    // Account 42, subaccount 0, portfolio 0.
    let portfolio = PortfolioId::new(
        AccountId::new(42),
        SubaccountIndex::new(0),
        PortfolioIndex::new(0),
    );

    let order = LimitOrder::new(
        PERP_MARKETS.btc,
        OrderSide::Buy,
        Decimal::new(30_000, 0), // price in dollars
        Decimal::new(1, 3),      // size: 0.001 BTC
    )
    .post_only()
    .build(portfolio)?;

    // The request id is the order id: the ack echoes it, and you keep it to cancel or query later.
    let request_id = RequestId::now();
    client.place_limit_order(request_id, order).await?;

    let placed = client.get_order(request_id).await?;
    println!("{:?} {:?}", placed.status, placed.remaining_size);
    Ok(())
}
```

Stream executed trades from the public feed:

```rust,no_run
use sdk::{ChannelData, PublicEvent, PublicFeed};

#[tokio::main]
async fn main() -> sdk::Result<()> {
    let mut feed = PublicFeed::connect("ws://localhost:8080/ws/v1/stream").await?;
    feed.subscribe("agg_trades", &[("market", "BTC-PERP")]).await?;

    while let Some(event) = feed.next().await? {
        if let PublicEvent::Message(msg) = event {
            if let ChannelData::AggTrades(Some(trades)) = msg.decode()? {
                for trade in trades {
                    println!("{:?} {} @ {}", trade.side, trade.quantity, trade.price);
                }
            }
        }
    }
    Ok(())
}
```

Read live market settings from the market-data HTTP origin (not the exchange):

```rust,no_run
# async fn example() -> sdk::Result<()> {
let client = sdk::RestClient::builder("http://localhost:8080").build()?;
for symbol in client.exchange_info().await?.symbols {
    let settings = &symbol.market_info;
    println!("{}: tick {}, step {}", symbol.symbol, settings.tick_size, settings.step_size);
}
# Ok(())
# }
```

Subscribe to `market_info` for changes. `ChannelData::MarketInfo` decodes both updates and
subscription payloads. Tick and step sizes are live decimal values in quote and base units.

## Reconnects

The server ends feed connections from time to time, with a `going_away` notice first and then
close code 1012. `next()` passes the notice on and returns `None` when the connection closes.
Each feed keeps the subscriptions you made and did not unsubscribe, and `reconnect()` dials
again and sends them:

- `reconnect()` is one dial. When it fails, the feed keeps its old connection: wait, then call it
  again.
- Call it when the `going_away` notice arrives. The old connection stays in place until the new
  one is ready, so the feed does not wait for the close.
- `PrivateFeed` authenticates again and sends `order_updates` first. `SdkError::Auth` means that
  the server refused the API key, so do not retry after it.
- The new `Subscribed` confirmations carry fresh snapshots and `seq` baselines: treat each one as
  a state reset. Events between the two connections are not sent again.
- The server limits the commands on a private connection. `PrivateFeed` sends its first 32
  subscriptions at once and each later one 100 ms after the one before, so the server takes them
  all.

```rust,no_run
use std::time::Duration;

use sdk::{PublicEvent, PublicFeed, SdkError};

#[tokio::main]
async fn main() -> sdk::Result<()> {
    let mut feed = PublicFeed::connect("ws://localhost:8080/ws/v1/stream").await?;
    feed.subscribe("ticker", &[("market", "BTC-PERP")]).await?;

    loop {
        match feed.next().await {
            // The server closes this connection soon: move to a new one before it does.
            Ok(Some(PublicEvent::Control { control, .. })) if control == "going_away" => {}
            Ok(Some(event)) => {
                println!("{event:?}");
                continue;
            }
            // The connection closed or failed.
            Ok(None) | Err(SdkError::Feed(_)) => {}
            Err(error) => return Err(error),
        }
        while let Err(error) = feed.reconnect().await {
            eprintln!("reconnect failed: {error}");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}
```

## Examples

Each example is a small self-contained program configured through environment variables:

```sh
EXCHANGE_URL=http://localhost:8000 cargo run -p sdk --example bootstrap_account
```

| Example | What it shows |
| --- | --- |
| `bootstrap_account` | Creates an account and mints the master key, session key, and API key. It prints the keys in plain text. |
| `place_limit_order` | Places a post-only limit order and reads it back |
| `stop_loss_take_profit` | Conditional orders: a stop-loss and a take-profit around a position |
| `stream_orderbook` | Order book snapshot plus diffs, maintained in decimal units |
| `stream_ticker` | The ticker channel |
| `stream_agg_trades` | Aggregated trades for one market |
| `stream_orders_and_positions` | The private feed: your orders and positions in real time |
| `stream_liquidations` | Forced position closes for one market |
| `stream_adl_state` | Each market's backstop capacity band |
| `stream_vault_positions` | The vault's aggregate position per market |
| `stream_vault_trades` | The vault's trades in one market |

## Testnet

| Variable | Testnet value |
| --- | --- |
| `EXCHANGE_URL` | `https://exchange.testnet.zerolatencylabs.com` |
| `FEED_URL` | `wss://feed.testnet.zerolatencylabs.com/ws/v1/stream` |
| `PRIVATE_FEED_URL` | `wss://feed.testnet.zerolatencylabs.com/ws/v1/api` |

Market settings (`exchange_info`) come from `https://feed.testnet.zerolatencylabs.com`.

A testnet account needs an invite code and a first deposit of test USDC, which the testnet faucet sends:

1. Run `bootstrap_account` with your invite code. It prints the account's `master_public_key` and deposit address, then waits for the deposit:

   ```sh
   EXCHANGE_URL=https://exchange.testnet.zerolatencylabs.com INVITE_CODE=<code> cargo run -p sdk --example bootstrap_account
   ```

2. In another shell, have the faucet send test USDC to that deposit address:

   ```sh
   curl -X POST https://faucet.testnet.zerolatencylabs.com/faucet/usdc \
     -H 'content-type: application/json' \
     -d '{"master_public_key": "<master_public_key>", "destination": "deposit_address"}'
   ```

   Without `amount_centicents` the faucet sends the key's whole remaining allowance. It answers `200` once the transfer is mined, or `202` if the transfer is still pending when the request times out.

3. The exchange credits the deposit and activates the account. `bootstrap_account` then prints `account_id` and the three credentials.

## Changelog

Changes per release are recorded in the [changelog](CHANGELOG.md).
