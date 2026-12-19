//! Streams your open orders and positions.
//!
//! ```sh
//! PRIVATE_FEED_URL=ws://localhost:8082/ws/v1/api API_KEY=... \
//!     cargo run -p sdk --example stream_orders_and_positions
//! ```

use sdk::private_feed::{PrivateOrder, PrivatePosition};
use sdk::{PrivateArgs, PrivateChannel, PrivateEvent, PrivateFeed};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("PRIVATE_FEED_URL").expect("PRIVATE_FEED_URL must be set");
    let api_key = std::env::var("API_KEY").expect("API_KEY must be set");

    let mut feed = PrivateFeed::connect(&url, &api_key).await?;
    println!("authenticated as account {}", feed.auth().account_id);

    feed.subscribe(PrivateChannel::OpenOrders, PrivateArgs::default())
        .await?;
    feed.subscribe(PrivateChannel::Positions, PrivateArgs::default())
        .await?;

    while let Some(event) = feed.next().await? {
        match event {
            PrivateEvent::Subscribed {
                channel,
                initial,
                syncing,
                ..
            } => {
                println!("subscribed {channel:?} (syncing={syncing}), snapshot: {initial:?}");
            }
            PrivateEvent::Data { channel, data, .. } => match channel {
                PrivateChannel::OpenOrders | PrivateChannel::OrderUpdates => {
                    let order: PrivateOrder = serde_json::from_value(data)?;
                    println!(
                        "order {} {} {} {}@{} [{}]",
                        order.order_id,
                        order.market,
                        order.side,
                        order.remaining_size,
                        order.price,
                        order.status,
                    );
                }
                PrivateChannel::Positions => {
                    let position: PrivatePosition = serde_json::from_value(data)?;
                    println!(
                        "position {} size={} entry={}",
                        position.market, position.size, position.entry_price
                    );
                }
                PrivateChannel::Portfolios => println!("portfolio: {data}"),
                PrivateChannel::Fills => println!("fill: {data}"),
                PrivateChannel::CashMovements => println!("cash movement: {data}"),
                PrivateChannel::RiskTransfers => println!("risk transfer: {data}"),
                PrivateChannel::FundingPayments => println!("funding payment: {data}"),
                PrivateChannel::PositionTransfers => println!("position transfer: {data}"),
                PrivateChannel::VaultShares => println!("vault shares: {data}"),
            },
            PrivateEvent::Reset { channel, data, .. } => {
                println!("reset on {channel:?}: adopt {data}");
            }
            PrivateEvent::ChannelError { channel, code, .. } => {
                // A `gap` on order_updates means resubscribe, then reconcile
                // from a fresh open_orders snapshot.
                eprintln!("subscription terminated on {channel:?}: {code}");
            }
            PrivateEvent::CommandError {
                code,
                message,
                retry_after_ms,
            } => {
                eprintln!("command rejected ({code}): {message}, retry in {retry_after_ms:?} ms");
            }
            PrivateEvent::Unsubscribed { channel, .. } => println!("unsubscribed {channel:?}"),
            PrivateEvent::Control { control, .. } => println!("control: {control}"),
        }
    }
    if let Some(close) = feed.close_info() {
        eprintln!("connection closed ({}): {}", close.code, close.reason);
    }
    Ok(())
}
