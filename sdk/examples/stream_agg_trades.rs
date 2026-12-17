//! Streams the aggregated trades of one market, the `agg_trades` channel.
//!
//! The confirmation's snapshot holds the most recent trades, newest first;
//! live messages then carry each tick's executions, oldest first.
//!
//! ```sh
//! FEED_URL=ws://localhost:8080/ws/v0/stream MARKET=BTC-PERP \
//!     cargo run -p sdk --example stream_agg_trades
//! ```

use sdk::public_feed::PublicAggTrade;
use sdk::{ChannelData, PublicEvent, PublicFeed};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("FEED_URL").expect("FEED_URL must be set");
    let market = std::env::var("MARKET").unwrap_or_else(|_| "BTC-PERP".to_string());

    let mut feed = PublicFeed::connect(&url).await?;
    feed.subscribe("agg_trades", &[("market", &market)]).await?;

    while let Some(event) = feed.next().await? {
        match event {
            PublicEvent::Subscribed { initial, .. } => {
                let recent: Option<Vec<PublicAggTrade>> = serde_json::from_value(initial)?;
                println!(
                    "subscribed; {} recent trades in snapshot",
                    recent.map_or(0, |trades| trades.len())
                );
            }
            PublicEvent::Message(msg) => {
                if let ChannelData::AggTrades(Some(trades)) = msg.decode()? {
                    for trade in trades {
                        println!(
                            "{market} {:?} {} @ {} ({})",
                            trade.side,
                            trade.quantity,
                            trade.price,
                            trade.timestamp.as_millis(),
                        );
                    }
                }
            }
            PublicEvent::SubscriptionError { reason, .. } => {
                anyhow::bail!("subscription lost: {reason}");
            }
            PublicEvent::CommandError { error } => anyhow::bail!("command error: {error}"),
            other => println!("{other:?}"),
        }
    }
    Ok(())
}
