//! Streams the vault's trades in one market (the `vault_trades` channel).
//!
//! Each record is the vault's share of one aggregated trade, published 30 minutes after the
//! trade or as soon as the market has 1000 newer vault trades. The confirmation's snapshot
//! holds the recent history; live frames then carry each release.
//!
//! ```sh
//! FEED_URL=ws://localhost:8080/ws/v0/stream cargo run -p sdk --example stream_vault_trades
//! ```

use sdk::public_feed::VaultTrade;
use sdk::{ChannelData, PublicEvent, PublicFeed};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("FEED_URL").expect("FEED_URL must be set");

    let mut feed = PublicFeed::connect(&url).await?;
    feed.subscribe("vault_trades", &[("market", "BTC-PERP")])
        .await?;

    while let Some(event) = feed.next().await? {
        match event {
            PublicEvent::Subscribed { initial, .. } => {
                let history: Option<Vec<VaultTrade>> = serde_json::from_value(initial)?;
                println!(
                    "subscribed; {} disclosed trades in the snapshot",
                    history.map_or(0, |h| h.len())
                );
            }
            PublicEvent::Message(msg) => {
                if let ChannelData::VaultTrades(Some(trades)) = msg.decode()? {
                    for trade in &trades {
                        println!(
                            "{} {} {} @ {} ({}) at {}",
                            trade.agg_trade_id,
                            trade.side,
                            trade.size,
                            trade.price,
                            trade.role,
                            trade.time.as_millis()
                        );
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
