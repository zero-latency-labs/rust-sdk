//! Streams the vault's aggregate position per market (the `vault_positions` channel).
//!
//! The confirmation's snapshot holds each market's last disclosed position; live frames then
//! carry each change once it is disclosed, 30 minutes after it or once the market has 1000
//! newer changes.
//!
//! ```sh
//! FEED_URL=ws://localhost:8080/ws/v1/stream cargo run -p sdk --example stream_vault_positions
//! ```

use rust_decimal::Decimal;
use sdk::public_feed::VaultPosition;
use sdk::{ChannelData, PublicEvent, PublicFeed};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("FEED_URL").expect("FEED_URL must be set");

    let mut feed = PublicFeed::connect(&url).await?;
    feed.subscribe("vault_positions", &[]).await?;

    while let Some(event) = feed.next().await? {
        match event {
            PublicEvent::Subscribed { initial, .. } => {
                let snapshot: Option<Vec<VaultPosition>> = serde_json::from_value(initial)?;
                let rows = snapshot.unwrap_or_default();
                println!("subscribed; {} markets in the snapshot", rows.len());
                for row in &rows {
                    println!(
                        "  {} {}, unrealised PnL {}",
                        row.market,
                        row.size,
                        show(row.unrealized_pnl)
                    );
                }
            }
            PublicEvent::Message(msg) => {
                if let ChannelData::VaultPositions(Some(rows)) = msg.decode()? {
                    for row in &rows {
                        println!(
                            "{} {}, unrealised PnL {} at mark {} as of {}",
                            row.market,
                            row.size,
                            show(row.unrealized_pnl),
                            show(row.mark_price),
                            row.time.as_millis()
                        );
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// `value`, or `none` before the market's first mark.
fn show(value: Option<Decimal>) -> String {
    value.map_or_else(|| "none".to_string(), |v| v.to_string())
}
