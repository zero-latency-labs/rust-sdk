//! Streams forced position closes for one market (the `liquidations` channel).
//!
//! The confirmation's snapshot holds the recent history: closed totals buckets and disclosed
//! records, each oldest first. Live frames then carry what each boundary released: a bucket
//! once it closes, a record once its 60-minute disclosure delay has passed.
//!
//! ```sh
//! FEED_URL=ws://localhost:8080/ws/v1/stream MARKET=BTC-PERP \
//!     cargo run -p sdk --example stream_liquidations
//! ```

use sdk::public_feed::LiquidationsFrame;
use sdk::{ChannelData, PublicEvent, PublicFeed};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("FEED_URL").expect("FEED_URL must be set");
    let market = std::env::var("MARKET").unwrap_or_else(|_| "BTC-PERP".to_string());

    let mut feed = PublicFeed::connect(&url).await?;
    feed.subscribe("liquidations", &[("market", &market)])
        .await?;

    while let Some(event) = feed.next().await? {
        match event {
            PublicEvent::Subscribed { initial, .. } => {
                let history: Option<LiquidationsFrame> = serde_json::from_value(initial)?;
                match history {
                    Some(frame) => println!(
                        "subscribed; {} buckets and {} records in history",
                        frame.totals.len(),
                        frame.records.len()
                    ),
                    None => println!("subscribed; nothing released yet"),
                }
            }
            PublicEvent::Message(msg) => {
                if let ChannelData::Liquidations(Some(frame)) = msg.decode()? {
                    for bucket in frame.totals {
                        println!(
                            "bucket {}: longs ${} ({}), shorts ${} ({}), backstop ${}, adl ${}",
                            bucket.bucket_start.as_millis(),
                            bucket.liquidated_long_notional,
                            bucket.liquidated_long_count,
                            bucket.liquidated_short_notional,
                            bucket.liquidated_short_count,
                            bucket.backstop_notional,
                            bucket.adl_notional,
                        );
                    }
                    for record in frame.records {
                        println!(
                            "record {} {} {} {} @ {} (${}) partial={} legs={} ended={}",
                            record.id,
                            record.kind,
                            record.liquidated_side,
                            record.size,
                            record.avg_price,
                            record.notional,
                            record.partial,
                            record.fills,
                            record.ended_at.as_millis(),
                        );
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
