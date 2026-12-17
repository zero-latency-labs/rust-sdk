//! Streams each market's backstop capacity band (the `adl_state` channel).
//!
//! The confirmation's snapshot holds every market's band; live frames then carry only the
//! markets whose band changed. The band says how much backstop capacity stands behind the
//! market's liquidation bucket: `normal` while it is whole, `warning` once it has been drawn
//! down, and `at_risk` once it is thin. A halted market may rarely read `unavailable`.
//!
//! ```sh
//! FEED_URL=ws://localhost:8080/ws/v0/stream cargo run -p sdk --example stream_adl_state
//! ```

use std::collections::HashMap;

use sdk::public_feed::AdlMarketState;
use sdk::{ChannelData, PublicEvent, PublicFeed};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("FEED_URL").expect("FEED_URL must be set");

    let mut feed = PublicFeed::connect(&url).await?;
    feed.subscribe("adl_state", &[]).await?;

    while let Some(event) = feed.next().await? {
        match event {
            PublicEvent::Subscribed { initial, .. } => {
                let snapshot: HashMap<String, AdlMarketState> = serde_json::from_value(initial)?;
                let stressed = snapshot
                    .values()
                    .filter(|entry| entry.state != "normal")
                    .count();
                println!(
                    "subscribed; {} markets, {stressed} not normal",
                    snapshot.len()
                );
                for (market, entry) in &snapshot {
                    if entry.state != "normal" {
                        println!("  {market}: {}", entry.state);
                    }
                }
            }
            PublicEvent::Message(msg) => {
                if let ChannelData::AdlState(changed) = msg.decode()? {
                    for (market, entry) in &changed {
                        println!("{market}: {}", entry.state);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
