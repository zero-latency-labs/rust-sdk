//! Streams the ticker for one market.
//!
//! ```sh
//! FEED_URL=ws://localhost:8080/ws/v0/stream MARKET=BTC-PERP \
//!     cargo run -p sdk --example stream_ticker
//! ```

use sdk::{ChannelData, PublicEvent, PublicFeed};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("FEED_URL").expect("FEED_URL must be set");
    let market = std::env::var("MARKET").unwrap_or_else(|_| "BTC-PERP".to_string());

    let mut feed = PublicFeed::connect(&url).await?;
    feed.subscribe("ticker", &[("market", &market)]).await?;

    while let Some(event) = feed.next().await? {
        match event {
            PublicEvent::Subscribed { .. } => println!("subscribed"),
            PublicEvent::Message(msg) => {
                if let ChannelData::Ticker(ticker) = msg.decode()? {
                    println!(
                        "{market} last={:?} bid={:?} ask={:?} mark={:?} funding={:?}",
                        ticker.last_price,
                        ticker.bid,
                        ticker.ask,
                        ticker.mark_price,
                        ticker.funding_rate,
                    );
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
