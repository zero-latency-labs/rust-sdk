//! Maintains a live order book for one market.
//!
//! The diff subscription's confirmation carries the initial snapshot; after
//! that, each message touches individual levels (quantity 0 removes one). An
//! unsolicited re-confirmation means the feed reset: the snapshot it
//! carries replaces the whole book.
//!
//! ```sh
//! FEED_URL=ws://localhost:8080/ws/v1/stream MARKET=BTC-PERP \
//!     cargo run -p sdk --example stream_orderbook
//! ```

use std::collections::BTreeMap;

use rust_decimal::Decimal;
use sdk::public_feed::Book;
use sdk::{ChannelData, PublicEvent, PublicFeed};

/// Price-keyed book maintained from the snapshot plus diffs.
#[derive(Default)]
struct LocalBook {
    bids: BTreeMap<Decimal, Decimal>,
    asks: BTreeMap<Decimal, Decimal>,
}

impl LocalBook {
    fn reset(&mut self, snapshot: Option<&Book>) {
        self.bids.clear();
        self.asks.clear();
        if let Some(snapshot) = snapshot {
            self.apply(snapshot);
        }
    }

    fn apply(&mut self, diff: &Book) {
        for (side, levels) in [(&mut self.bids, &diff.bids), (&mut self.asks, &diff.asks)] {
            for level in levels {
                if level.quantity.is_zero() {
                    side.remove(&level.price);
                } else {
                    side.insert(level.price, level.quantity);
                }
            }
        }
    }

    fn print_top(&self) {
        let bid = self.bids.iter().next_back();
        let ask = self.asks.iter().next();
        println!(
            "bid {:?} ask {:?} ({} bid / {} ask levels)",
            bid,
            ask,
            self.bids.len(),
            self.asks.len(),
        );
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("FEED_URL").expect("FEED_URL must be set");
    let market = std::env::var("MARKET").unwrap_or_else(|_| "BTC-PERP".to_string());

    let mut feed = PublicFeed::connect(&url).await?;
    feed.subscribe("order_book_diff", &[("market", &market)])
        .await?;

    let mut book = LocalBook::default();

    while let Some(event) = feed.next().await? {
        match event {
            // The confirmation carries the snapshot; arriving again
            // unsolicited, it replaces any accumulated state.
            PublicEvent::Subscribed { initial, .. } => {
                let snapshot: Option<Book> = serde_json::from_value(initial)?;
                book.reset(snapshot.as_ref());
                println!("snapshot adopted");
                book.print_top();
            }
            PublicEvent::Message(msg) => {
                if let ChannelData::OrderBookDiff(Some(diff)) = msg.decode()? {
                    book.apply(&diff);
                    book.print_top();
                }
            }
            PublicEvent::SubscriptionError { reason, .. } => {
                anyhow::bail!("subscription lost: {reason}");
            }
            PublicEvent::CommandError { error } => anyhow::bail!("command error: {error}"),
            PublicEvent::Control {
                control,
                close_in_ms,
                ..
            } => {
                // On going_away, a real client reconnects before the deadline.
                println!("control: {control} (close in {close_in_ms:?} ms)");
            }
            PublicEvent::Unsubscribed { .. } => break,
        }
    }
    Ok(())
}
