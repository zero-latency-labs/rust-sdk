//! Places a post-only limit order and reads it back.
//!
//! ```sh
//! EXCHANGE_URL=... SESSION_KEY=... API_KEY=... ACCOUNT_ID=... \
//!     cargo run -p sdk --example place_limit_order
//! ```
//!
//! `SESSION_KEY` is the base64 secret printed by `bootstrap_account`.

use rust_decimal::Decimal;
use sdk::{
    AccountId, LimitOrder, OrderSide, PERP_MARKETS, PortfolioId, PortfolioIndex, RequestId,
    RestClient, SessionKey, SubaccountIndex,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let exchange_url = std::env::var("EXCHANGE_URL").expect("EXCHANGE_URL must be set");
    let session = SessionKey::from_base64(&std::env::var("SESSION_KEY")?)?;
    let api_key = std::env::var("API_KEY").expect("API_KEY must be set");
    let account_id: u64 = std::env::var("ACCOUNT_ID")?.parse()?;

    let client = RestClient::builder(&exchange_url)
        .session_key(session)
        .api_key(api_key)
        .build()?;

    // The default portfolio: subaccount 0, portfolio 0.
    let portfolio = PortfolioId::new(
        AccountId::new(account_id),
        SubaccountIndex::new(0),
        PortfolioIndex::new(0),
    );

    let order = LimitOrder::new(
        PERP_MARKETS.btc,
        OrderSide::Buy,
        Decimal::new(30_000, 0), // $30k, far from the market
        Decimal::new(1, 3),      // 0.001 BTC
    )
    .post_only()
    .build(portfolio)?;

    // The request id is the order id: keep it to cancel or query later.
    let request_id = RequestId::now();
    let ack = client.place_limit_order(request_id, order).await?;
    println!("accepted at {:?}", ack.processed_at);

    let placed = client.get_order(request_id).await?;
    println!(
        "{} {} {:?} {} @ {:?} [{:?}]",
        placed.order_id,
        placed.market,
        placed.side,
        placed.remaining_size,
        placed.price,
        placed.status,
    );
    Ok(())
}
