//! Protects a long position with a stop-loss and a take-profit.
//!
//! Both are conditional orders: the stop-loss is a market order triggered
//! when the mark price falls to the stop, the take-profit a limit order
//! triggered when it rises to the target. Both are reduce-only so they can
//! only close the position.
//!
//! ```sh
//! EXCHANGE_URL=... SESSION_KEY=... API_KEY=... ACCOUNT_ID=... \
//!     STOP_PRICE=55000 TAKE_PROFIT_PRICE=75000 \
//!     cargo run -p sdk --example stop_loss_take_profit
//! ```

use rust_decimal::Decimal;
use sdk::conditional_orders::TriggerDirection;
use sdk::{
    AccountId, ConditionalLimitOrder, ConditionalMarketOrder, OrderSide, PERP_MARKETS, PortfolioId,
    PortfolioIndex, RequestId, RestClient, SessionKey, SubaccountIndex, Trigger,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let exchange_url = std::env::var("EXCHANGE_URL").expect("EXCHANGE_URL must be set");
    let session = SessionKey::from_base64(&std::env::var("SESSION_KEY")?)?;
    let api_key = std::env::var("API_KEY").expect("API_KEY must be set");
    let account_id: u64 = std::env::var("ACCOUNT_ID")?.parse()?;
    let stop_price: Decimal = std::env::var("STOP_PRICE")?.parse()?;
    let take_profit_price: Decimal = std::env::var("TAKE_PROFIT_PRICE")?.parse()?;

    let client = RestClient::builder(&exchange_url)
        .session_key(session)
        .api_key(api_key)
        .build()?;

    let portfolio = PortfolioId::new(
        AccountId::new(account_id),
        SubaccountIndex::new(0),
        PortfolioIndex::new(0),
    );
    let size = Decimal::new(1, 3); // 0.001 BTC position being protected

    // Stop-loss: sell at market once the mark price falls to the stop.
    let stop_loss = ConditionalMarketOrder::new(
        PERP_MARKETS.btc,
        OrderSide::Sell,
        size,
        Trigger::Price {
            price: stop_price,
            direction: TriggerDirection::Below,
        },
    )
    .reduce_only()
    .build(portfolio)?;

    let stop_id = RequestId::now();
    let ack = client.place_conditional(stop_id, stop_loss).await?;
    println!("stop-loss {stop_id} accepted at {:?}", ack.processed_at);

    // Take-profit: sell with a limit once the mark price rises to the
    // target; the limit bounds slippage on the way out.
    let take_profit = ConditionalLimitOrder::new(
        PERP_MARKETS.btc,
        OrderSide::Sell,
        size,
        take_profit_price - Decimal::new(50, 0),
        Trigger::Price {
            price: take_profit_price,
            direction: TriggerDirection::Above,
        },
    )
    .reduce_only()
    .build(portfolio)?;

    let take_profit_id = RequestId::now();
    let ack = client
        .place_conditional(take_profit_id, take_profit)
        .await?;
    println!(
        "take-profit {take_profit_id} accepted at {:?}",
        ack.processed_at
    );

    println!("cancel later via cancel_conditional_order with the ids above");
    Ok(())
}
