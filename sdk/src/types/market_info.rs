//! Live market settings from `/api/v1/exchange-info` and the `market_info` channel.

use std::num::NonZeroU64;

use primitives::slippage::DECI_BPS_PER_WHOLE;
use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;
use serde::Deserialize;

use super::{MarketStatus, TimeStampMillis};

#[derive(Debug, Clone, Deserialize)]
pub struct ExchangeInfoResponse {
    pub server_time: TimeStampMillis,
    pub symbols: Vec<SymbolInfo>,
}

/// A REST symbol's identity and live settings.
#[derive(Debug, Clone, Deserialize)]
pub struct SymbolInfo {
    pub symbol: String,
    pub contract_type: String,
    pub base_asset: String,
    pub quote_asset: String,
    pub atoms_per_unit: NonZeroU64,
    pub market_id: u16,
    /// Minimum order notional in USDC, the same on every market. Reduce-only orders that close
    /// the whole position are exempt.
    pub min_order_notional: Decimal,
    #[serde(flatten)]
    pub market_info: MarketInfo,
}

/// Settings shared by REST and WebSocket, with prices in quote units and sizes in base units.
#[derive(Debug, Clone, Deserialize)]
pub struct MarketInfo {
    pub status: MarketStatus,
    /// Minimum price increment in quote units per base unit.
    pub tick_size: Decimal,
    /// Minimum quantity increment in base units.
    pub step_size: Decimal,
    pub leverage_tiers: Vec<LeverageTier>,
    /// The most an order may slip through the mark on its aggressive side, as a fraction of
    /// the mark price (`0.01250` = 1.25%).
    pub max_slippage_ratio: Decimal,
    /// One-sided open-interest cap in USDC, valued at the mark. Zero freezes position opening.
    pub open_interest_cap: Decimal,
}

impl MarketInfo {
    /// The slippage cap in the unit a placement carries it: deci-basis points (1 = 0.001%).
    pub fn max_slippage_deci_bps(&self) -> u16 {
        (self.max_slippage_ratio * Decimal::from(DECI_BPS_PER_WHOLE))
            .round()
            .to_u16()
            .expect("a slippage cap is at most 5% = 5000 deci-bps")
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LeverageTier {
    /// Exclusive notional cap in USDC; `None` for the unbounded final tier.
    pub notional_cap: Option<Decimal>,
    pub max_leverage: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rest_grid_parses_the_live_decimal_values() {
        let mut payload = serde_json::json!({
            "server_time": 123,
            "symbols": [{
                "symbol": "BTC-PERP", "contract_type": "perpetual",
                "base_asset": "BTC", "quote_asset": "USDC", "market_id": 2,
                "atoms_per_unit": 1000, "tick_size": "0.25", "step_size": "0.003",
                "min_order_notional": "10",
                "status": "unstable", "max_slippage_ratio": "0.01251",
                "open_interest_cap": "250000000.5",
                "leverage_tiers": [
                    {"notional_cap": "50000.25", "max_leverage": 20},
                    {"notional_cap": null, "max_leverage": 2}
                ]
            }]
        });
        let response: ExchangeInfoResponse = serde_json::from_value(payload.clone()).unwrap();
        assert_eq!(response.server_time, TimeStampMillis::from_millis(123));
        assert_eq!(response.symbols[0].min_order_notional, Decimal::TEN);
        let info = &response.symbols[0].market_info;
        assert_eq!(info.status, MarketStatus::Unstable);
        assert_eq!(info.tick_size, Decimal::new(25, 2));
        assert_eq!(info.step_size, Decimal::new(3, 3));
        assert_eq!(info.max_slippage_ratio, Decimal::new(1251, 5));
        assert_eq!(info.max_slippage_deci_bps(), 1251);
        assert_eq!(info.open_interest_cap, Decimal::new(2500000005, 1));
        assert_eq!(
            info.leverage_tiers[0].notional_cap,
            Some(Decimal::new(5000025, 2))
        );
        assert_eq!(info.leverage_tiers[1].notional_cap, None);
        assert_eq!(info.leverage_tiers[1].max_leverage, 2);

        payload["symbols"][0]["atoms_per_unit"] = serde_json::json!(0);
        assert!(serde_json::from_value::<ExchangeInfoResponse>(payload).is_err());
    }
}
