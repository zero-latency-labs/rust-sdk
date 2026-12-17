//! Human-unit builders for conditional (stop / take-profit / trailing)
//! orders. Prices, offsets, and sizes are `Decimal` dollars and base-asset
//! units; `build` converts to the wire's atom representation and picks the
//! wire variant from the trigger kind. Submit the result with
//! [`RestClient::place_conditional`](crate::rest::RestClient::place_conditional).

use primitives::invariant::Pad;
use primitives::slippage::SlippageDeciBps;
use requests::{
    ConditionalValidity, PlaceConditionalLimitOrder, PlaceConditionalMarketOrder,
    PlaceConditionalTrailingDeltaLimitOrder, PlaceConditionalTrailingDeltaMarketOrder,
    PlaceConditionalTrailingPercentLimitOrder, PlaceConditionalTrailingPercentMarketOrder,
    TriggeredExpiry,
};
pub use requests::{LimitOffsetDeciBps, TriggerDirection};
use rust_decimal::Decimal;

use crate::conversions::{percent_to_bps, price_to_atoms, signed_size_to_atoms};
use crate::error::{Result, SdkError};
use crate::orders::{OrderSide, is_sell};
use crate::types::{Duration, PerpMarket, PortfolioId, TimeInForce, TimeStamp};

/// What arms the trigger. Stop versus take-profit is encoded by `direction`,
/// not a separate kind: `Above` fires when the mark price rises to the
/// threshold, `Below` when it falls to it.
#[derive(Debug, Clone, Copy)]
pub enum Trigger {
    /// Fixed mark-price threshold, in quote units (dollars).
    Price {
        price: Decimal,
        direction: TriggerDirection,
    },
    /// Fixed dollar offset from the watermark. `Above` is a buy trailing
    /// stop (trigger = trough + delta); `Below` is a sell trailing stop
    /// (trigger = peak − delta). The offset must be tick-aligned, like a
    /// price.
    TrailingDelta {
        delta: Decimal,
        direction: TriggerDirection,
    },
    /// Retracement from the watermark as a percent (2.00 = 2%). Whole basis
    /// points only, between 0.01 and 100. Read back as a fraction: `trailing_ratio`
    /// (2.00 here is `0.0200` there).
    TrailingPercent {
        percent: Decimal,
        direction: TriggerDirection,
    },
}

/// How the triggered limit order is priced. A fixed-price trigger pairs with
/// [`Self::Absolute`]; a trailing trigger pairs with [`Self::MarkRelative`], where the
/// exchange derives the limit from the mark price when the trigger fires.
#[derive(Debug, Clone, Copy)]
pub enum LimitPricing {
    /// Absolute limit price, in quote units (dollars).
    Absolute(Decimal),
    /// Signed offset from the fire-time mark in deci-basis-points (1 = 0.001%; magnitude
    /// at most [`MarketInfo::max_slippage_deci_bps`](crate::types::MarketInfo::max_slippage_deci_bps)). Positive lands the limit on the
    /// aggressive side (crosses the spread, capped depth); negative on the passive side;
    /// [`LimitOffsetDeciBps::USE_DEFAULT`] = the exchange default. Read back as a fraction:
    /// `limit_offset_ratio` (1000 here is `0.01000` there).
    MarkRelative(LimitOffsetDeciBps),
}

/// A built conditional placement, ready for
/// [`RestClient::place_conditional`](crate::rest::RestClient::place_conditional).
#[derive(Debug, Clone, Copy)]
pub enum ConditionalPlacement {
    Limit(PlaceConditionalLimitOrder),
    Market(PlaceConditionalMarketOrder),
    TrailingDeltaLimit(PlaceConditionalTrailingDeltaLimitOrder),
    TrailingDeltaMarket(PlaceConditionalTrailingDeltaMarketOrder),
    TrailingPercentLimit(PlaceConditionalTrailingPercentLimitOrder),
    TrailingPercentMarket(PlaceConditionalTrailingPercentMarketOrder),
}

/// A conditional order that places a limit order once triggered.
///
/// A fixed-price trigger carries an absolute limit price ([`Self::new`]); a
/// trailing trigger derives the limit from the mark price when it
/// fires ([`Self::new_trailing`]).
///
/// `ioc`/`gtt` shape the limit order placed *after* the trigger fires;
/// `valid_until` bounds the trigger itself (default: no deadline). The
/// triggered order cannot be fill-or-kill.
///
/// # Examples
///
/// ```no_run
/// use rust_decimal::Decimal;
/// use sdk::conditional_orders::TriggerDirection;
/// use sdk::{PERP_MARKETS, ConditionalLimitOrder, OrderSide, RequestId, Trigger};
///
/// # async fn run(client: sdk::RestClient, portfolio: sdk::PortfolioId) -> sdk::Result<()> {
/// // Stop-loss: once the mark price falls to $60,000, sell 0.25 BTC at no
/// // worse than $58,000.
/// let stop_loss = ConditionalLimitOrder::new(
///     PERP_MARKETS.btc,
///     OrderSide::Sell,
///     Decimal::new(25, 2),
///     Decimal::new(58_000, 0),
///     Trigger::Price {
///         price: Decimal::new(60_000, 0),
///         direction: TriggerDirection::Below,
///     },
/// )
/// .reduce_only()
/// .build(portfolio)?;
/// let ack = client.place_conditional(RequestId::now(), stop_loss).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ConditionalLimitOrder {
    pub market: PerpMarket,
    pub side: OrderSide,
    pub size: Decimal,
    /// The triggered order's pricing; must match the trigger kind
    /// (absolute for fixed-price, mark-relative for trailing).
    pub pricing: LimitPricing,
    pub trigger: Trigger,
    pub valid_until: ConditionalValidity,
    pub triggered_expiry: TriggeredExpiry,
    pub reduce_only: bool,
}

impl ConditionalLimitOrder {
    /// A fixed-price-trigger conditional whose triggered order is a limit at
    /// the absolute `limit_price`. For trailing triggers use [`Self::new_trailing`].
    pub fn new(
        market: PerpMarket,
        side: OrderSide,
        size: Decimal,
        limit_price: Decimal,
        trigger: Trigger,
    ) -> Self {
        Self {
            market,
            side,
            size,
            pricing: LimitPricing::Absolute(limit_price),
            trigger,
            valid_until: ConditionalValidity::GTC,
            triggered_expiry: TriggeredExpiry::GTC,
            reduce_only: false,
        }
    }

    /// A trailing-trigger conditional whose triggered order is a limit at the
    /// fire-time mark price offset by the signed `limit_offset_deci_bps` (1 deci-bps =
    /// 0.001%; magnitude at most
    /// [`MarketInfo::max_slippage_deci_bps`](crate::types::MarketInfo::max_slippage_deci_bps)).
    /// Positive lands the limit on the aggressive side (crosses the spread); negative on the
    /// passive side; pass [`LimitOffsetDeciBps::USE_DEFAULT`] for the exchange default.
    pub fn new_trailing(
        market: PerpMarket,
        side: OrderSide,
        size: Decimal,
        limit_offset_deci_bps: LimitOffsetDeciBps,
        trigger: Trigger,
    ) -> Self {
        Self {
            market,
            side,
            size,
            pricing: LimitPricing::MarkRelative(limit_offset_deci_bps),
            trigger,
            valid_until: ConditionalValidity::GTC,
            triggered_expiry: TriggeredExpiry::GTC,
            reduce_only: false,
        }
    }

    /// The triggered limit order is immediate-or-cancel.
    pub fn ioc(mut self) -> Self {
        self.triggered_expiry = TriggeredExpiry::IOC;
        self
    }

    /// The triggered limit order expires at `expires_at`, rounded up to the
    /// wire's whole-second granularity.
    pub fn gtt(mut self, expires_at: TimeStamp) -> Self {
        self.triggered_expiry = TriggeredExpiry::gtt(expires_at);
        self
    }

    /// The triggered limit order rests for `ttl` (rounded up to whole
    /// milliseconds) from the moment the trigger fires.
    pub fn triggered_ttl(mut self, ttl: Duration) -> Self {
        self.triggered_expiry = TriggeredExpiry::ttl(ttl);
        self
    }

    /// The trigger itself lapses at `deadline` (rounded up to whole seconds)
    /// if it hasn't fired.
    pub fn valid_until(mut self, deadline: TimeStamp) -> Self {
        self.valid_until = ConditionalValidity::gtt(deadline);
        self
    }

    /// The trigger itself lapses `ttl` after placement if it hasn't fired.
    pub fn valid_for(mut self, ttl: Duration) -> Self {
        self.valid_until = ConditionalValidity::ttl(ttl);
        self
    }

    pub fn reduce_only(mut self) -> Self {
        self.reduce_only = true;
        self
    }

    /// # Errors
    ///
    /// Fails if a price, offset, or size is negative or too large for the
    /// wire representation, if a trailing percent is not a whole number of
    /// basis points between 0.01 and 100 (exclusive), if `triggered_expiry`
    /// is fill-or-kill (which the exchange does not accept for conditional
    /// orders), or if the pricing does not match the trigger: a fixed-price
    /// trigger needs [`LimitPricing::Absolute`], and a trailing trigger needs
    /// [`LimitPricing::MarkRelative`].
    pub fn build(&self, portfolio_id: PortfolioId) -> Result<ConditionalPlacement> {
        if self.triggered_expiry.tif() == TimeInForce::Fok {
            return Err(SdkError::Config(
                "a conditional order's triggered expiry cannot be fill-or-kill".to_string(),
            ));
        }
        let quantity = signed_size_to_atoms(self.market, self.size, is_sell(self.side))?;
        Ok(match self.trigger {
            Trigger::Price { price, direction } => {
                let LimitPricing::Absolute(limit_price) = self.pricing else {
                    return Err(SdkError::Config(
                        "a fixed-price conditional limit takes an absolute limit price, not a \
                         relative offset"
                            .to_string(),
                    ));
                };
                ConditionalPlacement::Limit(PlaceConditionalLimitOrder {
                    portfolio_id,
                    trigger_price: price_to_atoms(self.market, price)?,
                    limit_price: price_to_atoms(self.market, limit_price)?,
                    quantity,
                    valid_until: self.valid_until,
                    triggered_expiry_flag: self.triggered_expiry,
                    trigger_direction: direction,
                    reduce_only: self.reduce_only,
                    market: self.market,
                    _pad: Pad::ZERO,
                })
            }
            Trigger::TrailingDelta { delta, direction } => {
                ConditionalPlacement::TrailingDeltaLimit(PlaceConditionalTrailingDeltaLimitOrder {
                    portfolio_id,
                    trailing_delta: price_to_atoms(self.market, delta)?,
                    quantity,
                    valid_until: self.valid_until,
                    triggered_expiry_flag: self.triggered_expiry,
                    trigger_direction: direction,
                    reduce_only: self.reduce_only,
                    limit_offset_deci_bps: self.mark_relative_offset()?,
                    market: self.market,
                    _pad: Pad::ZERO,
                })
            }
            Trigger::TrailingPercent { percent, direction } => {
                ConditionalPlacement::TrailingPercentLimit(
                    PlaceConditionalTrailingPercentLimitOrder {
                        portfolio_id,
                        quantity,
                        valid_until: self.valid_until,
                        triggered_expiry_flag: self.triggered_expiry,
                        trigger_direction: direction,
                        reduce_only: self.reduce_only,
                        trailing_percent: percent_to_bps(percent)?,
                        limit_offset_deci_bps: self.mark_relative_offset()?,
                        market: self.market,
                    },
                )
            }
        })
    }

    /// The offset a trailing trigger's pricing must carry.
    fn mark_relative_offset(&self) -> Result<LimitOffsetDeciBps> {
        let LimitPricing::MarkRelative(offset) = self.pricing else {
            return Err(SdkError::Config(
                "a trailing conditional limit derives its price from the mark at fire time; \
                 set a relative offset (LimitPricing::MarkRelative), not an absolute limit \
                 price"
                    .to_string(),
            ));
        };
        Ok(offset)
    }
}

/// A conditional order that places a market order once triggered. The
/// triggered order is always immediate-or-cancel on the wire, so the builder
/// has no triggered-expiry methods.
///
/// # Examples
///
/// ```no_run
/// use rust_decimal::Decimal;
/// use sdk::conditional_orders::TriggerDirection;
/// use sdk::{PERP_MARKETS, ConditionalMarketOrder, OrderSide, RequestId, Trigger};
///
/// # async fn run(client: sdk::RestClient, portfolio: sdk::PortfolioId) -> sdk::Result<()> {
/// // Trailing stop: sell 0.25 BTC at market if the mark price retraces 2%
/// // from its peak.
/// let trailing_stop = ConditionalMarketOrder::new(
///     PERP_MARKETS.btc,
///     OrderSide::Sell,
///     Decimal::new(25, 2),
///     Trigger::TrailingPercent {
///         percent: Decimal::new(2, 0),
///         direction: TriggerDirection::Below,
///     },
/// )
/// .reduce_only()
/// .build(portfolio)?;
/// let ack = client.place_conditional(RequestId::now(), trailing_stop).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ConditionalMarketOrder {
    pub market: PerpMarket,
    pub side: OrderSide,
    pub size: Decimal,
    pub trigger: Trigger,
    pub valid_until: ConditionalValidity,
    pub reduce_only: bool,
    /// Max slippage on the triggered order in deci-basis-points; `None` = the
    /// exchange default.
    pub max_slippage_deci_bps: Option<u16>,
}

impl ConditionalMarketOrder {
    pub fn new(market: PerpMarket, side: OrderSide, size: Decimal, trigger: Trigger) -> Self {
        Self {
            market,
            side,
            size,
            trigger,
            valid_until: ConditionalValidity::GTC,
            reduce_only: false,
            max_slippage_deci_bps: None,
        }
    }

    /// The triggered market order's max slippage in deci-basis-points (1 = 0.001%; at most
    /// [`MarketInfo::max_slippage_deci_bps`](crate::types::MarketInfo::max_slippage_deci_bps)).
    /// Unset = the exchange default. Read back as a fraction: `max_slippage_ratio` (1000 here
    /// is `0.01000` there).
    pub fn max_slippage_deci_bps(mut self, deci_bps: u16) -> Self {
        self.max_slippage_deci_bps = Some(deci_bps);
        self
    }

    /// The trigger itself lapses at `deadline` (rounded up to whole seconds)
    /// if it hasn't fired.
    pub fn valid_until(mut self, deadline: TimeStamp) -> Self {
        self.valid_until = ConditionalValidity::gtt(deadline);
        self
    }

    /// The trigger itself lapses `ttl` after placement if it hasn't fired.
    pub fn valid_for(mut self, ttl: Duration) -> Self {
        self.valid_until = ConditionalValidity::ttl(ttl);
        self
    }

    pub fn reduce_only(mut self) -> Self {
        self.reduce_only = true;
        self
    }

    /// # Errors
    ///
    /// Fails if a price, offset, or size is negative or too large for the
    /// wire representation, or if a trailing percent is not a whole number
    /// of basis points between 0.01 and 100.
    pub fn build(&self, portfolio_id: PortfolioId) -> Result<ConditionalPlacement> {
        let quantity = signed_size_to_atoms(self.market, self.size, is_sell(self.side))?;
        let max_slippage_deci_bps = self
            .max_slippage_deci_bps
            .map_or(SlippageDeciBps::USE_DEFAULT, SlippageDeciBps);
        Ok(match self.trigger {
            Trigger::Price { price, direction } => {
                ConditionalPlacement::Market(PlaceConditionalMarketOrder {
                    portfolio_id,
                    trigger_price: price_to_atoms(self.market, price)?,
                    quantity,
                    valid_until: self.valid_until,
                    trigger_direction: direction,
                    reduce_only: self.reduce_only,
                    market: self.market,
                    max_slippage_deci_bps,
                    _pad: Pad::ZERO,
                })
            }
            Trigger::TrailingDelta { delta, direction } => {
                ConditionalPlacement::TrailingDeltaMarket(
                    PlaceConditionalTrailingDeltaMarketOrder {
                        portfolio_id,
                        trailing_delta: price_to_atoms(self.market, delta)?,
                        quantity,
                        valid_until: self.valid_until,
                        trigger_direction: direction,
                        reduce_only: self.reduce_only,
                        market: self.market,
                        max_slippage_deci_bps,
                        _pad: Pad::ZERO,
                    },
                )
            }
            Trigger::TrailingPercent { percent, direction } => {
                ConditionalPlacement::TrailingPercentMarket(
                    PlaceConditionalTrailingPercentMarketOrder {
                        portfolio_id,
                        quantity,
                        valid_until: self.valid_until,
                        trigger_direction: direction,
                        reduce_only: self.reduce_only,
                        trailing_percent: percent_to_bps(percent)?,
                        max_slippage_deci_bps,
                        market: self.market,
                    },
                )
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AccountId, PortfolioIndex, SignedQuantityOfAtoms, SubaccountIndex};
    use primitives::market::PERP_MARKETS;

    fn portfolio() -> PortfolioId {
        PortfolioId::new(
            AccountId::new(7),
            SubaccountIndex::new(0),
            PortfolioIndex::new(0),
        )
    }

    #[test]
    fn price_trigger_builds_limit_variant() {
        let placement = ConditionalLimitOrder::new(
            PERP_MARKETS.btc,
            OrderSide::Sell,
            Decimal::new(25, 2),     // 0.25 BTC
            Decimal::new(59_900, 0), // limit $59,900
            Trigger::Price {
                price: Decimal::new(60_000, 0),
                direction: TriggerDirection::Below,
            },
        )
        .reduce_only()
        .build(portfolio())
        .unwrap();

        let ConditionalPlacement::Limit(order) = placement else {
            panic!("expected limit variant");
        };
        assert_eq!(order.trigger_price.to_u64(), 6_000_000_000_000);
        assert_eq!(order.limit_price.to_u64(), 5_990_000_000_000);
        assert_eq!(order.quantity, SignedQuantityOfAtoms::new(-25_000_000));
        assert_eq!(order.trigger_direction, TriggerDirection::Below);
        assert!(order.reduce_only);
        assert_eq!(order.valid_until, ConditionalValidity::GTC);
        assert_eq!(order.triggered_expiry_flag, TriggeredExpiry::GTC);
    }

    #[test]
    fn new_trailing_carries_the_offset_into_both_limit_variants() {
        let placement = ConditionalLimitOrder::new_trailing(
            PERP_MARKETS.btc,
            OrderSide::Sell,
            Decimal::ONE,
            LimitOffsetDeciBps(-1_500),
            Trigger::TrailingDelta {
                delta: Decimal::new(100, 0),
                direction: TriggerDirection::Below,
            },
        )
        .build(portfolio())
        .unwrap();
        let ConditionalPlacement::TrailingDeltaLimit(order) = placement else {
            panic!("expected trailing-delta limit variant");
        };
        assert_eq!(order.limit_offset_deci_bps, LimitOffsetDeciBps(-1_500));

        let placement = ConditionalLimitOrder::new_trailing(
            PERP_MARKETS.btc,
            OrderSide::Sell,
            Decimal::ONE,
            LimitOffsetDeciBps::USE_DEFAULT,
            Trigger::TrailingPercent {
                percent: Decimal::new(200, 2),
                direction: TriggerDirection::Below,
            },
        )
        .build(portfolio())
        .unwrap();
        let ConditionalPlacement::TrailingPercentLimit(order) = placement else {
            panic!("expected trailing-percent limit variant");
        };
        assert_eq!(order.limit_offset_deci_bps, LimitOffsetDeciBps::USE_DEFAULT);
    }

    /// The pricing must match the trigger: `new` pairs absolute pricing with a
    /// fixed trigger, `new_trailing` mark-relative pricing with a trailing
    /// one. Crossing them (only possible by hand-mutating the public fields)
    /// fails at build.
    #[test]
    fn build_rejects_pricing_that_mismatches_the_trigger() {
        let mut fixed_with_offset = ConditionalLimitOrder::new(
            PERP_MARKETS.btc,
            OrderSide::Sell,
            Decimal::ONE,
            Decimal::new(59_000, 0),
            Trigger::Price {
                price: Decimal::new(60_000, 0),
                direction: TriggerDirection::Below,
            },
        );
        fixed_with_offset.pricing = LimitPricing::MarkRelative(LimitOffsetDeciBps(1_000));
        assert!(fixed_with_offset.build(portfolio()).is_err());

        let mut trailing_with_price = ConditionalLimitOrder::new_trailing(
            PERP_MARKETS.btc,
            OrderSide::Sell,
            Decimal::ONE,
            LimitOffsetDeciBps(1_000),
            Trigger::TrailingDelta {
                delta: Decimal::new(100, 0),
                direction: TriggerDirection::Below,
            },
        );
        trailing_with_price.pricing = LimitPricing::Absolute(Decimal::new(59_000, 0));
        assert!(trailing_with_price.build(portfolio()).is_err());
    }

    #[test]
    fn trailing_delta_converts_like_price() {
        let placement = ConditionalMarketOrder::new(
            PERP_MARKETS.btc,
            OrderSide::Sell,
            Decimal::ONE,
            Trigger::TrailingDelta {
                delta: Decimal::new(100, 0), // $100 retracement
                direction: TriggerDirection::Below,
            },
        )
        .build(portfolio())
        .unwrap();

        let ConditionalPlacement::TrailingDeltaMarket(order) = placement else {
            panic!("expected trailing-delta market variant");
        };
        assert_eq!(order.trailing_delta.to_u64(), 10_000_000_000);
    }

    #[test]
    fn trailing_percent_converts_to_bps() {
        for (percent, bps) in [
            (Decimal::new(200, 2), 200),     // 2.00%
            (Decimal::new(25, 2), 25),       // 0.25%
            (Decimal::new(9_999, 2), 9_999), // 99.99%, the largest accepted
        ] {
            let placement = ConditionalMarketOrder::new(
                PERP_MARKETS.eth,
                OrderSide::Buy,
                Decimal::ONE,
                Trigger::TrailingPercent {
                    percent,
                    direction: TriggerDirection::Above,
                },
            )
            .build(portfolio())
            .unwrap();
            let ConditionalPlacement::TrailingPercentMarket(order) = placement else {
                panic!("expected trailing-percent market variant");
            };
            assert_eq!(order.trailing_percent.0, bps);
        }
    }

    #[test]
    fn trailing_percent_rejects_out_of_range() {
        for percent in [
            Decimal::ZERO,
            Decimal::new(-2, 0),
            Decimal::new(5, 3),   // 0.005% -> half a basis point
            Decimal::new(100, 0), // 100%: the trigger would saturate to zero
            Decimal::new(150, 0), // 150% > max
        ] {
            let result = ConditionalMarketOrder::new(
                PERP_MARKETS.eth,
                OrderSide::Buy,
                Decimal::ONE,
                Trigger::TrailingPercent {
                    percent,
                    direction: TriggerDirection::Above,
                },
            )
            .build(portfolio());
            assert!(result.is_err(), "expected rejection for {percent}");
        }
    }

    #[test]
    fn triggered_expiry_and_valid_until_land_on_the_right_flags() {
        let deadline = TimeStamp::from_seconds(2_000_000_000);
        let placement = ConditionalLimitOrder::new(
            PERP_MARKETS.eth,
            OrderSide::Buy,
            Decimal::ONE,
            Decimal::new(4_000, 0),
            Trigger::Price {
                price: Decimal::new(4_100, 0),
                direction: TriggerDirection::Above,
            },
        )
        .ioc()
        .valid_until(deadline)
        .build(portfolio())
        .unwrap();

        let ConditionalPlacement::Limit(order) = placement else {
            panic!("expected limit variant");
        };
        assert_eq!(order.triggered_expiry_flag.tif(), TimeInForce::Ioc);
        // The wire deadline is whole seconds; the test fixture is second-aligned.
        assert_eq!(order.valid_until, ConditionalValidity::gtt(deadline));
    }

    /// The exchange rejects a fill-or-kill triggered expiry, so the builder
    /// has no `fok()`; a hand-set field is caught at build time.
    #[test]
    fn conditional_limit_rejects_fill_or_kill() {
        let mut order = ConditionalLimitOrder::new(
            PERP_MARKETS.eth,
            OrderSide::Buy,
            Decimal::ONE,
            Decimal::new(4_000, 0),
            Trigger::Price {
                price: Decimal::new(4_100, 0),
                direction: TriggerDirection::Above,
            },
        );
        order.triggered_expiry = TriggeredExpiry::FOK;
        assert!(order.build(portfolio()).is_err());
    }
}
