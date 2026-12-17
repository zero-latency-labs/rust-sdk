//! Human-unit order builders. Prices are dollars per unit, sizes are
//! base-asset units; `build` converts to the wire's atom representation.

use primitives::invariant::Pad;
use primitives::slippage::SlippageDeciBps;
use requests::{
    MarketOrderFlags, OrderFlags, OrderReduction, OrderReplacement, OrderReplacementFlags,
    PlaceLimitOrder, PlaceMarketOrder, RejectPolicy, SizeMismatchPolicy, Stp,
};
use rust_decimal::Decimal;

use crate::conversions::{price_to_atoms, signed_size_to_atoms, size_to_atoms};
use crate::error::{Result, SdkError};
pub use crate::types::OrderSide;
use crate::types::{
    Duration, PerpMarket, PortfolioId, RequestId, SignedQuantityOfAtoms, TimeInForce, TimeStamp,
};

/// Buys carry a positive signed quantity on the wire, sells a negative one.
pub(crate) fn is_sell(side: OrderSide) -> bool {
    side == OrderSide::Sell
}

/// Carries `flags`' boolean flags and STP onto `tif`, which supplies the
/// time-in-force and its time value (the two travel together). Pass one of
/// the time-in-force constructors: [`OrderFlags::IOC`], [`OrderFlags::FOK`],
/// [`OrderFlags::GTC`], [`OrderFlags::gtt`], or [`OrderFlags::ttl`].
fn set_tif(flags: OrderFlags, tif: OrderFlags) -> OrderFlags {
    tif.set_po(flags.post_only())
        .set_ro(flags.reduce_only())
        .set_stp(flags.stp())
}

/// A post-only order rests by definition, so pairing it with a time-in-force
/// that never rests is contradictory and the exchange rejects it outright.
fn check_flags(flags: OrderFlags) -> Result<()> {
    if flags.post_only() && matches!(flags.tif(), TimeInForce::Ioc | TimeInForce::Fok) {
        return Err(SdkError::Config(
            "a post-only order cannot be immediate-or-cancel or fill-or-kill".to_string(),
        ));
    }
    Ok(())
}

/// A limit order in human units. Defaults to good-til-cancelled.
///
/// On the aggressive side the price may sit at most the market's slippage cap
/// ([`MarketInfo::max_slippage_deci_bps`](crate::types::MarketInfo::max_slippage_deci_bps); never
/// more than 5%) through the market's mark price: buys at most that far above it, sells at most
/// that far below.
///
/// # Examples
///
/// ```no_run
/// use rust_decimal::Decimal;
/// use sdk::{PERP_MARKETS, LimitOrder, OrderSide, RequestId};
///
/// # async fn run(client: sdk::RestClient, portfolio: sdk::PortfolioId) -> sdk::Result<()> {
/// let order = LimitOrder::new(
///     PERP_MARKETS.btc,
///     OrderSide::Buy,
///     Decimal::new(65_000, 0), // $65,000
///     Decimal::new(25, 2),     // 0.25 BTC
/// )
/// .post_only()
/// .build(portfolio)?;
/// let ack = client.place_limit_order(RequestId::now(), order).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct LimitOrder {
    pub market: PerpMarket,
    pub side: OrderSide,
    pub price: Decimal,
    pub size: Decimal,
    pub flags: OrderFlags,
}

impl LimitOrder {
    pub fn new(market: PerpMarket, side: OrderSide, price: Decimal, size: Decimal) -> Self {
        Self {
            market,
            side,
            price,
            size,
            flags: OrderFlags::GTC,
        }
    }

    pub fn ioc(mut self) -> Self {
        self.flags = set_tif(self.flags, OrderFlags::IOC);
        self
    }

    pub fn fok(mut self) -> Self {
        self.flags = set_tif(self.flags, OrderFlags::FOK);
        self
    }

    /// Good-til-time: expires at `expires_at`, rounded up to the wire's
    /// whole-second granularity.
    pub fn gtt(mut self, expires_at: TimeStamp) -> Self {
        self.flags = set_tif(self.flags, OrderFlags::gtt(expires_at));
        self
    }

    /// Time-to-live: expires `ttl` (rounded up to whole milliseconds) after
    /// the engine processes the order.
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.flags = set_tif(self.flags, OrderFlags::ttl(ttl));
        self
    }

    pub fn post_only(mut self) -> Self {
        self.flags = self.flags.set_po(true);
        self
    }

    pub fn reduce_only(mut self) -> Self {
        self.flags = self.flags.set_ro(true);
        self
    }

    pub fn stp(mut self, stp: Stp) -> Self {
        self.flags = self.flags.set_stp(stp);
        self
    }

    /// # Errors
    ///
    /// Fails if the price or size is negative or too large for the wire
    /// representation, or if the order is post-only with an immediate-or-cancel
    /// or fill-or-kill expiry.
    pub fn build(&self, portfolio_id: PortfolioId) -> Result<PlaceLimitOrder> {
        check_flags(self.flags)?;
        Ok(PlaceLimitOrder {
            portfolio_id,
            price: price_to_atoms(self.market, self.price)?,
            quantity: signed_size_to_atoms(self.market, self.size, is_sell(self.side))?,
            flags: self.flags,
            market: self.market,
            _pad: Pad::ZERO,
        })
    }
}

/// A market order in human units. The exchange derives an IOC limit price
/// from the mark price plus the slippage bound.
///
/// # Examples
///
/// ```no_run
/// use rust_decimal::Decimal;
/// use sdk::{PERP_MARKETS, MarketOrder, OrderSide, RequestId};
///
/// # async fn run(client: sdk::RestClient, portfolio: sdk::PortfolioId) -> sdk::Result<()> {
/// let order = MarketOrder::new(PERP_MARKETS.eth, OrderSide::Sell, Decimal::ONE)
///     .reduce_only()
///     .build(portfolio)?;
/// let ack = client.place_market_order(RequestId::now(), order).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct MarketOrder {
    pub market: PerpMarket,
    pub side: OrderSide,
    pub size: Decimal,
    /// Maximum slippage in deci-basis-points (1 = 0.001%). `None` uses the
    /// exchange default.
    pub max_slippage_deci_bps: Option<u16>,
    pub flags: MarketOrderFlags,
}

impl MarketOrder {
    pub fn new(market: PerpMarket, side: OrderSide, size: Decimal) -> Self {
        Self {
            market,
            side,
            size,
            max_slippage_deci_bps: None,
            flags: MarketOrderFlags::NO_FLAGS,
        }
    }

    pub fn max_slippage_deci_bps(mut self, deci_bps: u16) -> Self {
        self.max_slippage_deci_bps = Some(deci_bps);
        self
    }

    pub fn fill_or_kill(mut self) -> Self {
        self.flags.fill_or_kill = true;
        self
    }

    pub fn reduce_only(mut self) -> Self {
        self.flags.reduce_only = true;
        self
    }

    pub fn stp(mut self, stp: Stp) -> Self {
        self.flags.stp = stp;
        self
    }

    /// # Errors
    ///
    /// Fails if the size is negative or too large for the wire
    /// representation.
    pub fn build(&self, portfolio_id: PortfolioId) -> Result<PlaceMarketOrder> {
        Ok(PlaceMarketOrder {
            portfolio_id,
            quantity: signed_size_to_atoms(self.market, self.size, is_sell(self.side))?,
            market: self.market,
            max_slippage_deci_bps: self
                .max_slippage_deci_bps
                .map_or(SlippageDeciBps::USE_DEFAULT, SlippageDeciBps),
            flags: self.flags,
        })
    }
}

/// Cancel-and-replace in human units. The new order (including its flags) comes from the
/// embedded [`LimitOrder`]; the request id passed at submission becomes the new order's id.
///
/// By default the new order is placed exactly as signed. To react to fills that landed
/// after signing, sign the old order's expected remaining via [`Self::reduce_by_shortfall`] (the
/// new order shrinks by the shortfall) or [`Self::strict`] (any mismatch rejects the new order
/// unplaced).
/// If the new order is rejected before reaching the book, what happens to the old order is set by
/// [`Self::on_reject`].
///
/// # Examples
///
/// ```no_run
/// use rust_decimal::Decimal;
/// use sdk::{PERP_MARKETS, LimitOrder, OrderSide, ReplaceOrder, RequestId};
///
/// # async fn run(
/// #     client: sdk::RestClient,
/// #     portfolio: sdk::PortfolioId,
/// #     old_id: RequestId,
/// # ) -> sdk::Result<()> {
/// // Reprice a resting 0.25 BTC buy down to $64,500.
/// let new_order = LimitOrder::new(
///     PERP_MARKETS.btc,
///     OrderSide::Buy,
///     Decimal::new(64_500, 0),
///     Decimal::new(25, 2),
/// );
/// let replacement = ReplaceOrder::new(old_id, new_order).build(portfolio)?;
/// let ack = client.replace_order(RequestId::now(), replacement).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ReplaceOrder {
    pub old_request_id: RequestId,
    pub new_order: LimitOrder,
    /// The old order's expected remaining (side and size in base units). Signed under
    /// [`SizeMismatchPolicy::Strict`] and [`SizeMismatchPolicy::ReduceByShortfall`]; `None`
    /// under the default [`SizeMismatchPolicy::PlaceAsSigned`], which ignores it.
    pub old_remaining: Option<(OrderSide, Decimal)>,
    pub on_size_mismatch: SizeMismatchPolicy,
    pub on_reject: RejectPolicy,
}

impl ReplaceOrder {
    pub fn new(old_request_id: RequestId, new_order: LimitOrder) -> Self {
        Self {
            old_request_id,
            new_order,
            old_remaining: None,
            on_size_mismatch: SizeMismatchPolicy::PlaceAsSigned,
            on_reject: RejectPolicy::CancelAnyway,
        }
    }

    /// Signs the old order's expected remaining; any mismatch (fills landed after signing)
    /// rejects the new order without placing it, and [`Self::on_reject`] decides whether the
    /// old order is cancelled.
    #[must_use]
    pub fn strict(mut self, old_side: OrderSide, old_remaining: Decimal) -> Self {
        self.old_remaining = Some((old_side, old_remaining));
        self.on_size_mismatch = SizeMismatchPolicy::Strict;
        self
    }

    /// Signs the old order's expected remaining; the new order shrinks by any shortfall
    /// (fills landed after signing), rejecting if the shortfall consumes it entirely.
    #[must_use]
    pub fn reduce_by_shortfall(mut self, old_side: OrderSide, old_remaining: Decimal) -> Self {
        self.old_remaining = Some((old_side, old_remaining));
        self.on_size_mismatch = SizeMismatchPolicy::ReduceByShortfall;
        self
    }

    /// Sets what happens to the old order when the new order is rejected.
    #[must_use]
    pub fn on_reject(mut self, policy: RejectPolicy) -> Self {
        self.on_reject = policy;
        self
    }

    /// # Errors
    ///
    /// Fails if a price or size is negative or too large for the wire
    /// representation, or if the new order is post-only with an
    /// immediate-or-cancel or fill-or-kill expiry.
    pub fn build(&self, portfolio_id: PortfolioId) -> Result<OrderReplacement> {
        check_flags(self.new_order.flags)?;
        let market = self.new_order.market;
        let cancel_size = match (self.on_size_mismatch, self.old_remaining) {
            (SizeMismatchPolicy::PlaceAsSigned, _) => SignedQuantityOfAtoms::ZERO,
            (_, Some((old_side, old_remaining))) => {
                signed_size_to_atoms(market, old_remaining, is_sell(old_side))?
            }
            (_, None) => {
                return Err(SdkError::Config(format!(
                    "{:?} requires the old order's remaining: set it via strict() or \
                     reduce_by_shortfall()",
                    self.on_size_mismatch
                )));
            }
        };
        Ok(OrderReplacement {
            portfolio_id,
            old_request_id: self.old_request_id,
            cancel_size,
            new_size: signed_size_to_atoms(
                market,
                self.new_order.size,
                is_sell(self.new_order.side),
            )?,
            new_price: price_to_atoms(market, self.new_order.price)?,
            flags: OrderReplacementFlags::new(
                self.new_order.flags,
                self.on_size_mismatch,
                self.on_reject,
            ),
            market,
            _pad: Pad::ZERO,
        })
    }
}

/// Shrinks a resting order by `reduce_by` base-asset units. Reducing by the
/// order's full remaining size (or more) cancels it.
///
/// # Examples
///
/// ```no_run
/// use rust_decimal::Decimal;
/// use sdk::{PERP_MARKETS, ReduceOrder, RequestId};
///
/// # async fn run(
/// #     client: sdk::RestClient,
/// #     portfolio: sdk::PortfolioId,
/// #     order_id: RequestId,
/// # ) -> sdk::Result<()> {
/// // Shrink the resting order by 0.1 BTC.
/// let reduction = ReduceOrder::new(PERP_MARKETS.btc, order_id, Decimal::new(1, 1)).build(portfolio)?;
/// let ack = client.reduce_order(RequestId::now(), reduction).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ReduceOrder {
    pub market: PerpMarket,
    pub target_request_id: RequestId,
    pub reduce_by: Decimal,
}

impl ReduceOrder {
    pub fn new(market: PerpMarket, target_request_id: RequestId, reduce_by: Decimal) -> Self {
        Self {
            market,
            target_request_id,
            reduce_by,
        }
    }

    /// # Errors
    ///
    /// Fails if `reduce_by` is negative or too large for the wire
    /// representation.
    pub fn build(&self, portfolio_id: PortfolioId) -> Result<OrderReduction> {
        Ok(OrderReduction {
            portfolio_id,
            target_request_id: self.target_request_id,
            size_change: size_to_atoms(self.market, self.reduce_by)?,
            market: self.market,
            _pad: Pad::ZERO,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_decimal::Decimal;

    use crate::types::SignedQuantityOfAtoms;
    use primitives::market::PERP_MARKETS;

    fn portfolio() -> PortfolioId {
        use crate::types::{AccountId, PortfolioIndex, SubaccountIndex};
        PortfolioId::new(
            AccountId::new(7),
            SubaccountIndex::new(0),
            PortfolioIndex::new(0),
        )
    }

    #[test]
    fn limit_order_converts_units_and_sign() {
        let order = LimitOrder::new(
            PERP_MARKETS.btc,
            OrderSide::Sell,
            Decimal::new(65_000, 0),
            Decimal::new(25, 2), // 0.25 BTC
        )
        .post_only()
        .build(portfolio())
        .unwrap();

        // 0.25 BTC = 25_000_000 satoshi atoms, negative for a sell.
        assert_eq!(order.quantity, SignedQuantityOfAtoms::new(-25_000_000));
        // $65_000 per BTC = 65_000 / 1e8 dollars per atom, at 1e16 scale.
        assert_eq!(order.price.to_u64(), 6_500_000_000_000);
        assert!(order.flags.post_only());
        assert_eq!(order.market, PERP_MARKETS.btc);
    }

    #[test]
    fn replace_order_signs_cancel_and_new_sizes() {
        let old_id = RequestId::now();
        let new_order = || {
            LimitOrder::new(
                PERP_MARKETS.btc,
                OrderSide::Buy,
                Decimal::new(64_000, 0),
                Decimal::new(25, 2), // 0.25 BTC
            )
            .post_only()
        };

        // The default place-as-signed policy zeroes the ignored cancel size.
        let replacement = ReplaceOrder::new(old_id, new_order())
            .build(portfolio())
            .unwrap();

        assert_eq!(replacement.old_request_id, old_id);
        assert_eq!(replacement.cancel_size, SignedQuantityOfAtoms::ZERO);
        assert_eq!(
            replacement.flags.on_size_mismatch(),
            SizeMismatchPolicy::PlaceAsSigned
        );
        assert_eq!(replacement.new_size, SignedQuantityOfAtoms::new(25_000_000));
        assert_eq!(replacement.new_price.to_u64(), 6_400_000_000_000);
        assert!(replacement.flags.order_flags().post_only());
        assert_eq!(replacement.market, PERP_MARKETS.btc);

        // Signing the old remaining (0.5 BTC, sell side) switches the policy and the field
        // together.
        let strict = ReplaceOrder::new(old_id, new_order())
            .strict(OrderSide::Sell, Decimal::new(5, 1))
            .build(portfolio())
            .unwrap();
        assert_eq!(strict.cancel_size, SignedQuantityOfAtoms::new(-50_000_000));
        assert_eq!(strict.flags.on_size_mismatch(), SizeMismatchPolicy::Strict);

        let shortfall = ReplaceOrder::new(old_id, new_order())
            .reduce_by_shortfall(OrderSide::Sell, Decimal::new(5, 1))
            .build(portfolio())
            .unwrap();
        assert_eq!(
            shortfall.cancel_size,
            SignedQuantityOfAtoms::new(-50_000_000)
        );
        assert_eq!(
            shortfall.flags.on_size_mismatch(),
            SizeMismatchPolicy::ReduceByShortfall
        );
    }

    #[test]
    fn reduce_order_converts_magnitude() {
        let target = RequestId::now();
        let reduction = ReduceOrder::new(PERP_MARKETS.btc, target, Decimal::new(1, 1))
            .build(portfolio())
            .unwrap();
        assert_eq!(reduction.target_request_id, target);
        assert_eq!(reduction.size_change.to_u64(), 10_000_000);
    }

    #[test]
    fn post_only_rejects_immediate_expiries_in_either_order() {
        let base = || LimitOrder::new(PERP_MARKETS.btc, OrderSide::Buy, Decimal::ONE, Decimal::ONE);
        assert!(base().post_only().ioc().build(portfolio()).is_err());
        assert!(base().ioc().post_only().build(portfolio()).is_err());
        assert!(base().post_only().fok().build(portfolio()).is_err());
        assert!(base().fok().post_only().build(portfolio()).is_err());

        // Each flag alone is fine, and post-only with a resting expiry is the
        // normal case.
        assert!(base().post_only().build(portfolio()).is_ok());
        assert!(base().ioc().build(portfolio()).is_ok());
        assert!(base().fok().build(portfolio()).is_ok());
    }

    /// The replacement must fail locally: the exchange cancels the old order
    /// before rejecting a contradictory new one, so signing it loses the
    /// resting order for nothing.
    #[test]
    fn replacement_rejects_contradictory_new_order_flags() {
        let new_order =
            LimitOrder::new(PERP_MARKETS.btc, OrderSide::Buy, Decimal::ONE, Decimal::ONE)
                .post_only()
                .ioc();
        let result = ReplaceOrder::new(RequestId::now(), new_order).build(portfolio());
        assert!(result.is_err());
    }

    #[test]
    fn market_order_defaults_to_exchange_slippage() {
        let order = MarketOrder::new(PERP_MARKETS.eth, OrderSide::Buy, Decimal::ONE)
            .build(portfolio())
            .unwrap();
        assert_eq!(order.max_slippage_deci_bps, SlippageDeciBps::USE_DEFAULT);
        assert!(order.quantity.to_i64() > 0);
    }
}
