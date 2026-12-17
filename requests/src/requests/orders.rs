use primitives::{
    common::SideFilter,
    id::{AccountId, PortfolioId, RequestId},
    invariant::{Invariant, Pad, Wire},
    market::PerpMarket,
    price_and_positions::{PriceOfAtom, QuantityOfAtoms, SignedQuantityOfAtoms},
    slippage::SlippageDeciBps,
};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::responses::{ExchangeAck, ScheduledCancelAll};

use super::flags::{MarketOrderFlags, OrderFlags, OrderReplacementFlags};
use super::framing::{
    ClientRequest, MAX_CLIENT_REQUEST_BODY_SIZE, Payload, Request, RequestBody, RequestType,
    impl_client_request_from_portfolio_id, impl_request_body,
};
use primitives::market::PERP_MARKETS;

/// Request body for placing a limit order.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlaceLimitOrder {
    /// Portfolio placing the order.
    pub portfolio_id: PortfolioId,
    /// Limit price, as a price per atom.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub price: PriceOfAtom,
    /// Order size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub quantity: SignedQuantityOfAtoms,
    /// How the order expires and executes (time-in-force, self-trade prevention, post-only,
    /// reduce-only).
    pub flags: OrderFlags,
    /// The id of the perp market.
    #[cfg_attr(
        feature = "openapi",
        doc = "",
        doc = " See the [perp market table](/api-reference/perp-markets), which lists every id."
    )]
    #[cfg_attr(
        not(feature = "openapi"),
        doc = "",
        doc = " See [`primitives::market::PERP_MARKETS`] for the listed ids."
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub market: PerpMarket,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<6>,
}

impl RequestBody for PlaceLimitOrder {
    const REQUEST_TYPE: RequestType = RequestType::PlaceLimitOrder;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(PlaceLimitOrder);

/// Request body for placing a market order.
///
/// A market order carries no price. The exchange derives an effective limit price from the
/// current mark price plus slippage.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlaceMarketOrder {
    /// Portfolio placing the order.
    pub portfolio_id: PortfolioId,
    /// Order size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub quantity: SignedQuantityOfAtoms,
    /// The id of the perp market.
    #[cfg_attr(
        feature = "openapi",
        doc = "",
        doc = " See the [perp market table](/api-reference/perp-markets), which lists every id."
    )]
    #[cfg_attr(
        not(feature = "openapi"),
        doc = "",
        doc = " See [`primitives::market::PERP_MARKETS`] for the listed ids."
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub market: PerpMarket,
    /// Maximum slippage in deci-basis-points (1 = 0.001%); all bits set means use the exchange
    /// default (1%).
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub max_slippage_deci_bps: SlippageDeciBps,
    /// Flags modifying market order execution (fill-or-kill, reduce-only, self-trade prevention).
    pub flags: MarketOrderFlags,
}

impl_request_body!(PlaceMarketOrder, own_invariant);
impl_client_request_from_portfolio_id!(PlaceMarketOrder);

/// Request body for cancelling an order.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CancelOrder {
    /// Portfolio that owns the order.
    pub portfolio_id: PortfolioId,
    /// Target order's request id (UUIDv7).
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = String, format = "uuid")
    )]
    pub target_request_id: RequestId,
    /// The id of the perp market.
    #[cfg_attr(
        feature = "openapi",
        doc = "",
        doc = " See the [perp market table](/api-reference/perp-markets), which lists every id."
    )]
    #[cfg_attr(
        not(feature = "openapi"),
        doc = "",
        doc = " See [`primitives::market::PERP_MARKETS`] for the listed ids."
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub market: PerpMarket,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<6>,
}
impl_request_body!(CancelOrder, own_invariant);
impl_client_request_from_portfolio_id!(CancelOrder);

/// Request body for mass cancelling a portfolio's open orders.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CancelAll {
    /// Portfolio whose orders are cancelled.
    pub portfolio_id: PortfolioId,
    /// When set, untriggered conditional orders are left in place.
    #[cfg_attr(feature = "openapi", schema(value_type = bool, example = false))]
    pub exclude_conditionals: bool,
    /// When set, only orders in `market` are cancelled.
    #[cfg_attr(feature = "openapi", schema(value_type = bool, example = false))]
    pub single_market: bool,
    /// The id of the perp market to cancel orders in. Ignored if `single_market` is not set.
    #[cfg_attr(
        feature = "openapi",
        doc = "",
        doc = " See the [perp market table](/api-reference/perp-markets), which lists every id."
    )]
    #[cfg_attr(
        not(feature = "openapi"),
        doc = "",
        doc = " See [`primitives::market::PERP_MARKETS`] for the listed ids."
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = u16, example = 1_u16))]
    pub market: PerpMarket,
    /// Side filter: 1 = buys only, 2 = sells only, 3 = both sides.
    #[cfg_attr(feature = "openapi", schema(value_type = u8, example = 3_u8))]
    pub side: SideFilter,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<3>,
}

impl CancelAll {
    /// Builds the body; `market: None` sweeps all markets.
    #[inline]
    pub fn new(
        portfolio_id: PortfolioId,
        market: Option<PerpMarket>,
        side: SideFilter,
        exclude_conditionals: bool,
    ) -> Self {
        Self {
            portfolio_id,
            exclude_conditionals,
            single_market: market.is_some(),
            // Filler when `single_market` is unset; must still name a perp market.
            market: market.unwrap_or(PERP_MARKETS.btc),
            side,
            _pad: Pad::ZERO,
        }
    }

    /// The market the sweep is narrowed to, or `None` for all markets.
    #[inline]
    pub fn market(&self) -> Option<PerpMarket> {
        self.single_market.then_some(self.market)
    }

    /// Whether the sweep covers conditional (untriggered) orders.
    #[inline]
    pub fn include_conditionals(&self) -> bool {
        !self.exclude_conditionals
    }
}

impl RequestBody for CancelAll {
    const REQUEST_TYPE: RequestType = RequestType::CancelAll;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(CancelAll);

/// Request body for arming, refreshing, or disarming a portfolio's dead-man's switch.
///
/// When the switch is armed, the exchange cancels every open order in the portfolio once the
/// deadline passes. Sending the request again before the deadline replaces the previous switch. A
/// `ttl_seconds` with all bits set disarms the switch; any other value above one day (86,400) is
/// rejected. A `ttl_seconds` of zero fires imminently.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ScheduleCancelAll {
    /// Portfolio the switch protects. Each portfolio holds at most one armed switch.
    pub portfolio_id: PortfolioId,
    /// Seconds until the switch fires, measured from when the exchange processes the request.
    /// All bits set disarms an armed switch; other values above one day are rejected.
    // value_type widens the schema to int64: the disarm sentinel overflows OpenAPI's signed int32.
    #[cfg_attr(feature = "openapi", schema(value_type = u64, maximum = 4_294_967_295_u64))]
    pub ttl_seconds: u32,
    /// When set, untriggered conditional orders are left in place.
    #[cfg_attr(feature = "openapi", schema(value_type = bool, example = false))]
    pub exclude_conditionals: bool,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<3>,
}

impl ScheduleCancelAll {
    /// The `ttl_seconds` sentinel that disarms the switch: the deadline that never arrives.
    pub const DISARM_TTL: u32 = u32::MAX;

    /// The longest deadline a single arm may set, in seconds (one day).
    pub const MAX_TTL_SECONDS: u32 = 24 * 60 * 60;

    /// Builds an arm/refresh body; `ttl_seconds` must be within [`Self::MAX_TTL_SECONDS`].
    #[inline]
    pub fn arm(portfolio_id: PortfolioId, ttl_seconds: u32, exclude_conditionals: bool) -> Self {
        assert!(
            ttl_seconds <= Self::MAX_TTL_SECONDS,
            "ttls beyond a day reject; use `disarm` to disarm"
        );
        Self {
            portfolio_id,
            ttl_seconds,
            exclude_conditionals,
            _pad: Pad::ZERO,
        }
    }

    /// Builds a disarm body.
    #[inline]
    pub fn disarm(portfolio_id: PortfolioId) -> Self {
        Self {
            portfolio_id,
            ttl_seconds: Self::DISARM_TTL,
            exclude_conditionals: false,
            _pad: Pad::ZERO,
        }
    }

    /// Whether this body disarms rather than arms.
    #[inline]
    pub fn is_disarm(&self) -> bool {
        self.ttl_seconds == Self::DISARM_TTL
    }

    /// Whether the fired sweep covers conditional (untriggered) orders.
    #[inline]
    pub fn include_conditionals(&self) -> bool {
        !self.exclude_conditionals
    }
}

impl_request_body!(ScheduleCancelAll, ExchangeAck<ScheduledCancelAll>);

impl_client_request_from_portfolio_id!(ScheduleCancelAll);

/// Request body for reducing an order's size.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OrderReduction {
    /// Portfolio that owns the order.
    pub portfolio_id: PortfolioId,
    /// Target order's request id (UUIDv7).
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = String, format = "uuid")
    )]
    pub target_request_id: RequestId,

    /// Quantity to remove, in atoms.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub size_change: QuantityOfAtoms,
    /// The id of the perp market.
    #[cfg_attr(
        feature = "openapi",
        doc = "",
        doc = " See the [perp market table](/api-reference/perp-markets), which lists every id."
    )]
    #[cfg_attr(
        not(feature = "openapi"),
        doc = "",
        doc = " See [`primitives::market::PERP_MARKETS`] for the listed ids."
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub market: PerpMarket,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<6>,
}
impl_request_body!(OrderReduction, own_invariant);
impl_client_request_from_portfolio_id!(OrderReduction);

/// Request body for replacing an order.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OrderReplacement {
    /// Portfolio that owns the order.
    pub portfolio_id: PortfolioId,
    /// Target order's request id (UUIDv7).
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = String, format = "uuid")
    )]
    pub old_request_id: RequestId,
    /// The remaining size you expect the old order to have, in atoms (positive = long/buy,
    /// negative = short/sell). Must be zero under the default place-as-signed size-mismatch
    /// policy.
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub cancel_size: SignedQuantityOfAtoms,
    /// Replacement size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub new_size: SignedQuantityOfAtoms,
    /// Replacement limit price, as a price per atom.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub new_price: PriceOfAtom,
    /// How the order expires and executes. See `OrderReplacementFlags` for more details and the
    /// encoding.
    pub flags: OrderReplacementFlags,
    /// The id of the perp market.
    #[cfg_attr(
        feature = "openapi",
        doc = "",
        doc = " See the [perp market table](/api-reference/perp-markets), which lists every id."
    )]
    #[cfg_attr(
        not(feature = "openapi"),
        doc = "",
        doc = " See [`primitives::market::PERP_MARKETS`] for the listed ids."
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub market: PerpMarket,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<6>,
}

impl RequestBody for OrderReplacement {
    const REQUEST_TYPE: RequestType = RequestType::OrderReplacement;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(OrderReplacement);

const _: () = assert!(size_of::<Request<PlaceLimitOrder>>() == 64);
const _: () = assert!(size_of::<Request<PlaceMarketOrder>>() == 48);
const _: () = assert!(size_of::<Request<OrderReduction>>() == 64);
const _: () = assert!(size_of::<Request<OrderReplacement>>() == 88);
const _: () = assert!(size_of::<Request<CancelOrder>>() == 56);
const _: () = assert!(size_of::<Request<CancelAll>>() == 40);
const _: () = assert!(size_of::<Request<ScheduleCancelAll>>() == 40);

const _: () = assert!(size_of::<Request<PlaceLimitOrder>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<PlaceMarketOrder>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<OrderReduction>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<OrderReplacement>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<CancelOrder>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<CancelAll>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<ScheduleCancelAll>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);

const _: () = assert!(align_of::<Payload<PlaceLimitOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<PlaceMarketOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<OrderReduction>>() <= 8);
const _: () = assert!(align_of::<Payload<OrderReplacement>>() <= 8);
const _: () = assert!(align_of::<Payload<CancelOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<CancelAll>>() <= 8);
const _: () = assert!(align_of::<Payload<ScheduleCancelAll>>() <= 8);

#[cfg(test)]
mod tests {
    use primitives::id::{AccountId, PortfolioIndex, SubaccountIndex};
    use primitives::market::PERP_MARKETS;

    use super::*;

    use std::mem::offset_of;

    fn decode(bytes: &[u8]) -> Option<CancelAll> {
        <CancelAll as Invariant>::from_raw(
            <CancelAll as Invariant>::Raw::try_read_from_bytes(bytes).expect("structurally valid"),
        )
    }

    #[test]
    fn cancel_all_wire_form_rejects_a_usdc_market() {
        let portfolio_id = PortfolioId::new(
            AccountId::new(1),
            SubaccountIndex::new(0),
            PortfolioIndex::new(0),
        );

        // All-markets and single-market sweeps of real markets decode.
        for market in [None, Some(PERP_MARKETS.btc), Some(PERP_MARKETS.eth)] {
            let body = CancelAll::new(portfolio_id, market, SideFilter::Both, false);
            let checked = decode(body.as_bytes()).expect("valid body");
            assert_eq!(checked.market(), market);
        }

        // No perp market has id 0, so it is rejected even as the ignored filler of an all-markets
        // sweep.
        for single_market in [false, true] {
            let body = CancelAll::new(
                portfolio_id,
                Some(PERP_MARKETS.btc),
                SideFilter::Both,
                false,
            );
            let mut bytes = body.as_bytes().to_vec();
            bytes[offset_of!(CancelAll, single_market)] = u8::from(single_market);
            let market = offset_of!(CancelAll, market);
            bytes[market..market + 2].copy_from_slice(&0u16.to_le_bytes());
            assert!(decode(&bytes).is_none(), "single_market = {single_market}");
        }
    }
}
