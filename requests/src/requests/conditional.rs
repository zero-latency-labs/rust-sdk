use primitives::{
    common::OrderSide,
    id::{AccountId, PortfolioId, RequestId},
    invariant::{IdentityInvariant, Invariant, Pad, Wire},
    market::PerpMarket,
    nonzero::{NonZeroPrice, NonZeroSignedQuantity},
    price_and_positions::{PriceOfAtom, SignedQuantityOfAtoms},
    slippage::{DEFAULT_MARKET_ORDER_SLIPPAGE_DECI_BPS, SlippageDeciBps},
};
use strum::EnumIter;
use wincode::{SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};
#[cfg(feature = "decimal")]
use {
    primitives::decimal::{bps_to_ratio, deci_bps_to_ratio},
    rust_decimal::Decimal,
};

use super::flags::{ConditionalValidity, TriggeredExpiry};
use super::framing::{
    ClientRequest, Payload, RequestBody, RequestType, impl_client_request_from_portfolio_id,
    impl_request_body,
};
use crate::responses::ExchangeAck;

/// Trailing-stop retracement threshold in basis points (1 bp = 0.01%).
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, SchemaRead, SchemaWrite)] // wincode stuff
#[repr(transparent)]
pub struct TrailingPercentBps(pub u16);

impl TrailingPercentBps {
    /// The trailing offset this percentage represents at `watermark`, i.e. `watermark * bps /
    /// 10_000`. Saturates to [`PriceOfAtom::MAX`] on overflow.
    #[inline]
    pub fn offset(self, watermark: PriceOfAtom) -> PriceOfAtom {
        watermark.scale_bps(self.0)
    }

    /// The retracement as the fraction the API reports: 200 bps is `0.0200`.
    #[cfg(feature = "decimal")]
    pub fn to_ratio(self) -> Decimal {
        bps_to_ratio(self.0)
    }
}

/// Signed relative price offset for a trailing conditional's triggered limit order, in
/// deci-basis-points (1 deci-bps = 0.001%). Applied to the mark price when the trigger fires.
///
/// A positive offset lands on the aggressive side (a buy's limit above the mark, a sell's
/// below): the triggered order crosses the spread but caps how far through the book it may
/// fill. A negative offset lands on the passive side, resting at better-than-mark at the
/// cost of fill risk. Zero places the limit at the fire-time mark itself.
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, SchemaRead, SchemaWrite)] // wincode stuff
#[repr(transparent)]
pub struct LimitOffsetDeciBps(pub i16);

impl LimitOffsetDeciBps {
    /// Wire sentinel: `i16::MIN` means "use the default offset"
    /// ([`DEFAULT_MARKET_ORDER_SLIPPAGE_DECI_BPS`]).
    pub const USE_DEFAULT: Self = Self(i16::MIN);

    /// Whether a wire value is acceptable at placement: the sentinel, or a magnitude of at most the
    /// market slippage cap.
    #[inline]
    pub fn is_valid_under(self, cap: SlippageDeciBps) -> bool {
        self == Self::USE_DEFAULT || self.0.unsigned_abs() <= cap.0
    }

    /// The offset to apply at fire time, with the sentinel resolved to the default.
    #[inline]
    pub fn resolve(self) -> i16 {
        if self == Self::USE_DEFAULT {
            DEFAULT_MARKET_ORDER_SLIPPAGE_DECI_BPS as i16
        } else {
            self.0
        }
    }

    /// The explicitly-requested offset, with the sentinel mapped to `None`.
    #[inline]
    pub fn explicit(self) -> Option<Self> {
        (self != Self::USE_DEFAULT).then_some(self)
    }

    /// The offset as the signed fraction the API reports: -1000 deci-bps is `-0.01000`. The
    /// sentinel is not a value; resolve or [`Self::explicit`] it first.
    #[cfg(feature = "decimal")]
    pub fn to_ratio(self) -> Decimal {
        deci_bps_to_ratio(self.0)
    }

    /// The limit price a triggered `RelativeLimit` conditional submits: the fire-time mark offset
    /// by this offset (sentinel resolved), positive toward the aggressive side (a buy's limit
    /// above the mark, a sell's below), negative toward the passive side and snapped onto the
    /// tick grid (down for buys, up for sells).
    ///
    /// Never zero, the price is floored at one tick.
    pub fn limit_price(
        self,
        tick: NonZeroPrice,
        mark: PriceOfAtom,
        side: OrderSide,
    ) -> NonZeroPrice {
        let offset = self.resolve();
        // `apply_slippage` moves a Buy above the mark and a Sell below it (the aggressive
        // direction for `side`). A negative offset moves the same magnitude the other way.
        let toward = if offset >= 0 { side } else { side.opposite() };
        mark.apply_slippage(offset.unsigned_abs(), toward)
            .round_to_tick(tick, side)
    }
}

#[repr(u8)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)] // wincode stuff
#[derive(EnumIter)] // strum stuff
pub enum TriggerDirection {
    Above = 0,
    Below = 1,
}

/// Request body for placing a stop or take-profit limit conditional order.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlaceConditionalLimitOrder {
    /// Portfolio placing the order.
    pub portfolio_id: PortfolioId,
    /// Mark price at which the trigger fires, as a price per atom.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub trigger_price: PriceOfAtom,
    /// Limit price of the resulting order, as a price per atom.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub limit_price: PriceOfAtom,
    /// Order size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub quantity: SignedQuantityOfAtoms,
    /// How long the trigger stays armed: GTC, TTL (**milliseconds** from placement), or GTT
    /// (Unix **seconds**).
    pub valid_until: ConditionalValidity,
    /// Expiry on the resulting limit order: IOC, FOK, GTC, TTL (**milliseconds** from the
    /// trigger firing), or GTT (Unix **seconds**).
    pub triggered_expiry_flag: TriggeredExpiry,
    /// Trigger direction: `0` = Above, `1` = Below.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub trigger_direction: TriggerDirection,
    /// Whether the resulting order is reduce-only.
    pub reduce_only: bool,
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
    pub _pad: Pad<4>,
}

impl RequestBody for PlaceConditionalLimitOrder {
    const REQUEST_TYPE: RequestType = RequestType::PlaceConditionalLimitOrder;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(PlaceConditionalLimitOrder);

/// Request body for placing a stop or take-profit market conditional order.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlaceConditionalMarketOrder {
    /// Portfolio placing the order.
    pub portfolio_id: PortfolioId,
    /// Mark price at which the trigger fires, as a price per atom.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub trigger_price: PriceOfAtom,
    /// Order size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub quantity: SignedQuantityOfAtoms,
    /// How long the trigger stays armed: GTC, TTL (**milliseconds** from placement), or GTT
    /// (Unix **seconds**).
    pub valid_until: ConditionalValidity,
    /// Trigger direction: `0` = Above, `1` = Below.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub trigger_direction: TriggerDirection,
    /// Whether the resulting order is reduce-only.
    pub reduce_only: bool,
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
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<2>,
}

impl RequestBody for PlaceConditionalMarketOrder {
    const REQUEST_TYPE: RequestType = RequestType::PlaceConditionalMarketOrder;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(PlaceConditionalMarketOrder);

/// Request body for placing a trailing-stop (fixed delta) market conditional order.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlaceConditionalTrailingDeltaMarketOrder {
    /// Portfolio placing the order.
    pub portfolio_id: PortfolioId,
    /// Fixed distance from the peak or trough price at which the trigger fires, as a price per
    /// atom.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub trailing_delta: PriceOfAtom,
    /// Order size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub quantity: SignedQuantityOfAtoms,
    /// How long the trigger stays armed: GTC, TTL (**milliseconds** from placement), or GTT
    /// (Unix **seconds**).
    pub valid_until: ConditionalValidity,
    /// Trigger direction: `0` = Above (buy trailing stop), `1` = Below (sell trailing stop).
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub trigger_direction: TriggerDirection,
    /// Whether the resulting order is reduce-only.
    pub reduce_only: bool,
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
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<2>,
}

impl RequestBody for PlaceConditionalTrailingDeltaMarketOrder {
    const REQUEST_TYPE: RequestType = RequestType::PlaceConditionalTrailingDeltaMarketOrder;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(PlaceConditionalTrailingDeltaMarketOrder);

/// Request body for placing a trailing-stop (fixed delta) limit conditional order.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlaceConditionalTrailingDeltaLimitOrder {
    /// Portfolio placing the order.
    pub portfolio_id: PortfolioId,
    /// Fixed distance from the peak or trough price at which the trigger fires, as a price per
    /// atom.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub trailing_delta: PriceOfAtom,
    /// Order size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub quantity: SignedQuantityOfAtoms,
    /// How long the trigger stays armed: GTC, TTL (**milliseconds** from placement), or GTT
    /// (Unix **seconds**).
    pub valid_until: ConditionalValidity,
    /// Expiry on the resulting limit order: IOC, FOK, GTC, TTL (**milliseconds** from the
    /// trigger firing), or GTT (Unix **seconds**).
    pub triggered_expiry_flag: TriggeredExpiry,
    /// Trigger direction: `0` = Above (buy trailing stop), `1` = Below (sell trailing stop).
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub trigger_direction: TriggerDirection,
    /// Whether the resulting order is reduce-only.
    pub reduce_only: bool,
    /// Where to put the resulting order's limit price relative to the mark price at the moment the
    /// trigger fires, as a signed offset in deci-basis-points (1 = 0.001%). A buy's limit is
    /// `mark × (1 + offset)` and a sell's is `mark × (1 − offset)`, where `offset` is this value
    /// divided by 100,000. The most negative value means use the exchange default (1%).
    #[cfg_attr(feature = "openapi", schema(value_type = i16))]
    pub limit_offset_deci_bps: LimitOffsetDeciBps,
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
    pub _pad: Pad<2>,
}

impl RequestBody for PlaceConditionalTrailingDeltaLimitOrder {
    const REQUEST_TYPE: RequestType = RequestType::PlaceConditionalTrailingDeltaLimitOrder;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(PlaceConditionalTrailingDeltaLimitOrder);

/// Request body for placing a trailing-stop (percent) market conditional order.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlaceConditionalTrailingPercentMarketOrder {
    /// Portfolio placing the order.
    pub portfolio_id: PortfolioId,
    /// Order size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub quantity: SignedQuantityOfAtoms,
    /// How long the trigger stays armed: GTC, TTL (**milliseconds** from placement), or GTT
    /// (Unix **seconds**).
    pub valid_until: ConditionalValidity,
    /// Trigger direction: `0` = Above (buy trailing stop), `1` = Below (sell trailing stop).
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub trigger_direction: TriggerDirection,
    /// Whether the resulting order is reduce-only.
    pub reduce_only: bool,
    /// How far the mark price must move back from its peak or trough to fire the trigger, in
    /// basis points (e.g. 200 = 2.00%). Must be below 100%.
    #[cfg_attr(feature = "openapi", schema(value_type = u16, minimum = 1, maximum = 9_999))]
    pub trailing_percent: TrailingPercentBps,
    /// Maximum slippage in deci-basis-points (1 = 0.001%); all bits set means use the exchange
    /// default (1%).
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub max_slippage_deci_bps: SlippageDeciBps,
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
}
impl RequestBody for PlaceConditionalTrailingPercentMarketOrder {
    const REQUEST_TYPE: RequestType = RequestType::PlaceConditionalTrailingPercentMarketOrder;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(PlaceConditionalTrailingPercentMarketOrder);

/// Request body for placing a trailing-stop (percent) limit conditional order.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlaceConditionalTrailingPercentLimitOrder {
    /// Portfolio placing the order.
    pub portfolio_id: PortfolioId,
    /// Order size in atoms (positive = long/buy, negative = short/sell).
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub quantity: SignedQuantityOfAtoms,
    /// How long the trigger stays armed: GTC, TTL (**milliseconds** from placement), or GTT
    /// (Unix **seconds**).
    pub valid_until: ConditionalValidity,
    /// Expiry on the resulting limit order: IOC, FOK, GTC, TTL (**milliseconds** from the
    /// trigger firing), or GTT (Unix **seconds**).
    pub triggered_expiry_flag: TriggeredExpiry,
    /// Trigger direction: `0` = Above (buy trailing stop), `1` = Below (sell trailing stop).
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub trigger_direction: TriggerDirection,
    /// Whether the resulting order is reduce-only.
    pub reduce_only: bool,
    /// How far the mark price must move back from its peak or trough to fire the trigger, in
    /// basis points (e.g. 200 = 2.00%). Must be below 100%.
    #[cfg_attr(feature = "openapi", schema(value_type = u16, minimum = 1, maximum = 9_999))]
    pub trailing_percent: TrailingPercentBps,
    /// Where to put the resulting order's limit price relative to the mark price at the moment the
    /// trigger fires, as a signed offset in deci-basis-points (1 = 0.001%). A buy's limit is
    /// `mark × (1 + offset)` and a sell's is `mark × (1 − offset)`, where `offset` is this value
    /// divided by 100,000. The most negative value means use the exchange default (1%).
    #[cfg_attr(feature = "openapi", schema(value_type = i16))]
    pub limit_offset_deci_bps: LimitOffsetDeciBps,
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
}

impl RequestBody for PlaceConditionalTrailingPercentLimitOrder {
    const REQUEST_TYPE: RequestType = RequestType::PlaceConditionalTrailingPercentLimitOrder;
    type Ack = ExchangeAck;
}

impl_client_request_from_portfolio_id!(PlaceConditionalTrailingPercentLimitOrder);

/// Request body for cancelling a conditional order by its order id.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CancelConditionalOrder {
    /// Portfolio that owns the conditional order.
    pub portfolio_id: PortfolioId,
    /// Target conditional order's id (UUIDv7).
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = String, format = "uuid")
    )]
    pub target_order_id: RequestId,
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
impl_request_body!(CancelConditionalOrder, own_invariant);
impl_client_request_from_portfolio_id!(CancelConditionalOrder);

/// The order a conditional placement asks for, as signed. A zero limit price is rejected when the
/// order is admitted as a [`ConditionalOrderKind`].
#[derive(Clone, Debug)]
pub enum OrderKind {
    Market {
        max_slippage_deci_bps: SlippageDeciBps,
    },
    /// Fixed-trigger limit: the limit price is absolute, set at placement.
    Limit {
        limit_price: PriceOfAtom,
        triggered_expiry_flag: TriggeredExpiry,
    },
    /// Trailing-trigger limit: the limit price is derived from the mark price when the
    /// trigger fires, offset by `limit_offset_deci_bps` (positive = aggressive side, negative =
    /// passive side).
    RelativeLimit {
        limit_offset_deci_bps: LimitOffsetDeciBps,
        triggered_expiry_flag: TriggeredExpiry,
    },
}

/// What a conditional placement's trigger compares the mark against.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)] // wincode stuff
pub enum ConditionalTriggerKind {
    Price {
        trigger_price: PriceOfAtom,
    },
    TrailingDelta {
        trailing_delta: PriceOfAtom,
    },
    TrailingPercent {
        trailing_percent: TrailingPercentBps,
    },
}

/// The order an admitted conditional places when it triggers: an [`OrderKind`] whose limit price
/// is nonzero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)] // wincode stuff
pub enum ConditionalOrderKind {
    Market {
        /// Slippage cap on the triggered market order.
        ///
        /// The sentinel (`u16::MAX`) stands for the exchange's default cap.
        max_slippage_deci_bps: SlippageDeciBps,
    },
    /// Fixed-trigger limit: the limit price is absolute, set at placement.
    Limit {
        limit_price: NonZeroPrice,
        expires_after: TriggeredExpiry,
    },
    /// Trailing-trigger limit: the limit price is derived from the mark price when the
    /// trigger fires, offset by `limit_offset_deci_bps` toward the aggressive side.
    RelativeLimit {
        limit_offset_deci_bps: LimitOffsetDeciBps,
        expires_after: TriggeredExpiry,
    },
}

/// A conditional order's execution parameters, without its trigger condition: the order it places
/// when it triggers. The size, and a limit kind's price, can never be zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)] // wincode stuff
pub struct StoredConditionalOrder {
    pub portfolio_id: PortfolioId,
    pub market: PerpMarket,
    pub quantity: NonZeroSignedQuantity,
    pub reduce_only: bool,
    pub kind: ConditionalOrderKind,
}

impl IdentityInvariant for LimitOffsetDeciBps {}
impl IdentityInvariant for TrailingPercentBps {}
impl IdentityInvariant for TriggerDirection {}

const _: () = assert!(align_of::<Payload<PlaceConditionalLimitOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<PlaceConditionalMarketOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<PlaceConditionalTrailingDeltaMarketOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<PlaceConditionalTrailingDeltaLimitOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<PlaceConditionalTrailingPercentMarketOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<PlaceConditionalTrailingPercentLimitOrder>>() <= 8);
const _: () = assert!(align_of::<Payload<CancelConditionalOrder>>() <= 8);

#[cfg(test)]
mod tests {

    use primitives::id::{PortfolioIndex, SubaccountIndex};
    use primitives::market::MarketGrid;
    use primitives::price_and_positions::ONE_DOLLAR_IN_ATOM_PRICE_SCALE as ONE_DOLLAR;

    use crate::requests::framing::encode_with_tampered_price;

    use super::*;
    use primitives::market::PERP_MARKETS;

    #[test]
    fn extract_request_rejects_out_of_range_conditional_prices() {
        // Both price fields are checked: tamper each in turn.
        for marker in [30_003u64, 40_004] {
            let body = PlaceConditionalLimitOrder {
                portfolio_id: PortfolioId::new(
                    AccountId::new(1),
                    SubaccountIndex::new(0),
                    PortfolioIndex::new(0),
                ),
                trigger_price: PriceOfAtom::new_const(30_003),
                limit_price: PriceOfAtom::new_const(40_004),
                quantity: SignedQuantityOfAtoms::new(1_000),
                valid_until: ConditionalValidity::GTC,
                triggered_expiry_flag: TriggeredExpiry::GTC,
                trigger_direction: TriggerDirection::Above,
                reduce_only: false,
                market: PERP_MARKETS.btc,
                _pad: Pad::ZERO,
            };
            let tampered = encode_with_tampered_price(body, marker);
            assert!(
                matches!(
                    Payload::<PlaceConditionalLimitOrder>::extract_request(&tampered),
                    Err("Invalid request field values"),
                ),
                "tampering {marker} must be rejected",
            );
        }
    }

    #[test]
    fn conditional_order_wire_sizes() {
        assert_eq!(size_of::<PlaceConditionalLimitOrder>(), 64);
        assert_eq!(size_of::<PlaceConditionalMarketOrder>(), 48);
        assert_eq!(size_of::<PlaceConditionalTrailingDeltaMarketOrder>(), 48);
        assert_eq!(size_of::<PlaceConditionalTrailingDeltaLimitOrder>(), 56);
        assert_eq!(size_of::<PlaceConditionalTrailingPercentMarketOrder>(), 40);
        assert_eq!(size_of::<PlaceConditionalTrailingPercentLimitOrder>(), 48);
        assert_eq!(size_of::<CancelConditionalOrder>(), 40);
    }

    #[test]
    fn a_relative_limit_rounds_toward_the_passive_side() {
        let market = PERP_MARKETS.btc;
        let tick_size = MarketGrid::genesis(market).tick_size;
        let tick = tick_size.get().to_u64();

        // Tick-aligned results pass through exactly: 2% off $50 is $51 / $49.
        let mark = PriceOfAtom::new(50 * ONE_DOLLAR).unwrap();
        assert_eq!(
            LimitOffsetDeciBps(2_000)
                .limit_price(tick_size, mark, OrderSide::Buy)
                .get(),
            PriceOfAtom::new(51 * ONE_DOLLAR).unwrap()
        );
        assert_eq!(
            LimitOffsetDeciBps(2_000)
                .limit_price(tick_size, mark, OrderSide::Sell)
                .get(),
            PriceOfAtom::new(49 * ONE_DOLLAR).unwrap()
        );

        // A zero offset places the limit at the mark itself.
        assert_eq!(
            LimitOffsetDeciBps(0)
                .limit_price(tick_size, mark, OrderSide::Buy)
                .get(),
            mark
        );
        assert_eq!(
            LimitOffsetDeciBps(0)
                .limit_price(tick_size, mark, OrderSide::Sell)
                .get(),
            mark
        );

        // A negative offset lands on the passive side: a buy below the mark, a sell above.
        assert_eq!(
            LimitOffsetDeciBps(-2_000)
                .limit_price(tick_size, mark, OrderSide::Buy)
                .get(),
            PriceOfAtom::new(49 * ONE_DOLLAR).unwrap()
        );
        assert_eq!(
            LimitOffsetDeciBps(-2_000)
                .limit_price(tick_size, mark, OrderSide::Sell)
                .get(),
            PriceOfAtom::new(51 * ONE_DOLLAR).unwrap()
        );

        // Off-grid results snap toward the passive side: down for buys, up for sells, so the
        // cap never exceeds the requested offset.
        let awkward_mark = PriceOfAtom::new(10 * tick + 7).unwrap();
        // Buy: (10 tick + 7) * 1.05 = 10.5 tick + 7.35, truncated then floored to 10 ticks.
        assert_eq!(
            LimitOffsetDeciBps(5_000)
                .limit_price(tick_size, awkward_mark, OrderSide::Buy)
                .get(),
            PriceOfAtom::new(10 * tick).unwrap()
        );
        // Sell: (10 tick + 7) * 0.95 = 9.5 tick + 6.65, truncated then ceiled to 10 ticks.
        assert_eq!(
            LimitOffsetDeciBps(5_000)
                .limit_price(tick_size, awkward_mark, OrderSide::Sell)
                .get(),
            PriceOfAtom::new(10 * tick).unwrap()
        );
        // The same snapping under negative offsets: a buy still floors, a sell still ceils.
        assert_eq!(
            LimitOffsetDeciBps(-5_000)
                .limit_price(tick_size, awkward_mark, OrderSide::Buy)
                .get(),
            PriceOfAtom::new(9 * tick).unwrap()
        );
        assert_eq!(
            LimitOffsetDeciBps(-5_000)
                .limit_price(tick_size, awkward_mark, OrderSide::Sell)
                .get(),
            PriceOfAtom::new(11 * tick).unwrap()
        );
        // A deeply passive buy against a minimum-value mark floors at one tick rather than
        // rounding to a zero price, as does a deeply aggressive sell.
        assert_eq!(
            LimitOffsetDeciBps(-5_000).limit_price(tick_size, tick_size.get(), OrderSide::Buy),
            tick_size
        );
        assert_eq!(
            LimitOffsetDeciBps(5_000).limit_price(tick_size, tick_size.get(), OrderSide::Sell),
            tick_size
        );
    }
}
