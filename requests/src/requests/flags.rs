use std::mem::offset_of;

use primitives::{
    invariant::{IdentityInvariant, Invariant, Pad},
    time::{ConditionalOrderExpiryFlag, Duration, OrderExpiryFlag, TimeStamp},
};
use serde::{Deserialize, Serialize};
use strum::{EnumIter, FromRepr};
use wincode::{SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

pub use primitives::time::TimeInForce;

/// Self-trade-prevention (STP) strategy: how a taker order behaves when it would match against
/// a resting order belonging to the same account.
#[repr(u8)]
#[derive(FromRepr)] // strum stuff
#[derive(Serialize, Deserialize)] // serde stuff
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable,
)]
pub enum Stp {
    /// The smaller of the two orders is cancelled and the larger is decremented by the smaller's
    /// size. The default when no strategy is specified.
    #[default]
    Decrement = 0,

    /// The incoming (taker) order is cancelled. Trades made before reaching the self-match stand.
    CancelTaker = 1,

    /// The resting (maker) order is cancelled off the book; the taker continues matching.
    CancelMaker = 2,

    /// Both orders are cancelled. Trades made before reaching the self-match stand.
    CancelBoth = 3,
}

/// The packed time-in-force and flag bits of [`OrderFlags`]: a 16-bit little-endian mask.
///
/// Bit layout, from least significant:
///
/// | bits              | field                 | valid values                             |
/// |-------------------|-----------------------|------------------------------------------|
/// | 0-2               | time-in-force         | [`TimeInForce`] discriminants (`0`-`4`)  |
/// | 4-5               | self-trade-prevention | [`Stp`] discriminants (`0`-`3`)          |
/// | 8                 | post-only             | `0` = clear, `1` = set                   |
/// | 10                | reduce-only           | `0` = clear, `1` = set                   |
/// | 3, 6, 7, 9, 11-15 | reserved              | `0`                                      |
///
/// Every field has the next bit reserved so it can grow without moving its neighbours. Unassigned
/// encodings are rejected at the parse boundary in [`OrderFlags`]'s [`Invariant::from_raw`].
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
pub struct OrderFlagsBitMask(u16);

impl OrderFlagsBitMask {
    /// Mask of the four bits holding the time-in-force.
    const TIF_MASK: u16 = 0x000F;
    /// Shift of the four bits holding the self-trade-prevention strategy.
    const STP_SHIFT: u16 = 4;
    /// Mask of the four bits holding the self-trade-prevention strategy.
    const STP_MASK: u16 = 0x00F0;
    /// Shift of the two bits holding the post-only flag.
    const POST_ONLY_SHIFT: u16 = 8;
    /// Mask of the two bits holding the post-only flag.
    const POST_ONLY_MASK: u16 = 0x0300;
    /// Shift of the two bits holding the reduce-only flag.
    const REDUCE_ONLY_SHIFT: u16 = 10;
    /// Mask of the two bits holding the reduce-only flag.
    const REDUCE_ONLY_MASK: u16 = 0x0C00;
    /// Mask of the reserved bits; they must be zero.
    const RESERVED_MASK: u16 =
        !(Self::TIF_MASK | Self::STP_MASK | Self::POST_ONLY_MASK | Self::REDUCE_ONLY_MASK);
    /// A set boolean flag is `1` in its two-bit field; `2`/`3` are reserved.
    const FLAG_SET: u16 = 1;

    /// A mask carrying `tif`, the default [`Stp::Decrement`], and no boolean flags.
    const fn new(tif: TimeInForce) -> Self {
        Self(tif as u16)
    }

    /// Decode a raw halfword together with its `time` field, additionally checking the
    /// cross-field invariant: untimed policies must zero the time field, timed ones must set
    /// it.
    fn from_bits_with_time(bits: u16, time: u32) -> Option<Self> {
        Self::from_bits(bits).and_then(|mask| (mask.tif().is_timed() == (time > 0)).then_some(mask))
    }

    /// Decode a raw halfword, checking every field: a known time-in-force and STP
    /// discriminant, boolean flags stored as `0`/`1`, and clear reserved bits.
    const fn from_bits(bits: u16) -> Option<Self> {
        let tif_valid = TimeInForce::from_repr((bits & Self::TIF_MASK) as u8).is_some();
        let stp_valid =
            Stp::from_repr(((bits & Self::STP_MASK) >> Self::STP_SHIFT) as u8).is_some();
        let po_valid = (bits & Self::POST_ONLY_MASK) >> Self::POST_ONLY_SHIFT <= Self::FLAG_SET;
        let ro_valid = (bits & Self::REDUCE_ONLY_MASK) >> Self::REDUCE_ONLY_SHIFT <= Self::FLAG_SET;
        let reserved_clear = bits & Self::RESERVED_MASK == 0;
        if tif_valid && stp_valid && po_valid && ro_valid && reserved_clear {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// The time-in-force in bits 0-3.
    const fn tif(self) -> TimeInForce {
        // Unknown discriminants are unconstructable via this type's methods.
        TimeInForce::from_repr((self.0 & Self::TIF_MASK) as u8).unwrap()
    }

    /// The self-trade-prevention strategy in bits 4-7.
    const fn stp(self) -> Stp {
        // Unknown discriminants are unconstructable via this type's methods.
        Stp::from_repr(((self.0 & Self::STP_MASK) >> Self::STP_SHIFT) as u8).unwrap()
    }

    /// Whether the post-only flag in bits 8-9 is set.
    const fn post_only(self) -> bool {
        (self.0 & Self::POST_ONLY_MASK) >> Self::POST_ONLY_SHIFT == Self::FLAG_SET
    }

    /// Whether the reduce-only flag in bits 10-11 is set.
    const fn reduce_only(self) -> bool {
        (self.0 & Self::REDUCE_ONLY_MASK) >> Self::REDUCE_ONLY_SHIFT == Self::FLAG_SET
    }

    /// Returns a copy with the post-only flag set to `post_only`.
    const fn set_po(self, post_only: bool) -> Self {
        Self((self.0 & !Self::POST_ONLY_MASK) | ((post_only as u16) << Self::POST_ONLY_SHIFT))
    }

    /// Returns a copy with the reduce-only flag set to `reduce_only`.
    const fn set_ro(self, reduce_only: bool) -> Self {
        Self((self.0 & !Self::REDUCE_ONLY_MASK) | ((reduce_only as u16) << Self::REDUCE_ONLY_SHIFT))
    }

    /// Returns a copy with the given self-trade-prevention strategy.
    const fn set_stp(self, stp: Stp) -> Self {
        Self((self.0 & !Self::STP_MASK) | ((stp as u16) << Self::STP_SHIFT))
    }
}

/// An order's expiry and execution settings: a time value, and a packed mask holding the
/// time-in-force, self-trade prevention, post-only and reduce-only.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OrderFlags {
    /// Time value (32-bit unsigned), interpreted per the time-in-force. For TTL the
    /// order's lifetime in **milliseconds** (at most ~49.7 days); for GTT the expiry as
    /// Unix **seconds**. Must be zero for IOC/FOK/GTC and nonzero for TTL/GTT.
    #[cfg_attr(feature = "openapi", schema(value_type = i64, minimum = 0, maximum = 4_294_967_295_i64))]
    time: u32,

    /// Packed time-in-force and flags (16-bit unsigned). Bits from least
    /// significant: bits 0-3 = time-in-force (`0` = good-till-cancelled (GTC), `1` =
    /// good-till-time (GTT), `2` = time-to-live (TTL), `3` = immediate-or-cancel (IOC), `4` =
    /// fill-or-kill (FOK)); bits 4-7 = self-trade-prevention (`0` = Decrement,
    /// `1` = CancelTaker, `2` = CancelMaker, `3` = CancelBoth); bits 8-9 = post-only (`0` or
    /// `1`; the order only adds liquidity and is rejected if it would cross); bits 10-11 =
    /// reduce-only (`0` or `1`; the order only reduces an existing position); bits 12-15 are
    /// reserved. Reserved bits and unassigned encodings must be zero.
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    mask: OrderFlagsBitMask,

    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    _pad: Pad<2>,
}

/// The wire form of [`OrderFlags`]: layout-identical, decodable from untrusted bytes.
///
/// Converted to [`OrderFlags`] via [`Invariant::from_raw`].
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Clone, Copy, Debug)]
pub struct RawOrderFlags {
    time: u32,
    mask: u16,
    pad: Pad<2>,
}

impl OrderFlags {
    /// Good-till-cancelled.
    pub const GTC: Self = Self::untimed(TimeInForce::Gtc);

    /// Immediate-or-cancel.
    pub const IOC: Self = Self::untimed(TimeInForce::Ioc);

    /// Fill-or-kill.
    pub const FOK: Self = Self::untimed(TimeInForce::Fok);

    /// Post-only (rests as a maker; rejected if it would cross).
    pub const PO: Self = Self::GTC.set_po(true);

    /// Reduce-only.
    pub const RO: Self = Self::GTC.set_ro(true);

    const fn untimed(tif: TimeInForce) -> Self {
        Self {
            time: 0,
            mask: OrderFlagsBitMask::new(tif),
            _pad: Pad::ZERO,
        }
    }

    /// Encode a time value into the 32-bit `time` field. Shared with the conditional wire
    /// types, which carry the same encoding.
    ///
    /// # Panics
    ///
    /// If `value` does not fit in 32 bits.
    const fn time_u32(value: u64) -> u32 {
        assert!(
            value <= u32::MAX as u64,
            "time value exceeds the 32-bit field"
        );
        value as u32
    }

    /// Assemble flags from a time-in-force and an already-encoded time field, with no boolean
    /// flags set. For engine-synthesized orders (triggered conditional legs).
    pub(crate) const fn from_tif_and_time(tif: TimeInForce, time: u32) -> Self {
        Self {
            time,
            mask: OrderFlagsBitMask::new(tif),
            _pad: Pad::ZERO,
        }
    }

    /// Good-till-time: rests until `time`, rounded up to the wire's whole-**second**
    /// granularity.
    ///
    /// # Panics
    ///
    /// If `time` is zero, or past the year 2106 (the 32-bit field's capacity in epoch
    /// seconds).
    pub fn gtt(time: TimeStamp) -> Self {
        let seconds = time.as_seconds_ceil();
        assert!(seconds != 0, "GTT expiry must be nonzero");
        Self {
            time: Self::time_u32(seconds),
            ..Self::untimed(TimeInForce::Gtt)
        }
    }

    /// Time-to-live: rests for `ttl` rounded up to the wire's whole-**millisecond** granularity.
    ///
    /// # Panics
    ///
    /// If `ttl` is zero, or exceeds the 32-bit field's ~49.7-day capacity in milliseconds
    /// (use GTT or GTC instead).
    pub const fn ttl(ttl: Duration) -> Self {
        let millis = ttl.as_nanos().div_ceil(1_000_000);
        assert!(millis != 0, "TTL must be nonzero");
        Self {
            time: Self::time_u32(millis),
            ..Self::untimed(TimeInForce::Ttl)
        }
    }

    /// Returns a copy with the post-only flag set to `post_only`.
    #[inline(always)]
    pub const fn set_po(mut self, post_only: bool) -> Self {
        self.mask = self.mask.set_po(post_only);
        self
    }

    /// Returns a copy with the reduce-only flag set to `reduce_only`.
    #[inline(always)]
    pub const fn set_ro(mut self, reduce_only: bool) -> Self {
        self.mask = self.mask.set_ro(reduce_only);
        self
    }

    /// Returns a copy with the given self-trade-prevention strategy.
    #[inline(always)]
    pub const fn set_stp(mut self, stp: Stp) -> Self {
        self.mask = self.mask.set_stp(stp);
        self
    }

    /// The order's time-in-force.
    #[inline(always)]
    pub const fn tif(&self) -> TimeInForce {
        self.mask.tif()
    }

    /// The raw wire pair: the time-in-force and its `time` field, whose units the tif
    /// determines (TTL **milliseconds** or GTT **epoch seconds**; zero for IOC/FOK/GTC).
    #[inline(always)]
    pub const fn to_parts(&self) -> (TimeInForce, u32) {
        (self.mask.tif(), self.time)
    }

    /// The order's lifetime in milliseconds, if its time-in-force is TTL.
    #[inline(always)]
    pub const fn ttl_millis(&self) -> Option<u64> {
        match self.mask.tif() {
            TimeInForce::Ttl => Some(self.time as u64),
            _ => None,
        }
    }

    /// The order's expiry as Unix seconds, if its time-in-force is GTT.
    #[inline(always)]
    pub const fn gtt_seconds(&self) -> Option<u64> {
        match self.mask.tif() {
            TimeInForce::Gtt => Some(self.time as u64),
            _ => None,
        }
    }

    /// Resolve the wire time-in-force into the absolute expiry the engine tracks.
    ///
    /// `reference` anchors TTL orders: the engine time stamped on the committed placement, so
    /// every consumer resolving the same event lands on the same deadline. IOC/FOK/GTC map to
    /// their [`OrderExpiryFlag`] sentinels and GTT converts independently of `reference`.
    pub fn resolved_expiry(&self, reference: TimeStamp) -> OrderExpiryFlag {
        match self.mask.tif() {
            TimeInForce::Ioc => OrderExpiryFlag::IOC,
            TimeInForce::Fok => OrderExpiryFlag::FOK,
            TimeInForce::Gtc => OrderExpiryFlag::GTC,
            TimeInForce::Ttl => {
                OrderExpiryFlag::gtt(reference + Duration::from_millis(self.time as u64))
            }
            TimeInForce::Gtt => OrderExpiryFlag::gtt(TimeStamp::from_seconds(self.time as u64)),
        }
    }

    /// Returns true if Post-Only flag is set.
    #[inline(always)]
    pub const fn post_only(&self) -> bool {
        self.mask.post_only()
    }

    /// Returns true if Reduce-Only flag is set.
    #[inline(always)]
    pub const fn reduce_only(&self) -> bool {
        self.mask.reduce_only()
    }

    /// The order's self-trade-prevention strategy.
    #[inline(always)]
    pub const fn stp(&self) -> Stp {
        self.mask.stp()
    }
}

// The `Invariant` contract requires layout identity between `OrderFlags` and `RawOrderFlags`.
// `OrderFlagsBitMask` is `repr(transparent)` over the raw form's `u16`.
const _: () = {
    assert!(size_of::<OrderFlags>() == size_of::<RawOrderFlags>());
    assert!(align_of::<OrderFlags>() == align_of::<RawOrderFlags>());
    assert!(size_of::<OrderFlagsBitMask>() == size_of::<u16>());
    assert!(offset_of!(OrderFlags, mask) == offset_of!(RawOrderFlags, mask));
    assert!(offset_of!(OrderFlags, time) == offset_of!(RawOrderFlags, time));
    assert!(offset_of!(OrderFlags, _pad) == offset_of!(RawOrderFlags, pad));
};

// SAFETY: layout identity is asserted above, and `from_raw` returns `Some` only when every
// byte of the raw form already spells a valid `OrderFlags` value, unchanged.
unsafe impl Invariant for OrderFlags {
    type Raw = RawOrderFlags;

    fn from_raw(raw: RawOrderFlags) -> Option<Self> {
        Some(Self {
            time: raw.time,
            mask: OrderFlagsBitMask::from_bits_with_time(raw.mask, raw.time)?,
            _pad: Pad::ZERO,
        })
    }
}

/// What an [`OrderReplacement`](super::OrderReplacement) does when the old order's actual
/// remaining size differs from the signed `cancel_size`.
///
/// Note that [`PlaceAsSigned`](Self::PlaceAsSigned) never reads the field and requires it zeroed.
#[repr(u8)]
#[derive(EnumIter, FromRepr)] // strum stuff
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum SizeMismatchPolicy {
    /// Place the new order exactly as signed after cancelling the old order. The new order is
    /// still placed even if the old order is already gone. `cancel_size` must be zero.
    #[default]
    PlaceAsSigned = 0,
    /// Shrink the new order by the shortfall (`cancel_size` minus the actual remaining).
    /// - Rejected without placing when the shortfall consumes the whole new order.
    /// - Placed as signed when actual remaining exceeds `cancel_size`.
    /// - If the old order gone entirely, treat this as a shortfall of `cancel_size`.
    /// - A new order on the opposite side to the old is placed as signed.
    ReduceByShortfall = 1,
    /// If there is a mismatch, do not place the new order. Consult the `RejectPolicy`
    /// to decide whether to cancel the old order.
    Strict = 2,
}

/// What happens to an [`OrderReplacement`](super::OrderReplacement)'s old order when the new
/// order is rejected.
#[repr(u8)]
#[derive(EnumIter, FromRepr)] // strum stuff
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum RejectPolicy {
    /// The old order is cancelled regardless.
    #[default]
    CancelAnyway = 0,
    /// The old order survives on the book, keeping its queue priority.
    ///
    /// Only covers rejections decided *before* the replacement reaches the book. Once matching
    /// starts the old order is gone and book-phase outcomes are not reversed.
    KeepOldOrder = 1,
}

impl RejectPolicy {
    /// Whether a rejected new order leaves the old order on the book.
    pub const fn keep_old(self) -> bool {
        match self {
            RejectPolicy::CancelAnyway => false,
            RejectPolicy::KeepOldOrder => true,
        }
    }
}

/// The packed replacement-policy bits of [`OrderReplacementFlags`]: a 16-bit little-endian
/// mask.
///
/// Bit layout, from least significant:
///
/// | bits       | field            | valid values                                   |
/// |------------|------------------|------------------------------------------------|
/// | 0-1        | on-size-mismatch | [`SizeMismatchPolicy`] discriminants (`0`-`2`) |
/// | 4          | on-reject        | [`RejectPolicy`] discriminants (`0`-`1`)       |
/// | 2-3, 5-15  | reserved         | `0`                                            |
///
/// Every field has its neighbouring bits reserved so it can grow without moving the other
/// fields. Unassigned encodings are rejected at the
/// parse boundary in [`OrderReplacementFlags`]'s [`Invariant::from_raw`].
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
pub struct OrderReplacementFlagsBitMask(u16);

impl OrderReplacementFlagsBitMask {
    /// Mask of the bits holding the size-mismatch policy.
    const ON_SIZE_MISMATCH_MASK: u16 = 0x000F;
    /// Shift of the bits holding the reject policy.
    const ON_REJECT_SHIFT: u16 = 4;
    /// Mask of the bits holding the reject policy.
    const ON_REJECT_MASK: u16 = 0x0030;
    /// Mask of the reserved bits; they must be zero.
    const RESERVED_MASK: u16 = !(Self::ON_SIZE_MISMATCH_MASK | Self::ON_REJECT_MASK);

    /// The default policies: [`SizeMismatchPolicy::PlaceAsSigned`] +
    /// [`RejectPolicy::CancelAnyway`].
    const DEFAULT: Self = Self(0);

    /// Decode a raw halfword, checking every field: known policy discriminants and clear
    /// reserved bits.
    const fn from_bits(bits: u16) -> Option<Self> {
        let mismatch_valid =
            SizeMismatchPolicy::from_repr((bits & Self::ON_SIZE_MISMATCH_MASK) as u8).is_some();
        let reject_valid =
            RejectPolicy::from_repr(((bits & Self::ON_REJECT_MASK) >> Self::ON_REJECT_SHIFT) as u8)
                .is_some();
        let reserved_clear = bits & Self::RESERVED_MASK == 0;
        if mismatch_valid && reject_valid && reserved_clear {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// The size-mismatch policy in bits 0-3.
    const fn on_size_mismatch(self) -> SizeMismatchPolicy {
        // Unknown discriminants are unconstructable via this type's methods.
        SizeMismatchPolicy::from_repr((self.0 & Self::ON_SIZE_MISMATCH_MASK) as u8).unwrap()
    }

    /// The reject policy in bits 4-5.
    const fn on_reject(self) -> RejectPolicy {
        // Unknown discriminants are unconstructable via this type's methods.
        RejectPolicy::from_repr(((self.0 & Self::ON_REJECT_MASK) >> Self::ON_REJECT_SHIFT) as u8)
            .unwrap()
    }

    /// Returns a copy with the given size-mismatch policy.
    const fn set_on_size_mismatch(self, policy: SizeMismatchPolicy) -> Self {
        Self((self.0 & !Self::ON_SIZE_MISMATCH_MASK) | policy as u16)
    }

    /// Returns a copy with the given reject policy.
    const fn set_on_reject(self, policy: RejectPolicy) -> Self {
        Self((self.0 & !Self::ON_REJECT_MASK) | ((policy as u16) << Self::ON_REJECT_SHIFT))
    }
}

/// The flags for the new order of an order replacement, plus the replacement's policies.
///
/// The first six bytes use the same layout as limit order flags: the time value and flags all
/// apply to the replacement's **new order**. The last two bytes hold the policies for the
/// replacement **operation** itself.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OrderReplacementFlags {
    /// Time value (32-bit unsigned), interpreted per the new order's time-in-force.
    /// For TTL the order's lifetime in **milliseconds** (at most ~49.7 days); for GTT the
    /// expiry as Unix **seconds**. Must be zero for IOC/FOK/GTC and nonzero
    /// for TTL/GTT.
    #[cfg_attr(feature = "openapi", schema(value_type = i64, minimum = 0, maximum = 4_294_967_295_i64))]
    time: u32,

    /// Packed time-in-force and flags of the new order (16-bit unsigned). Bits from
    /// least significant: bits 0-3 = time-in-force (`0` =
    /// good-till-cancelled (GTC), `1` = good-till-time (GTT), `2` = time-to-live (TTL), `3` =
    /// immediate-or-cancel (IOC), `4` = fill-or-kill (FOK)); bits 4-7 = self-trade-prevention
    /// (`0` = Decrement, `1` = CancelTaker, `2` = CancelMaker, `3` = CancelBoth); bits 8-9 =
    /// post-only (`0` or `1`); bits 10-11 = reduce-only (`0` or `1`); bits 12-15 are
    /// reserved. Reserved bits and unassigned encodings must be zero.
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    order_mask: OrderFlagsBitMask,

    /// Packed replacement policies (16-bit unsigned). Bits from least
    /// significant: bits 0-3 = size-mismatch policy (`0` = place-as-signed (`cancel_size` must
    /// be zero), `1` = reduce-by-shortfall, `2` = strict (on a mismatch the new order is
    /// rejected and not placed); the latter two require a nonzero `cancel_size`); bits 4-5 =
    /// reject policy (`0` = always cancel the old order, `1` = keep the old order if the new
    /// one is rejected before reaching the book); bits 6-15 are reserved. Reserved bits and
    /// unassigned encodings must be zero.
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    replacement_mask: OrderReplacementFlagsBitMask,
}

impl OrderReplacementFlags {
    /// Assemble replacement flags from the new order's flags and the two replacement policies.
    pub const fn new(
        flags: OrderFlags,
        on_size_mismatch: SizeMismatchPolicy,
        on_reject: RejectPolicy,
    ) -> Self {
        Self {
            time: flags.time,
            order_mask: flags.mask,
            replacement_mask: OrderReplacementFlagsBitMask::DEFAULT
                .set_on_size_mismatch(on_size_mismatch)
                .set_on_reject(on_reject),
        }
    }

    /// The flags of the replacement's new order: everything but the policy bits.
    pub const fn order_flags(&self) -> OrderFlags {
        OrderFlags {
            time: self.time,
            mask: self.order_mask,
            _pad: Pad::ZERO,
        }
    }

    /// What the replacement does when the old order's remaining size differs from the signed
    /// `cancel_size`.
    pub const fn on_size_mismatch(&self) -> SizeMismatchPolicy {
        self.replacement_mask.on_size_mismatch()
    }

    /// What happens to the old order when the new order is rejected.
    pub const fn on_reject(&self) -> RejectPolicy {
        self.replacement_mask.on_reject()
    }
}

impl From<OrderFlags> for OrderReplacementFlags {
    /// Lifts new-order flags into replacement flags carrying the default policies.
    fn from(flags: OrderFlags) -> Self {
        Self::new(
            flags,
            SizeMismatchPolicy::PlaceAsSigned,
            RejectPolicy::CancelAnyway,
        )
    }
}

/// The wire form of [`OrderReplacementFlags`]: layout-identical, decodable from untrusted
/// bytes.
///
/// Converted to [`OrderReplacementFlags`] via [`Invariant::from_raw`].
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Clone, Copy, Debug)]
pub struct RawOrderReplacementFlags {
    time: u32,
    order_mask: u16,
    replacement_mask: u16,
}

// The `Invariant` contract requires layout identity between `OrderReplacementFlags` and
// `RawOrderReplacementFlags`; the first six bytes must also coincide with `OrderFlags` so
// `order_flags`/`From<OrderFlags>` are byte-preserving.
const _: () = {
    assert!(size_of::<OrderReplacementFlags>() == size_of::<RawOrderReplacementFlags>());
    assert!(size_of::<OrderReplacementFlags>() == size_of::<OrderFlags>());
    assert!(align_of::<OrderReplacementFlags>() == align_of::<RawOrderReplacementFlags>());
    assert!(offset_of!(OrderReplacementFlags, time) == offset_of!(RawOrderReplacementFlags, time));
    assert!(
        offset_of!(OrderReplacementFlags, order_mask)
            == offset_of!(RawOrderReplacementFlags, order_mask)
    );
    assert!(
        offset_of!(OrderReplacementFlags, replacement_mask)
            == offset_of!(RawOrderReplacementFlags, replacement_mask)
    );
    assert!(offset_of!(OrderReplacementFlags, time) == offset_of!(OrderFlags, time));
    assert!(offset_of!(OrderReplacementFlags, order_mask) == offset_of!(OrderFlags, mask));
    assert!(offset_of!(OrderReplacementFlags, replacement_mask) == offset_of!(OrderFlags, _pad));
};

// SAFETY: layout identity is asserted above, and `from_raw` returns `Some` only when every
// byte of the raw form already spells a valid `OrderReplacementFlags` value, unchanged.
unsafe impl Invariant for OrderReplacementFlags {
    type Raw = RawOrderReplacementFlags;

    fn from_raw(raw: RawOrderReplacementFlags) -> Option<Self> {
        Some(Self {
            time: raw.time,
            order_mask: OrderFlagsBitMask::from_bits_with_time(raw.order_mask, raw.time)?,
            replacement_mask: OrderReplacementFlagsBitMask::from_bits(raw.replacement_mask)?,
        })
    }
}

/// How long a conditional order's trigger stays armed.
///
/// Uses the same time-in-force code and 32-bit time value as limit order flags, but only GTC,
/// GTT, and TTL are allowed. IOC and FOK make no sense for a trigger deadline and are rejected.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ConditionalValidity {
    /// Time value (32-bit unsigned), interpreted per the time-in-force. For TTL how
    /// long the trigger stays armed in **milliseconds** (at most ~49.7 days); for GTT the
    /// deadline as Unix **seconds**. Must be zero for GTC and nonzero for
    /// TTL/GTT.
    #[cfg_attr(feature = "openapi", schema(value_type = i64, minimum = 0, maximum = 4_294_967_295_i64))]
    time: u32,

    /// Time-in-force: `0` = good-till-cancelled (GTC), `1` = good-till-time (GTT),
    /// `2` = time-to-live (TTL). IOC/FOK are not valid here.
    #[cfg_attr(feature = "openapi", schema(value_type = u8, maximum = 2))]
    tif: TimeInForce,

    // Trailing pad: the struct's size must be a multiple of `time`'s 4-byte alignment.
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    _pad: Pad<3>,
}

/// The wire form of [`ConditionalValidity`]: layout-identical, decodable from untrusted bytes.
/// Nonzero padding already fails the zerocopy decode ([`Pad`]'s only inhabitant is all-zero).
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Clone, Copy, Debug)]
pub struct RawConditionalValidity {
    time: u32,
    tif: TimeInForce,
    pad: Pad<3>,
}

impl ConditionalValidity {
    /// Good-till-cancelled: the trigger stays armed until cancelled.
    pub const GTC: Self = Self {
        time: 0,
        tif: TimeInForce::Gtc,
        _pad: Pad::ZERO,
    };

    /// Good-till-time: armed until `time`, rounded up to the wire's whole-**second**
    /// granularity.
    ///
    /// # Panics
    ///
    /// If `time` is zero, or past the year 2106 (the 32-bit field's capacity in epoch
    /// seconds).
    pub fn gtt(time: TimeStamp) -> Self {
        let seconds = time.as_seconds_ceil();
        assert!(seconds != 0, "GTT validity must be nonzero");
        Self {
            time: OrderFlags::time_u32(seconds),
            tif: TimeInForce::Gtt,
            _pad: Pad::ZERO,
        }
    }

    /// Time-to-live: armed for `ttl` (rounded up to whole milliseconds) from when the engine
    /// processes the placement.
    ///
    /// # Panics
    ///
    /// If `ttl` is zero, or exceeds the 32-bit field's ~49.7-day capacity in milliseconds
    /// (use GTT or GTC instead).
    pub const fn ttl(ttl: Duration) -> Self {
        let millis = ttl.as_nanos().div_ceil(1_000_000);
        assert!(millis != 0, "TTL must be nonzero");
        Self {
            time: OrderFlags::time_u32(millis),
            tif: TimeInForce::Ttl,
            _pad: Pad::ZERO,
        }
    }

    /// The trigger deadline's time-in-force.
    #[inline(always)]
    pub const fn tif(&self) -> TimeInForce {
        self.tif
    }

    /// Resolve into the absolute deadline the order expires at. `reference` anchors TTL: the
    /// engine time of the committed placement.
    pub fn resolved(&self, reference: TimeStamp) -> ConditionalOrderExpiryFlag {
        match self.tif {
            TimeInForce::Gtc => ConditionalOrderExpiryFlag::GTC,
            TimeInForce::Ttl => {
                ConditionalOrderExpiryFlag::gtt(reference + Duration::from_millis(self.time as u64))
            }
            TimeInForce::Gtt => {
                ConditionalOrderExpiryFlag::gtt(TimeStamp::from_seconds(self.time as u64))
            }
            // Excluded by `from_raw` and unconstructable via this type's methods.
            TimeInForce::Ioc | TimeInForce::Fok => {
                unreachable!("IOC/FOK are not valid trigger validities")
            }
        }
    }
}

// The `Invariant` contract requires layout identity between the pair.
const _: () = {
    assert!(size_of::<ConditionalValidity>() == size_of::<RawConditionalValidity>());
    assert!(align_of::<ConditionalValidity>() == align_of::<RawConditionalValidity>());
    assert!(offset_of!(ConditionalValidity, tif) == offset_of!(RawConditionalValidity, tif));
    assert!(offset_of!(ConditionalValidity, time) == offset_of!(RawConditionalValidity, time));
    assert!(offset_of!(ConditionalValidity, _pad) == offset_of!(RawConditionalValidity, pad));
};

// SAFETY: layout identity is asserted above, and `from_raw` returns `Some` only when every
// byte of the raw form already spells a valid `ConditionalValidity` value, unchanged.
unsafe impl Invariant for ConditionalValidity {
    type Raw = RawConditionalValidity;

    fn from_raw(raw: RawConditionalValidity) -> Option<Self> {
        let tif = raw.tif;
        // A trigger deadline always rests: the immediate policies are invalid.
        if !tif.can_rest() {
            return None;
        }
        // GTC must zero the time field; TTL/GTT must set it. Every 32-bit value is in range:
        // the largest GTT (year 2106) converts to nanoseconds well inside a `TimeStamp`.
        if tif.is_timed() == (raw.time == 0) {
            return None;
        }
        Some(Self {
            time: raw.time,
            tif,
            _pad: Pad::ZERO,
        })
    }
}

/// The expiry of the limit order that a conditional order places once triggered.
///
/// Uses the same time-in-force code and 32-bit time value as limit order flags. A TTL is counted
/// from when the **trigger** fires, so the order lives for `time` milliseconds once it is placed.
//
// Because a TTL leg is anchored at trigger time, the stored conditional keeps this wire form
// rather than a resolved deadline.
#[repr(C)]
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, SchemaWrite, SchemaRead,
)] // wincode stuff
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TriggeredExpiry {
    /// Time value (32-bit unsigned), interpreted per the time-in-force. For TTL the
    /// triggered order's lifetime in **milliseconds** from the trigger (at most ~49.7 days);
    /// for GTT its expiry as Unix **seconds**. Must be zero for IOC/FOK/GTC
    /// and nonzero for TTL/GTT.
    #[cfg_attr(feature = "openapi", schema(value_type = i64, minimum = 0, maximum = 4_294_967_295_i64))]
    time: u32,

    /// Time-in-force: `0` = good-till-cancelled (GTC), `1` = good-till-time (GTT),
    /// `2` = time-to-live (TTL), `3` = immediate-or-cancel (IOC), `4` = fill-or-kill (FOK).
    #[cfg_attr(feature = "openapi", schema(value_type = u8, maximum = 4))]
    tif: TimeInForce,

    // Trailing pad: the struct's size must be a multiple of `time`'s 4-byte alignment.
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    _pad: Pad<3>,
}

/// The wire form of [`TriggeredExpiry`]: layout-identical, decodable from untrusted bytes.
/// Nonzero padding already fails the zerocopy decode ([`Pad`]'s only inhabitant is all-zero).
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Clone, Copy, Debug)]
pub struct RawTriggeredExpiry {
    time: u32,
    tif: TimeInForce,
    pad: Pad<3>,
}

impl TriggeredExpiry {
    const fn untimed(tif: TimeInForce) -> Self {
        Self {
            time: 0,
            tif,
            _pad: Pad::ZERO,
        }
    }

    /// Immediate-or-cancel.
    pub const IOC: Self = Self::untimed(TimeInForce::Ioc);

    /// Fill-or-kill. Accepted on the wire but rejected at conditional placement: a FOK leg
    /// firing into a moved book would silently vanish.
    pub const FOK: Self = Self::untimed(TimeInForce::Fok);

    /// Good-till-cancelled.
    pub const GTC: Self = Self::untimed(TimeInForce::Gtc);

    /// Good-till-time: the triggered order rests until `time`, rounded up to the wire's
    /// whole-**second** granularity.
    ///
    /// # Panics
    ///
    /// If `time` is zero, or past the year 2106 (the 32-bit field's capacity in epoch
    /// seconds).
    pub fn gtt(time: TimeStamp) -> Self {
        let seconds = time.as_seconds_ceil();
        assert!(seconds != 0, "GTT expiry must be nonzero");
        Self {
            time: OrderFlags::time_u32(seconds),
            ..Self::untimed(TimeInForce::Gtt)
        }
    }

    /// Time-to-live: the triggered order rests for `ttl` (rounded up to whole milliseconds)
    /// from the moment the trigger fires.
    ///
    /// # Panics
    ///
    /// If `ttl` is zero, or exceeds the 32-bit field's ~49.7-day capacity in milliseconds
    /// (use GTT or GTC instead).
    pub const fn ttl(ttl: Duration) -> Self {
        let millis = ttl.as_nanos().div_ceil(1_000_000);
        assert!(millis != 0, "TTL must be nonzero");
        Self {
            time: OrderFlags::time_u32(millis),
            ..Self::untimed(TimeInForce::Ttl)
        }
    }

    /// The leg expiry's time-in-force.
    #[inline(always)]
    pub const fn tif(&self) -> TimeInForce {
        self.tif
    }

    /// The triggered order's lifetime in milliseconds, if its time-in-force is TTL.
    #[inline(always)]
    pub const fn ttl_millis(&self) -> Option<u64> {
        match self.tif {
            TimeInForce::Ttl => Some(self.time as u64),
            _ => None,
        }
    }

    /// The triggered order's expiry as Unix seconds, if its time-in-force is
    /// GTT.
    #[inline(always)]
    pub const fn gtt_seconds(&self) -> Option<u64> {
        match self.tif {
            TimeInForce::Gtt => Some(self.time as u64),
            _ => None,
        }
    }

    /// The wire [`OrderFlags`] the engine synthesizes when the trigger fires: the same
    /// time-in-force and time value, no boolean flags set.
    pub const fn to_order_flags(&self) -> OrderFlags {
        OrderFlags::from_tif_and_time(self.tif, self.time)
    }
}

// The `Invariant` contract requires layout identity between the pair.
const _: () = {
    assert!(size_of::<TriggeredExpiry>() == size_of::<RawTriggeredExpiry>());
    assert!(align_of::<TriggeredExpiry>() == align_of::<RawTriggeredExpiry>());
    assert!(offset_of!(TriggeredExpiry, tif) == offset_of!(RawTriggeredExpiry, tif));
    assert!(offset_of!(TriggeredExpiry, time) == offset_of!(RawTriggeredExpiry, time));
    assert!(offset_of!(TriggeredExpiry, _pad) == offset_of!(RawTriggeredExpiry, pad));
};

// SAFETY: layout identity is asserted above, and `from_raw` returns `Some` only when every
// byte of the raw form already spells a valid `TriggeredExpiry` value, unchanged.
unsafe impl Invariant for TriggeredExpiry {
    type Raw = RawTriggeredExpiry;

    fn from_raw(raw: RawTriggeredExpiry) -> Option<Self> {
        let tif = raw.tif;
        // Untimed policies must zero the time field; timed ones must set it. Every 32-bit
        // value is in range: the largest GTT (year 2106) converts to nanoseconds well inside
        // a `TimeStamp`.
        if tif.is_timed() == (raw.time == 0) {
            return None;
        }
        Some(Self {
            time: raw.time,
            tif,
            _pad: Pad::ZERO,
        })
    }
}

/// Flags for market orders. Unlike limit order flags, there is no post-only flag, since market
/// orders always take liquidity.
#[repr(C)]
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable,
)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MarketOrderFlags {
    /// Fill-or-kill: when set, the order must fill in full immediately or be cancelled.
    pub fill_or_kill: bool,

    /// Reduce-only: when set, the order only reduces an existing position.
    pub reduce_only: bool,

    /// Self-trade-prevention: 0 = Decrement, 1 = CancelTaker, 2 = CancelMaker, 3 = CancelBoth.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub stp: Stp,

    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    _pad: Pad<1>,
}

impl IdentityInvariant for MarketOrderFlags {}

impl MarketOrderFlags {
    pub const NO_FLAGS: Self = Self {
        fill_or_kill: false,
        reduce_only: false,
        stp: Stp::Decrement,
        _pad: Pad::ZERO,
    };

    pub const RO: Self = Self {
        fill_or_kill: false,
        reduce_only: true,
        stp: Stp::Decrement,
        _pad: Pad::ZERO,
    };

    pub const FOK: Self = Self {
        fill_or_kill: true,
        reduce_only: false,
        stp: Stp::Decrement,
        _pad: Pad::ZERO,
    };

    /// Returns true if Fill-Or-Kill flag is set.
    #[inline(always)]
    pub fn is_fill_or_kill(&self) -> bool {
        self.fill_or_kill
    }

    /// Returns true if Reduce-Only flag is set.
    #[inline(always)]
    pub fn is_reduce_only(&self) -> bool {
        self.reduce_only
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_flags_builder_and_consts() {
        // Builder composes and reads back through the typed accessors.
        let flags = OrderFlags::IOC
            .set_po(true)
            .set_ro(true)
            .set_stp(Stp::CancelMaker);
        assert!(flags.post_only());
        assert!(flags.reduce_only());
        assert_eq!(flags.tif(), TimeInForce::Ioc);
        assert_eq!(flags.stp(), Stp::CancelMaker);

        // Convenience consts carry the expected time-in-force / flags.
        assert_eq!(OrderFlags::GTC.tif(), TimeInForce::Gtc);
        assert_eq!(OrderFlags::IOC.tif(), TimeInForce::Ioc);
        assert_eq!(OrderFlags::FOK.tif(), TimeInForce::Fok);
        assert!(OrderFlags::PO.post_only());
        assert!(OrderFlags::RO.reduce_only());
        assert_eq!(OrderFlags::GTC.stp(), Stp::Decrement);
    }

    #[test]
    fn order_flags_time_round_trips() {
        // GTT stores whole seconds and resolves independently of the reference time.
        let time = TimeStamp::from_seconds(1_700_000_000);
        let gtt = OrderFlags::gtt(time);
        assert_eq!(gtt.tif(), TimeInForce::Gtt);
        assert_eq!(gtt.gtt_seconds(), Some(1_700_000_000));
        assert_eq!(gtt.ttl_millis(), None);
        assert_eq!(
            gtt.resolved_expiry(TimeStamp::from_nanos(5)),
            OrderExpiryFlag::gtt(time)
        );
        // A sub-second timestamp rounds up, never expiring the order early.
        assert_eq!(
            OrderFlags::gtt(TimeStamp::from_nanos(time.as_nanos() + 1)).gtt_seconds(),
            Some(1_700_000_001)
        );

        // TTL resolves relative to the reference time.
        let ttl = OrderFlags::ttl(Duration::from_millis(250));
        assert_eq!(ttl.tif(), TimeInForce::Ttl);
        assert_eq!(ttl.ttl_millis(), Some(250));
        assert_eq!(ttl.gtt_seconds(), None);
        assert_eq!(
            ttl.resolved_expiry(time),
            OrderExpiryFlag::gtt(time + Duration::from_millis(250))
        );

        // The sentinels resolve to their `OrderExpiryFlag` counterparts.
        let reference = TimeStamp::from_seconds(1);
        assert_eq!(
            OrderFlags::IOC.resolved_expiry(reference),
            OrderExpiryFlag::IOC
        );
        assert_eq!(
            OrderFlags::FOK.resolved_expiry(reference),
            OrderExpiryFlag::FOK
        );
        assert_eq!(
            OrderFlags::GTC.resolved_expiry(reference),
            OrderExpiryFlag::GTC
        );
    }

    #[test]
    fn order_flags_wire_validation() {
        let raw = |mask: u16, time: u32| RawOrderFlags {
            time,
            mask,
            pad: Pad::ZERO,
        };
        let mask = |tif: TimeInForce, stp: u16, po: u16, ro: u16| {
            tif as u16 | (stp << 4) | (po << 8) | (ro << 10)
        };

        // Every valid STP/post-only/reduce-only combination decodes, and each field lands on
        // the right accessor.
        for stp in 0..=0b11 {
            for po in 0..=1 {
                for ro in 0..=1 {
                    let flags = OrderFlags::from_raw(raw(mask(TimeInForce::Gtc, stp, po, ro), 0))
                        .unwrap_or_else(|| {
                            panic!("mask (stp {stp}, po {po}, ro {ro}) should decode")
                        });
                    assert_eq!(flags.stp() as u16, stp);
                    assert_eq!(flags.post_only(), po == 1);
                    assert_eq!(flags.reduce_only(), ro == 1);
                }
            }
        }

        // The wire mask matches the builders bit-for-bit.
        assert_eq!(
            OrderFlags::from_raw(raw(mask(TimeInForce::Gtc, 0b10, 1, 1), 0)).unwrap(),
            OrderFlags::GTC
                .set_stp(Stp::CancelMaker)
                .set_po(true)
                .set_ro(true),
        );

        // Unknown time-in-force / STP discriminants, boolean flags outside `0`/`1`, and
        // nonzero reserved bits are rejected at the parse boundary. (Nonzero padding cannot
        // even be spelled: the raw form's pad is `Pad<2>`, which zerocopy only decodes from
        // zero bytes.)
        assert!(OrderFlags::from_raw(raw(TimeInForce::Fok as u16 + 1, 0)).is_none());
        assert!(OrderFlags::from_raw(raw(0b1111, 0)).is_none());
        assert!(OrderFlags::from_raw(raw(mask(TimeInForce::Gtc, 0b100, 0, 0), 0)).is_none());
        assert!(OrderFlags::from_raw(raw(mask(TimeInForce::Gtc, 0, 0b10, 0), 0)).is_none());
        assert!(OrderFlags::from_raw(raw(mask(TimeInForce::Gtc, 0, 0, 0b10), 0)).is_none());
        assert!(OrderFlags::from_raw(raw(1 << 12, 0)).is_none());
        assert!(OrderFlags::from_raw(raw(1 << 15, 0)).is_none());

        // Untimed policies must zero the time field; timed ones must set it. The field's full
        // 32-bit range is otherwise valid: the largest GTT (year 2106) still fits a
        // `TimeStamp` in nanoseconds.
        assert!(OrderFlags::from_raw(raw(TimeInForce::Gtc as u16, 1)).is_none());
        assert!(OrderFlags::from_raw(raw(TimeInForce::Ttl as u16, 0)).is_none());
        assert!(OrderFlags::from_raw(raw(TimeInForce::Gtt as u16, 0)).is_none());
        assert!(OrderFlags::from_raw(raw(TimeInForce::Ttl as u16, 1)).is_some());
        let max = OrderFlags::from_raw(raw(TimeInForce::Gtt as u16, u32::MAX)).unwrap();
        assert_eq!(
            max.resolved_expiry(TimeStamp::from_seconds(1)),
            OrderExpiryFlag::gtt(TimeStamp::from_seconds(u32::MAX as u64))
        );
    }

    #[test]
    fn order_replacement_flags_wire_validation() {
        let raw = |order_mask: u16, replacement_mask: u16, time: u32| RawOrderReplacementFlags {
            time,
            order_mask,
            replacement_mask,
        };

        // Every valid policy combination decodes onto the right accessor.
        for mismatch in 0..=2u16 {
            for reject in 0..=1u16 {
                let flags = OrderReplacementFlags::from_raw(raw(
                    TimeInForce::Gtc as u16,
                    mismatch | (reject << 4),
                    0,
                ))
                .unwrap_or_else(|| panic!("policies ({mismatch}, {reject}) should decode"));
                assert_eq!(flags.on_size_mismatch() as u16, mismatch);
                assert_eq!(flags.on_reject() as u16, reject);
            }
        }

        // The wire halfword matches the builders bit-for-bit, and the `From` lift preserves
        // the order-flag bytes with default policies.
        let lifted = OrderReplacementFlags::from(OrderFlags::GTC.set_po(true));
        assert_eq!(lifted.on_size_mismatch(), SizeMismatchPolicy::PlaceAsSigned);
        assert_eq!(lifted.on_reject(), RejectPolicy::CancelAnyway);
        assert_eq!(lifted.order_flags(), OrderFlags::GTC.set_po(true));
        assert_eq!(
            OrderReplacementFlags::from_raw(raw(TimeInForce::Gtc as u16, 0b1_0010, 0)).unwrap(),
            OrderReplacementFlags::new(
                OrderFlags::GTC,
                SizeMismatchPolicy::Strict,
                RejectPolicy::KeepOldOrder,
            ),
        );

        // Unknown policy discriminants and nonzero reserved bits are rejected, and the
        // order-flag halfword keeps its own validation, including the timed cross-check.
        assert!(OrderReplacementFlags::from_raw(raw(TimeInForce::Gtc as u16, 0b0011, 0)).is_none());
        assert!(
            OrderReplacementFlags::from_raw(raw(TimeInForce::Gtc as u16, 0b10_0000, 0)).is_none()
        );
        // The reject policy stops at bit 5; bit 6 is reserved, not part of the field.
        assert!(
            OrderReplacementFlags::from_raw(raw(TimeInForce::Gtc as u16, 0b100_0000, 0)).is_none()
        );
        assert!(OrderReplacementFlags::from_raw(raw(TimeInForce::Gtc as u16, 1 << 8, 0)).is_none());
        assert!(
            OrderReplacementFlags::from_raw(raw(TimeInForce::Gtc as u16, 1 << 15, 0)).is_none()
        );
        assert!(OrderReplacementFlags::from_raw(raw(0b1111, 0, 0)).is_none());
        assert!(OrderReplacementFlags::from_raw(raw(TimeInForce::Ttl as u16, 0, 0)).is_none());
        assert!(OrderReplacementFlags::from_raw(raw(TimeInForce::Gtc as u16, 0, 1)).is_none());
    }
}
