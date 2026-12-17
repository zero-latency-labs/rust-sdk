use anyhow::{Result, anyhow};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt::{Debug, Display, Formatter};
use std::mem;
use std::mem::MaybeUninit;
use std::num::NonZeroU16;
use std::str::FromStr;
use strum::{AsRefStr, Display, EnumCount, EnumIter, EnumString, FromRepr};
use wincode::config::Config;
use wincode::error::ReadError;
use wincode::io::Reader;
use wincode::{ReadResult, SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::asset::{ASSETS, Asset};
use crate::invariant::Invariant;
use crate::named_map_impls;
use crate::nonzero::{NonZeroPrice, NonZeroQuantity};
use crate::price_and_positions::{
    CENTI_CENTS_PER_DOLLAR, PriceOfAtom, QuantityOfAtoms, UnsignedCentiCents,
};
#[cfg(any(test, feature = "test_utils"))]
use crate::price_and_positions::{Notional, SignedQuantityOfAtoms};

// ─── Core types ─────────────────────────────────────────────────────────────

/// A dense map from [`PerpMarket`] to `T`, with a named field per real perp market.
///
/// `#[repr(C)]` with all fields sharing one type guarantees a layout
/// identical to `[T; PERP_MARKET_COUNT]`.
///
/// Fields are named for the market, not its base asset. A name with a single asset (e.g.
/// `PERP_MARKETS.btc`) is that asset's perp quoted in USDC (`BTC-USDC`); a market quoted in
/// another asset names both, e.g. `PERP_MARKETS.btc_eth` would be the `BTC-ETH` perp.
#[derive(SchemaRead, SchemaWrite, Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct PerpMarketMap<T> {
    pub eth: T,
    pub btc: T,
    pub sol: T,
    pub xrp: T,
    pub uni: T,
    pub aave: T,
    pub hype: T,
    pub zec: T,
    pub pump: T,
    pub lit: T,
    pub ena: T,
    pub doge: T,
    pub near: T,
    pub link: T,
    pub tao: T,
    pub sui: T,
    pub bnb: T,
    pub xpl: T,
    pub wld: T,
    pub crv: T,
    pub ada: T,
    pub ondo: T,
    pub avax: T,
    pub arb: T,
}

/// The total number of perp markets.
pub const PERP_MARKET_COUNT: usize = mem::size_of::<PerpMarketMap<u8>>();

/// A perpetual futures market: a base asset priced in a quote asset.
///
/// `#[repr(transparent)]` newtype over `NonZeroU16` with the invariant that
/// `1 <= id <= PERP_MARKET_COUNT`, so `Option<PerpMarket>` is two bytes. There is no public
/// constructor; obtain values from [`PERP_MARKETS`] (e.g. `PERP_MARKETS.btc`) or
/// [`PerpMarket::from_id`].
///
/// The id is the market's [`Market::id`], in [`PerpMarketMap`] field order from 1. It is its own id
/// space, independent of [`Asset`] ids; an asset may have any number of perp markets, including
/// none. See [`BASE_ASSET`] and [`QUOTE_ASSET`] for the ties between them.
// Every way in checks the id range, which is what makes `PerpMarketMap`'s unchecked indexing
// sound: `SchemaRead` (wincode) and `Deserialize` (serde) are hand-written, and there is no
// zerocopy decode impl (`TryFromBytes`) as the range cannot be enforced there; wire structs
// decode it through `Invariant` instead.
#[derive(IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(SchemaWrite)] // wincode stuff
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)] // Required to ensure the layout matches its raw form (`u16`).
pub struct PerpMarket {
    id: NonZeroU16,
}

/// Every [`PerpMarket`] value, in declaration order.
pub const PERP_MARKETS: PerpMarketMap<PerpMarket> = {
    let mut markets = [PerpMarket {
        id: NonZeroU16::MIN,
    }; PERP_MARKET_COUNT];
    let mut i = 0;
    while i < PERP_MARKET_COUNT {
        markets[i].id = NonZeroU16::new(i as u16 + 1).unwrap();
        i += 1;
    }
    // SAFETY: PerpMarketMap<PerpMarket> is repr(C) with PERP_MARKET_COUNT fields of type
    // PerpMarket, the same layout as [PerpMarket; PERP_MARKET_COUNT].
    unsafe { mem::transmute(markets) }
};

named_map_impls!(PerpMarketMap, PerpMarket, PERP_MARKETS, PERP_MARKET_COUNT);

// Id 0 is the niche: an absent market costs nothing.
const _: () = assert!(mem::size_of::<Option<PerpMarket>>() == mem::size_of::<u16>());

// ─── Per-market data ────────────────────────────────────────────────────────

/// Canonical symbol for each perp market.
pub const PERP_MARKET_NAMES: PerpMarketMap<&'static str> = PerpMarketMap {
    eth: "ETH-PERP",
    btc: "BTC-PERP",
    sol: "SOL-PERP",
    xrp: "XRP-PERP",
    uni: "UNI-PERP",
    aave: "AAVE-PERP",
    hype: "HYPE-PERP",
    zec: "ZEC-PERP",
    pump: "PUMP-PERP",
    lit: "LIT-PERP",
    ena: "ENA-PERP",
    doge: "DOGE-PERP",
    near: "NEAR-PERP",
    link: "LINK-PERP",
    tao: "TAO-PERP",
    sui: "SUI-PERP",
    bnb: "BNB-PERP",
    xpl: "XPL-PERP",
    wld: "WLD-PERP",
    crv: "CRV-PERP",
    ada: "ADA-PERP",
    ondo: "ONDO-PERP",
    avax: "AVAX-PERP",
    arb: "ARB-PERP",
};

/// The asset each perp market trades: what its quantities count, in that asset's atoms.
///
/// The tie runs this way only. An asset may have any number of perp markets, including none, so
/// there is no stored inverse; [`PerpMarket::with_base_asset`] scans this table.
pub const BASE_ASSET: PerpMarketMap<Asset> = PerpMarketMap {
    eth: ASSETS.eth,
    btc: ASSETS.btc,
    sol: ASSETS.sol,
    xrp: ASSETS.xrp,
    uni: ASSETS.uni,
    aave: ASSETS.aave,
    hype: ASSETS.hype,
    zec: ASSETS.zec,
    pump: ASSETS.pump,
    lit: ASSETS.lit,
    ena: ASSETS.ena,
    doge: ASSETS.doge,
    near: ASSETS.near,
    link: ASSETS.link,
    tao: ASSETS.tao,
    sui: ASSETS.sui,
    bnb: ASSETS.bnb,
    xpl: ASSETS.xpl,
    wld: ASSETS.wld,
    crv: ASSETS.crv,
    ada: ASSETS.ada,
    ondo: ASSETS.ondo,
    avax: ASSETS.avax,
    arb: ASSETS.arb,
};

/// The asset each perp market prices its base asset in: what its prices, notionals and PnL count.
///
/// Every market is quoted in USDC at launch. Code that holds a market's money as USDC cash asserts
/// [`EVERY_QUOTE_IS_USDC`], so listing a market quoted in anything else fails to build until that
/// code handles it.
pub const QUOTE_ASSET: PerpMarketMap<Asset> = PerpMarketMap {
    eth: ASSETS.usdc,
    btc: ASSETS.usdc,
    sol: ASSETS.usdc,
    xrp: ASSETS.usdc,
    uni: ASSETS.usdc,
    aave: ASSETS.usdc,
    hype: ASSETS.usdc,
    zec: ASSETS.usdc,
    pump: ASSETS.usdc,
    lit: ASSETS.usdc,
    ena: ASSETS.usdc,
    doge: ASSETS.usdc,
    near: ASSETS.usdc,
    link: ASSETS.usdc,
    tao: ASSETS.usdc,
    sui: ASSETS.usdc,
    bnb: ASSETS.usdc,
    xpl: ASSETS.usdc,
    wld: ASSETS.usdc,
    crv: ASSETS.usdc,
    ada: ASSETS.usdc,
    ondo: ASSETS.usdc,
    avax: ASSETS.usdc,
    arb: ASSETS.usdc,
};

/// Whether every perp market is quoted in USDC. Cash, margin, PnL, fees, index prices and
/// settlement all count a market's money as USDC; each assumes this with
/// `const _: () = assert!(EVERY_QUOTE_IS_USDC);`.
pub const EVERY_QUOTE_IS_USDC: bool = {
    let quotes = QUOTE_ASSET.as_slice();
    let mut all = true;
    let mut i = 0;
    while i < PERP_MARKET_COUNT {
        all &= quotes[i].id() == ASSETS.usdc.id();
        i += 1;
    }
    all
};

/// The initial grid of each perp market as base-10 exponents: `(step, tick)` where the step is
/// `10^step` atoms and the tick `10^tick` price units. Live markets may update their grid over
/// time.
pub const GENESIS_GRID_EXPONENTS: PerpMarketMap<(u8, u8)> = PerpMarketMap {
    eth: (6, 5),
    btc: (3, 8),
    sol: (6, 5),
    xrp: (6, 6),
    uni: (2, 9),
    aave: (3, 8),
    hype: (3, 8),
    zec: (3, 8),
    pump: (1, 9),
    lit: (2, 8),
    ena: (2, 8),
    doge: (2, 9),
    near: (3, 9),
    link: (4, 8),
    tao: (3, 8),
    sui: (2, 9),
    bnb: (3, 8),
    xpl: (1, 9),
    wld: (2, 9),
    crv: (2, 9),
    ada: (2, 9),
    ondo: (2, 9),
    avax: (2, 9),
    arb: (2, 8),
};

// ─── PerpMarket impl ────────────────────────────────────────────────────────

impl PerpMarket {
    pub const COUNT: usize = PERP_MARKET_COUNT;

    /// The market's wire id (guaranteed `1..=PERP_MARKET_COUNT`), the width settlement commits
    /// perp market ids at. See [`Market::id`] for the wider market id.
    #[inline(always)]
    pub const fn id(self) -> u16 {
        self.id.get()
    }

    /// The position in a [`PerpMarketMap`] (guaranteed `< PERP_MARKET_COUNT`).
    #[inline(always)]
    pub const fn index(self) -> usize {
        self.id.get() as usize - 1
    }

    /// The perp market whose [`PerpMarket::id`] is `id`, or `None` if `id` names no perp market.
    #[inline]
    pub fn from_id(id: u16) -> Option<Self> {
        let id = NonZeroU16::new(id)?;
        (usize::from(id.get()) <= PERP_MARKET_COUNT).then_some(PerpMarket { id })
    }

    /// Iterate over all perp markets in declaration order.
    #[inline]
    pub fn iter() -> impl Iterator<Item = PerpMarket> {
        PERP_MARKETS.as_ref().iter().copied()
    }

    /// The market's canonical symbol, e.g. `BTC-PERP`.
    #[inline]
    pub fn as_str(self) -> &'static str {
        PERP_MARKET_NAMES[self]
    }

    /// The asset this market trades. See [`BASE_ASSET`].
    #[inline(always)]
    pub fn base_asset(self) -> Asset {
        BASE_ASSET[self]
    }

    /// Every perp market trading `asset`, in id order; possibly none. Scans [`BASE_ASSET`]:
    /// there is no stored inverse.
    #[inline]
    pub fn with_base_asset(asset: Asset) -> impl Iterator<Item = PerpMarket> {
        BASE_ASSET
            .iter()
            .filter(move |&(_, &base)| base == asset)
            .map(|(market, _)| market)
    }

    /// The asset this market prices its base asset in. See [`QUOTE_ASSET`].
    #[inline(always)]
    pub fn quote_asset(self) -> Asset {
        QUOTE_ASSET[self]
    }

    /// Every perp market quoted in `asset`, in id order; possibly none. Scans [`QUOTE_ASSET`]:
    /// there is no stored inverse.
    #[inline]
    pub fn with_quote_asset(asset: Asset) -> impl Iterator<Item = PerpMarket> {
        QUOTE_ASSET
            .iter()
            .filter(move |&(_, &quote)| quote == asset)
            .map(|(market, _)| market)
    }

    /// The genesis grid exponents. See [`GENESIS_GRID_EXPONENTS`].
    #[inline]
    pub fn genesis_grid_exponents(self) -> (u8, u8) {
        GENESIS_GRID_EXPONENTS[self]
    }

    /// The genesis step size for orders in this market (base asset resolution).
    #[inline]
    pub fn step_size(self) -> QuantityOfAtoms {
        let (step, _) = self.genesis_grid_exponents();
        QuantityOfAtoms::new(10u64.pow(step as u32))
    }

    /// The genesis tick size for prices in this market (quote asset resolution).
    #[inline]
    pub fn tick_size(self) -> PriceOfAtom {
        let (_, tick) = self.genesis_grid_exponents();
        PriceOfAtom::new_const(10u64.pow(tick as u32))
    }
}

// ─── PerpMarket: trait impls ────────────────────────────────────────────────

impl From<PerpMarket> for usize {
    #[inline(always)]
    fn from(value: PerpMarket) -> Self {
        value.index()
    }
}

impl Display for PerpMarket {
    /// The market's canonical symbol, e.g. `BTC-PERP`.
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Debug for PerpMarket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PerpMarket {
    type Err = anyhow::Error;

    /// Parses the market's canonical symbol, e.g. `BTC-PERP`. Case insensitive, and ignores
    /// surrounding whitespace.
    fn from_str(symbol: &str) -> Result<Self, Self::Err> {
        let symbol = symbol.trim();
        PERP_MARKET_NAMES
            .iter()
            .find(|(_, name)| symbol.eq_ignore_ascii_case(name))
            .map(|(market, _)| market)
            .ok_or_else(|| anyhow!("Unknown perp market \'{}\'", symbol))
    }
}

impl Serialize for PerpMarket {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PerpMarket {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PerpMarketVisitor;

        impl<'de> serde::de::Visitor<'de> for PerpMarketVisitor {
            type Value = PerpMarket;

            fn expecting(&self, f: &mut Formatter) -> std::fmt::Result {
                f.write_str("a perp market symbol like \"BTC-PERP\"")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<PerpMarket, E> {
                s.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(PerpMarketVisitor)
    }
}

// Hand-written to enforce the invariant: the id must be in `1..=PERP_MARKET_COUNT`.
//
// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for PerpMarket
where
    u16: SchemaRead<'de, C, Dst = u16>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let id = <u16 as SchemaRead<'de, C>>::get(reader)?;
        let Some(market) = Self::from_id(id) else {
            return Err(ReadError::Custom("unknown perp market id"));
        };
        dst.write(market);
        Ok(())
    }
}

// SAFETY: `PerpMarket` is `repr(transparent)` over `NonZeroU16`, which has `u16`'s layout, and
// `from_raw` (= `from_id`) returns the wrapped input unchanged and refuses 0, so `Some` implies the
// raw bytes are a valid `PerpMarket`.
unsafe impl Invariant for PerpMarket {
    type Raw = u16;

    #[inline]
    fn from_raw(raw: u16) -> Option<Self> {
        Self::from_id(raw)
    }
}

// ─── test_utils ─────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test_utils"))]
impl PerpMarket {
    /// Scale a small integer literal onto this market's **tick** grid, so test fixtures land on a
    /// valid price. `make_price(n)` is exactly `n` ticks; `make_price(1)` is one tick.
    #[inline]
    pub fn make_price(self, ticks: u64) -> PriceOfAtom {
        let tick = self.tick_size().to_u64();
        PriceOfAtom::new(ticks * tick).expect("test price within range")
    }

    /// Scale a small integer literal onto this market's **step** grid. `make_qty(n)` is exactly
    /// `n` steps; `make_qty(1)` is one step. A step is usually worth less than the minimum order
    /// notional, so an order sized this way must be a multiple of [`PerpMarket::min_order_qty`]
    /// to be admitted.
    #[inline]
    pub fn make_qty(self, steps: u64) -> QuantityOfAtoms {
        let step = self.step_size().to_u64();
        QuantityOfAtoms::new(steps * step)
    }

    /// Signed counterpart of [`PerpMarket::make_qty`]: `n` steps, positive for buy and negative
    /// for sell.
    #[inline]
    pub fn make_signed_qty(self, steps: i64) -> SignedQuantityOfAtoms {
        let step = self.step_size().to_u64() as i64;
        SignedQuantityOfAtoms::new(steps * step)
    }

    /// The smallest order a fresh market admits at `price`: the fewest whole genesis steps worth
    /// at least [`Market::MIN_ORDER_NOTIONAL`], as the engine values them.
    pub fn min_order_qty(self, price: PriceOfAtom) -> QuantityOfAtoms {
        let step = u128::from(self.step_size().to_u64());
        let step_value = self.step_size().compute_notional_value(price);
        assert!(!step_value.is_zero(), "a priced step is worth something");
        let minimum = Notional::from(Market::MIN_ORDER_NOTIONAL);
        let atoms = minimum.to_u128().div_ceil(step_value.to_u128()) * step;
        // At most the minimum's worth at a one-unit atom price, 10^17 atoms, plus a step.
        QuantityOfAtoms::new(u64::try_from(atoms).expect("a minimum order fits in u64 atoms"))
    }

    /// `count` times [`PerpMarket::min_order_qty`] at `price`, positive for buy and negative for
    /// sell.
    pub fn min_order_signed_qty(self, price: PriceOfAtom, count: i64) -> SignedQuantityOfAtoms {
        let qty = self.min_order_qty(price).to_u64() as i64;
        SignedQuantityOfAtoms::new(count * qty)
    }
}

#[derive(Display, AsRefStr, EnumString, FromRepr, EnumIter, EnumCount)] // strum stuff
#[derive(Clone, Debug, Copy, PartialEq, Eq, SchemaRead, SchemaWrite)] // standard derives
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable, Serialize, Deserialize)]
#[strum(serialize_all = "snake_case")]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum MarketStatus {
    /// Normal operation: Trading and Cancellations allowed.
    Active = 0,
    /// The market is stopped. No new orders can be placed but users are able to cancel existing
    /// orders.
    Halted = 1,
    /// Only post-only orders are accepted.
    PostOnly = 3,
    /// The mark is frozen at its last externally-anchored value while external price feeds are
    /// stale. Trading and cancellations remain allowed under stricter margin checks.
    Unstable = 4,
    /// The market allows no orders, no trading, and no open positions.
    ///
    /// Every market starts `Closed`.
    Closed = 5,
}

impl MarketStatus {
    /// Whether cancellation-like operations (cancel, reduce) are allowed in this status.
    ///
    /// Every current status allows them; matched exhaustively so a future status must make an
    /// explicit choice.
    #[inline]
    #[must_use]
    pub fn allows_cancellations(self) -> bool {
        match self {
            MarketStatus::Active
            | MarketStatus::Halted
            | MarketStatus::PostOnly
            | MarketStatus::Unstable
            // We could reject cancellations on closed markets but it is simpler to just allow them.
            | MarketStatus::Closed => true,
        }
    }

    /// Whether a new order is accepted in this status.
    ///
    /// `Active` and `Unstable` accept everything, `PostOnly` accepts only post-only orders, and
    /// `Halted` and `Closed` accept nothing.
    #[inline]
    #[must_use]
    pub fn allows_new_orders(self, post_only: bool) -> bool {
        match self {
            MarketStatus::Active | MarketStatus::Unstable => true,
            MarketStatus::PostOnly => post_only,
            MarketStatus::Halted | MarketStatus::Closed => false,
        }
    }

    /// Whether the market allows orders to match on the book.
    ///
    /// `Active` and `Unstable` allow trading to occur. `PostOnly`, `Halted` and `Closed` do not.
    #[inline]
    #[must_use]
    pub fn allows_trading(self) -> bool {
        match self {
            MarketStatus::Active | MarketStatus::Unstable => true,
            MarketStatus::Halted | MarketStatus::PostOnly | MarketStatus::Closed => false,
        }
    }

    /// Whether the mark price is frozen in this status. See [`MarketStatus::Unstable`].
    #[inline]
    #[must_use]
    pub fn frozen_mark(self) -> bool {
        match self {
            MarketStatus::Unstable => true,
            MarketStatus::Active
            | MarketStatus::Halted
            | MarketStatus::PostOnly
            | MarketStatus::Closed => false,
        }
    }

    /// Whether the book is externally anchored and tradable.
    ///
    /// Only `Active` qualifies; `Unstable` trades on an unanchored
    /// book, and `PostOnly`/`Halted`/`Closed` books cannot trade at all.
    #[inline]
    #[must_use]
    pub fn externally_anchored_book(self) -> bool {
        match self {
            MarketStatus::Active => true,
            MarketStatus::Unstable
            | MarketStatus::Halted
            | MarketStatus::PostOnly
            | MarketStatus::Closed => false,
        }
    }

    /// Whether a market can move from `self` to `target`.
    ///
    /// Markets start `Closed` and progress `Closed -> Halted -> PostOnly -> Active`; `Closed`
    /// leaves only for `Halted`, and no transition enters it: only closing the market does.
    /// `Active` is reachable only from `PostOnly` and `Unstable`. Moving to `PostOnly` requires
    /// a fresh index or perp price; activating from `PostOnly` requires a fresh mark price.
    /// `Active` drops to `Unstable` only while both external prices are stale and `Unstable`
    /// returns to `Active` only when an external price is fresh again. `Halted` is reachable
    /// from every other status.
    ///
    /// A no-op change to the current status is always permitted.
    #[inline]
    #[must_use]
    pub fn can_transition_to(
        self,
        target: MarketStatus,
        has_fresh_index_or_perp_price: bool,
        has_fresh_mark_price: bool,
    ) -> bool {
        // Lets us avoid writing MarketStatus:: everywhere.
        use MarketStatus::*;

        // A no-op change to the current status is always permitted.
        if self == target {
            return true;
        }

        match (self, target) {
            // Closed leaves only for Halted, and nothing transitions in: a market with open
            // positions must not be marked Closed.
            (Closed, Halted) => true,
            (Closed, _) | (_, Closed) => false,
            (Halted | Active | Unstable, PostOnly) => has_fresh_index_or_perp_price,
            (PostOnly, Active) => has_fresh_mark_price,
            // Unfreezing requires a fresh external price leg to anchor the recomputed mark.
            (Unstable, Active) => has_fresh_index_or_perp_price,
            // Freezing needs a legitimate mark to freeze.
            (Active, Unstable) => !has_fresh_index_or_perp_price && has_fresh_mark_price,
            // Any market can transition to Halted.
            (_, Halted) => true,
            // Everything else (notably Halted -> Active) is disallowed.
            _ => false,
        }
    }
}

/// A listed market. Every market is a perp today; the enum is kept so a second market kind slots
/// in without touching every consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Market {
    Perp(PerpMarket),
}

/// A perp market's grid: the quantity step and price tick an order's size and price must be
/// multiples of.
///
/// Initialized from [`PerpMarket::genesis_grid_exponents`] and updatable at runtime. The grid
/// applies to new orders only: resting orders, pending conditional orders, and open positions
/// placed under an older grid are not re-validated or cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)] // core traits
#[derive(Serialize, Deserialize)] // serde
#[derive(SchemaRead, SchemaWrite)] // wincode
pub struct MarketGrid {
    /// Minimum quantity increment.
    pub step_size: NonZeroQuantity,
    /// Minimum price increment.
    pub tick_size: NonZeroPrice,
}

impl MarketGrid {
    /// The genesis grid for `market`.
    #[inline]
    #[must_use]
    pub fn genesis(market: PerpMarket) -> Self {
        // Powers of ten, so nonzero.
        Self {
            step_size: NonZeroQuantity::new_panicking(market.step_size()),
            tick_size: NonZeroPrice::new_panicking(market.tick_size()),
        }
    }

    /// The exponents the wire carries this grid as, `None` if either size is not a power of
    /// ten the wire can express: the engine never holds such a grid.
    #[inline]
    #[must_use]
    pub fn exponents(&self) -> Option<(GridExponent, GridExponent)> {
        Some((
            GridExponent::from_size(self.step_size.get().to_u64())?,
            GridExponent::from_size(self.tick_size.get().to_u64())?,
        ))
    }
}

/// A base-10 grid-size exponent, bounded so the decoded size `10^exponent` is representable
/// everywhere a grid size flows.
///
/// The bound is 18 (the largest power-of-ten exponent below `2^63`) for both grid axes:
/// order sizes become [`crate::price_and_positions::SignedQuantityOfAtoms`] in position arithmetic,
/// so a step above `i64::MAX` (and with it every order, all of which are step multiples) would be
/// unrepresentable there, and [`PriceOfAtom::MAX`] is `2^63 - 1` by construction.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
pub struct GridExponent(u8);

impl GridExponent {
    /// The largest legal exponent: `10^18` is the largest power of ten below `2^63`.
    pub const MAX: Self = Self(18);

    /// Bounds-checked constructor: `None` above [`Self::MAX`].
    #[inline]
    pub const fn new(exponent: u8) -> Option<Self> {
        if exponent <= Self::MAX.0 {
            Some(Self(exponent))
        } else {
            None
        }
    }

    /// The raw exponent.
    #[inline]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The decoded size, `10^exponent`. Cannot overflow: the constructor bound caps it below
    /// `2^63`.
    #[inline]
    pub fn pow10(self) -> u64 {
        10u64.pow(self.0 as u32)
    }

    /// The exponent of `size` if it is a wire-legal grid size (an exact power of ten at
    /// most `10^`[`Self::MAX`]), and `None` otherwise (zero and non-powers included). The
    /// reverse of [`Self::pow10`], for validating sizes that did not arrive through the
    /// wire encoding.
    #[inline]
    pub fn from_size(size: u64) -> Option<Self> {
        let exponent = size.checked_ilog10()?;
        u8::try_from(exponent)
            .ok()
            .and_then(Self::new)
            .filter(|e| e.pow10() == size)
    }
}

// SAFETY: `GridExponent` is `repr(transparent)` over `u8` and `from_raw` (= `new`) returns
// the wrapped input unchanged, so `Some` implies the raw byte is a valid `GridExponent`.
unsafe impl Invariant for GridExponent {
    type Raw = u8;

    #[inline]
    fn from_raw(raw: u8) -> Option<Self> {
        Self::new(raw)
    }
}

impl Market {
    pub const COUNT: usize = PerpMarket::COUNT;
    pub const BTC_PERP: Self = Self::Perp(PERP_MARKETS.btc);

    #[inline]
    pub fn iter() -> impl Iterator<Item = Self> {
        PerpMarket::iter().map(Self::Perp)
    }

    /// The market whose [`Market::id`] is `id`, or `None` if `id` names no listed market.
    #[inline]
    pub fn from_repr(id: i64) -> Option<Self> {
        u16::try_from(id)
            .ok()
            .and_then(PerpMarket::from_id)
            .map(Self::Perp)
    }

    /// The minimum order notional in USDC on every market. An order worth less is rejected.
    /// Reduce only orders that close the whole position are exempt.
    pub const MIN_ORDER_NOTIONAL: UnsignedCentiCents =
        UnsignedCentiCents::new_panicking(10 * CENTI_CENTS_PER_DOLLAR);

    /// Returns the unique integer ID of the market. For a perp, its [`PerpMarket::id`].
    ///
    /// The market's id across the API and settlement.
    /// [`Market::from_repr`] inverts it.
    #[inline]
    pub fn id(self) -> i64 {
        match self {
            Market::Perp(p) => p.id().into(),
        }
    }

    /// Returns the canonical string representation of the market (e.g., "BTC-PERP").
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Market::Perp(p) => p.as_str(),
        }
    }

    /// The asset this market trades. See [`PerpMarket::base_asset`].
    #[inline]
    pub fn base_asset(self) -> Asset {
        match self {
            Market::Perp(p) => p.base_asset(),
        }
    }

    /// The asset this market prices in. See [`PerpMarket::quote_asset`].
    #[inline]
    pub fn quote_asset(self) -> Asset {
        match self {
            Market::Perp(p) => p.quote_asset(),
        }
    }

    /// Returns true if this is a perpetual futures market.
    #[inline(always)]
    pub fn is_perp(self) -> bool {
        matches!(self, Market::Perp(_))
    }

    /// Returns the genesis step size for orders in this market (base asset resolution).
    #[inline]
    pub fn step_size(self) -> QuantityOfAtoms {
        match self {
            Market::Perp(p) => p.step_size(),
        }
    }

    /// Returns the genesis tick size for prices in this market (quote asset resolution).
    #[inline]
    pub fn tick_size(self) -> PriceOfAtom {
        match self {
            Market::Perp(p) => p.tick_size(),
        }
    }
}

impl FromStr for Market {
    type Err = anyhow::Error;

    /// Returns the market corresponding to a canonical string representation. Case insensitive.
    #[inline]
    fn from_str(symbol: &str) -> Result<Self, Self::Err> {
        PerpMarket::from_str(symbol).map(Market::Perp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_market_is_quoted_in_usdc_at_launch() {
        assert!(PerpMarket::iter().all(|market| market.quote_asset() == ASSETS.usdc));
        assert!(PerpMarket::with_quote_asset(ASSETS.usdc).eq(PerpMarket::iter()));
        assert_eq!(PerpMarket::with_quote_asset(ASSETS.eth).count(), 0);
        assert_eq!(
            Market::Perp(PERP_MARKETS.btc).quote_asset(),
            PERP_MARKETS.btc.quote_asset()
        );
    }

    #[test]
    fn grid_exponent_from_size_accepts_exactly_the_wire_legal_sizes() {
        for exponent in 0..=GridExponent::MAX.get() {
            let g = GridExponent::new(exponent).expect("legal exponent");
            assert_eq!(GridExponent::from_size(g.pow10()), Some(g));
        }
        assert_eq!(GridExponent::from_size(0), None);
        assert_eq!(GridExponent::from_size(137), None);
        assert_eq!(GridExponent::from_size(10u64.pow(18) + 1), None);
        assert_eq!(GridExponent::from_size(10u64.pow(19)), None);
    }

    #[test]
    fn a_grid_has_exponents_exactly_when_the_wire_can_carry_it() {
        for market in PerpMarket::iter() {
            let (step, tick) = market.genesis_grid_exponents();
            let exponents = MarketGrid::genesis(market).exponents().unwrap();
            assert_eq!((exponents.0.get(), exponents.1.get()), (step, tick));
        }
        let off_grid = MarketGrid {
            step_size: NonZeroQuantity::new_panicking(QuantityOfAtoms::new(3)),
            tick_size: NonZeroPrice::new_panicking(PriceOfAtom::new_const(10)),
        };
        assert_eq!(off_grid.exponents(), None);
    }

    use strum::IntoEnumIterator;

    /// The smallest admitted order clears the minimum as the engine values it, and one step less
    /// does not.
    #[test]
    fn min_order_qty_is_the_fewest_steps_worth_the_minimum() {
        for market in PerpMarket::iter() {
            let price = market.base_asset().default_price();
            let step = market.step_size();
            let qty = market.min_order_qty(price);
            assert!(qty.to_u64().is_multiple_of(step.to_u64()), "{market}");
            let value = |qty: u64| {
                QuantityOfAtoms::new(qty)
                    .compute_notional_value_in_centicents(price)
                    .unwrap()
            };
            assert!(
                value(qty.to_u64()) >= Market::MIN_ORDER_NOTIONAL,
                "{market}"
            );
            assert!(
                value(qty.to_u64() - step.to_u64()) < Market::MIN_ORDER_NOTIONAL,
                "{market}"
            );
        }
        let btc = PERP_MARKETS.btc;
        let price = btc.base_asset().default_price();
        assert_eq!(
            btc.min_order_signed_qty(price, -2).to_i64(),
            -2 * btc.min_order_qty(price).to_u64() as i64
        );
        assert_eq!(
            Market::MIN_ORDER_NOTIONAL,
            UnsignedCentiCents::from_dollars(10).unwrap()
        );
    }

    /// Decoding goes through `from_id`, so an id outside `1..=PERP_MARKET_COUNT` never becomes a
    /// `PerpMarket` to index a `PerpMarketMap` with.
    #[test]
    fn perp_market_decoding_rejects_unknown_ids() {
        assert_eq!(Some(PERP_MARKETS.eth), PerpMarket::from_raw(1));
        for id in [0, PERP_MARKET_COUNT as u16 + 1] {
            assert_eq!(None, PerpMarket::from_raw(id), "{id}");
            let bytes = crate::test_codec::encode(&id);
            assert!(
                crate::test_codec::decode::<PerpMarket>(&bytes).is_err(),
                "{id}"
            );
        }
    }

    #[test]
    fn market_status_transition_rules() {
        use MarketStatus::*;

        // Active is reachable only from PostOnly (with a mark), never from Halted.
        assert!(!Halted.can_transition_to(Active, true, true));
        assert!(PostOnly.can_transition_to(Active, false, true));
        // ...and only with a fresh mark price.
        assert!(!PostOnly.can_transition_to(Active, true, false));

        // PostOnly needs a fresh index or perp price.
        assert!(!Halted.can_transition_to(PostOnly, false, false));
        assert!(Halted.can_transition_to(PostOnly, true, false));
        assert!(Active.can_transition_to(PostOnly, true, false));

        // Halted is reachable from every status without a price gate.
        assert!(Active.can_transition_to(Halted, false, false));
        assert!(PostOnly.can_transition_to(Halted, false, false));
        assert!(Unstable.can_transition_to(Halted, false, false));
        assert!(Closed.can_transition_to(Halted, false, false));

        // Unstable is entered only while both external prices are stale, with a mark to freeze...
        assert!(Active.can_transition_to(Unstable, false, true));
        assert!(!Active.can_transition_to(Unstable, true, true));
        assert!(!Active.can_transition_to(Unstable, false, false));
        // ...and never from a non-trading status.
        assert!(!Halted.can_transition_to(Unstable, false, false));
        assert!(!PostOnly.can_transition_to(Unstable, false, true));

        // Leaving Unstable for a trading status needs an external leg back; the frozen mark's
        // freshness is irrelevant.
        assert!(Unstable.can_transition_to(Active, true, false));
        assert!(!Unstable.can_transition_to(Active, false, true));
        assert!(Unstable.can_transition_to(PostOnly, true, false));
        assert!(!Unstable.can_transition_to(PostOnly, false, true));

        // Closed leaves only for Halted, whatever the prices...
        assert!(Closed.can_transition_to(Halted, false, false));
        for target in [Active, PostOnly, Unstable] {
            assert!(!Closed.can_transition_to(target, true, true));
        }
        // ...and no transition enters it.
        for current in [Active, Halted, PostOnly, Unstable] {
            assert!(!current.can_transition_to(Closed, true, true));
        }

        // No-ops are always allowed.
        assert!(Halted.can_transition_to(Halted, false, false));
        assert!(Unstable.can_transition_to(Unstable, false, false));
        assert!(Closed.can_transition_to(Closed, false, false));
    }

    #[test]
    fn market_status_order_and_mark_rules() {
        use MarketStatus::*;

        assert!(Unstable.allows_new_orders(false));
        assert!(Unstable.allows_new_orders(true));
        assert!(Unstable.allows_cancellations());

        for status in MarketStatus::iter() {
            assert_eq!(status.frozen_mark(), status == Unstable);
        }
    }

    /// The serde and strum string forms of [`MarketStatus`] agree on every variant.
    #[test]
    fn market_status_serde_matches_strum() {
        for status in MarketStatus::iter() {
            let json = serde_json::to_value(status).unwrap();
            assert_eq!(json, serde_json::Value::String(status.as_ref().to_owned()));
            assert_eq!(
                serde_json::from_value::<MarketStatus>(json).unwrap(),
                status
            );
        }
    }

    /// Every listed market's symbol is `<NAME>-PERP` and round-trips through `from_str` and
    /// `from_repr`; the grid exponents stay inside the wire bound.
    #[test]
    fn every_market_symbol_and_grid_is_consistent() {
        for market in Market::iter() {
            let Market::Perp(perp) = market;
            assert!(market.as_str().ends_with("-PERP"), "{market:?}");
            assert_eq!(Market::from_str(market.as_str()).unwrap(), market);
            assert_eq!(Market::from_repr(market.id()), Some(market));
            let (step, tick) = perp.genesis_grid_exponents();
            assert!(
                step <= 18 && tick <= 18,
                "{market:?} grid exponent exceeds the wire bound"
            );
            assert_eq!(market.step_size().to_u64(), 10u64.pow(step as u32));
            assert_eq!(market.tick_size().to_u64(), 10u64.pow(tick as u32));
        }
        assert_eq!(Market::iter().count(), Market::COUNT);
    }

    // ==================== Market::from_str Tests ====================

    #[test]
    fn from_str_valid_perp_markets() {
        let cases = [
            ("BTC-PERP", PERP_MARKETS.btc),
            ("ETH-PERP", PERP_MARKETS.eth),
            ("SOL-PERP", PERP_MARKETS.sol),
            ("XRP-PERP", PERP_MARKETS.xrp),
            ("UNI-PERP", PERP_MARKETS.uni),
            ("AAVE-PERP", PERP_MARKETS.aave),
            ("HYPE-PERP", PERP_MARKETS.hype),
            ("ARB-PERP", PERP_MARKETS.arb),
        ];
        for (symbol, expected) in cases {
            assert_eq!(Market::from_str(symbol).unwrap(), Market::Perp(expected));
        }
    }

    #[test]
    fn from_str_case_insensitive() {
        let variants = ["btc-perp", "Btc-Perp", "BTC-perp", "btc-PERP", "BtC-pErP"];
        for symbol in variants {
            assert_eq!(Market::from_str(symbol).unwrap(), Market::BTC_PERP);
        }
    }

    #[test]
    fn from_str_trims_whitespace() {
        assert_eq!(Market::from_str("  BTC-PERP  ").unwrap(), Market::BTC_PERP);
    }

    #[test]
    fn from_str_spot_symbols_fail() {
        // Only perps are listed; a USDC-quoted spot symbol names no market.
        let results = ["ETH-USDC", "UNI-USDC", "AAVE-USDC", "BTC-USDC"];
        for symbol in results {
            assert!(
                Market::from_str(symbol).is_err(),
                "Expected error for {}",
                symbol
            );
        }
    }

    #[test]
    fn from_str_missing_separator() {
        assert!(Market::from_str("BTCPERP").is_err());
        assert!(Market::from_str("BTC").is_err());
        assert!(Market::from_str("").is_err());
    }

    #[test]
    fn from_str_unknown_asset() {
        assert!(Market::from_str("XYZ-PERP").is_err());
        assert!(Market::from_str("PEPE-PERP").is_err());
        assert!(Market::from_str("FOO-USDC").is_err());
    }

    #[test]
    fn from_str_unknown_quote() {
        assert!(Market::from_str("BTC-USD").is_err());
        assert!(Market::from_str("BTC-USDT").is_err());
        assert!(Market::from_str("ETH-EUR").is_err());
        assert!(Market::from_str("BTC-").is_err());
    }

    #[test]
    fn perp_market_ids_start_at_one_and_invert() {
        assert_eq!(PERP_MARKETS.eth.id(), 1);
        assert_eq!(PERP_MARKETS.btc.id(), 2);
        assert_eq!(PERP_MARKETS.sol.id(), 3);
        for (i, market) in PerpMarket::iter().enumerate() {
            assert_eq!(usize::from(market.id()), i + 1);
            assert_eq!(market.index(), i);
            assert_eq!(i64::from(market.id()), Market::Perp(market).id());
            assert_eq!(PerpMarket::from_id(market.id()), Some(market));
        }
        assert_eq!(PerpMarket::iter().count(), PerpMarket::COUNT);

        for id in [0, PERP_MARKET_COUNT as u16 + 1, u16::MAX] {
            assert_eq!(PerpMarket::from_id(id), None, "{id} names no perp market");
        }
        for id in [0, PERP_MARKET_COUNT as i64 + 1, -1, i64::MAX] {
            assert_eq!(Market::from_repr(id), None, "{id} names no market");
        }
    }

    #[test]
    fn perp_market_symbol_round_trips() {
        for market in PerpMarket::iter() {
            assert_eq!(PerpMarket::from_str(market.as_str()).unwrap(), market);
            assert_eq!(market.to_string(), market.as_str());
        }
        assert_eq!(PerpMarket::from_str("btc-perp").unwrap(), PERP_MARKETS.btc);

        for symbol in ["USDC-PERP", "usdc-perp", "BTC", "BTC-EUR", "INVALID-PERP"] {
            assert!(
                PerpMarket::from_str(symbol).is_err(),
                "{symbol} must be rejected"
            );
            assert!(
                Market::from_str(symbol).is_err(),
                "{symbol} must be rejected"
            );
        }
    }
}
