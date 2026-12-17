//! Client slippage tolerances, in deci-basis-points.

use wincode::{SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

#[cfg(feature = "decimal")]
use {crate::decimal::deci_bps_to_ratio, rust_decimal::Decimal};

/// Deci-basis-points in a whole: 100_000 deci-bps = 100% = 1.0.
pub const DECI_BPS_PER_WHOLE: u32 = 100_000;

/// Default slippage for market orders when none is specified: 1% = 1 000 deci-bps.
pub const DEFAULT_MARKET_ORDER_SLIPPAGE_DECI_BPS: u16 = 1_000;

/// Ceiling on the per-market client slippage cap: 5% = 5 000 deci-bps. Each market may enforce a
/// tighter cap according to its published risk parameters.
pub const MAX_MARKET_ORDER_SLIPPAGE_DECI_BPS: u16 = 5_000;

/// Slippage tolerance in deci-basis-points (1 deci-bps = 0.001%).
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, SchemaRead, SchemaWrite)] // wincode stuff
#[repr(transparent)]
pub struct SlippageDeciBps(pub u16);

impl SlippageDeciBps {
    /// Wire sentinel: `u16::MAX` means "use default slippage" ([`Self::DEFAULT`]).
    pub const USE_DEFAULT: Self = Self(u16::MAX);

    /// Default slippage when none is specified
    /// ([`DEFAULT_MARKET_ORDER_SLIPPAGE_DECI_BPS`]).
    pub const DEFAULT: Self = Self(DEFAULT_MARKET_ORDER_SLIPPAGE_DECI_BPS);

    /// Ceiling on any market's slippage cap ([`MAX_MARKET_ORDER_SLIPPAGE_DECI_BPS`]).
    pub const MAX: Self = Self(MAX_MARKET_ORDER_SLIPPAGE_DECI_BPS);

    /// The cap as the fraction the API reports: 1250 deci-bps is `0.01250`.
    #[cfg(feature = "decimal")]
    pub fn to_ratio(self) -> Decimal {
        deci_bps_to_ratio(self.0)
    }

    /// Whether a wire value is acceptable at placement on a market whose slippage cap is `cap`:
    /// the sentinel, or at most `cap`.
    #[inline]
    pub fn is_valid_under(self, cap: Self) -> bool {
        self == Self::USE_DEFAULT || self <= cap
    }

    /// The explicitly-requested slippage, with the sentinel mapped to `None`.
    #[inline]
    pub fn explicit(self) -> Option<Self> {
        (self != Self::USE_DEFAULT).then_some(self)
    }
}
