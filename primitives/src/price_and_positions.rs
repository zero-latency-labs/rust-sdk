use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::hint::assert_unchecked;
use std::{iter::Sum, mem::MaybeUninit, num::NonZeroU32, ops::Div, str::FromStr};
use thiserror::Error;
use wincode::config::Config;
use wincode::error::ReadError;
use wincode::io::Reader;
use wincode::{ReadResult, SchemaRead, SchemaWrite};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::common::OrderSide;
use crate::invariant::{Invariant, Wire};
use crate::market::EVERY_QUOTE_IS_USDC;
use crate::nonzero::{NonZeroPrice, NonZeroQuantity};
use crate::optimized_arithmetic::{divide_i128_by_1e12_into_i64, divide_u128_by_1e12_into_i64};
use crate::slippage::DECI_BPS_PER_WHOLE;

pub const CENTI_CENTS_IN_ATOM_PRICE_SCALE: u64 = 1_000_000_000_000; // 10^12
/// [`CentiCents`] in one dollar.
pub const CENTI_CENTS_PER_DOLLAR: i64 = 10_000;
pub const ONE_DOLLAR_IN_ATOM_PRICE_SCALE: u64 =
    CENTI_CENTS_IN_ATOM_PRICE_SCALE * (CENTI_CENTS_PER_DOLLAR as u64);

// Prices, notionals, PnL and cash are all USDC centi-cents, which is a market's own unit only
// while it is quoted in USDC.
const _: () = assert!(EVERY_QUOTE_IS_USDC);

/// Power of ten separating a [`PriceOfAtom`] from a decimal dollar price per atom.
#[cfg(feature = "decimal")]
pub(crate) const PRICE_SCALE_POWER: u32 = 16;

/// The side of a non-zero position: long (positive size) or short (negative size).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PositionSide {
    Long,
    Short,
}

impl PositionSide {
    /// The side's name on the API: `long` or `short`.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            PositionSide::Long => "long",
            PositionSide::Short => "short",
        }
    }

    /// The other side.
    #[inline]
    pub fn opposite(self) -> PositionSide {
        match self {
            PositionSide::Long => PositionSide::Short,
            PositionSide::Short => PositionSide::Long,
        }
    }

    /// The order side that adds to a position on this side: buys for a long, sells for a short.
    #[inline]
    pub fn increasing_order_side(self) -> OrderSide {
        match self {
            PositionSide::Long => OrderSide::Buy,
            PositionSide::Short => OrderSide::Sell,
        }
    }

    /// The order side that reduces a position on this side: sells for a long, buys for a short.
    #[inline]
    pub fn reducing_order_side(self) -> OrderSide {
        self.increasing_order_side().opposite()
    }

    /// Derives the position side from a signed size.
    ///
    /// Returns Long for positive sizes, Short for negative sizes, and None for zero.
    #[inline]
    pub fn from_signed_quantity(quantity: SignedQuantityOfAtoms) -> Option<Self> {
        if quantity > SignedQuantityOfAtoms::ZERO {
            Some(PositionSide::Long)
        } else if quantity < SignedQuantityOfAtoms::ZERO {
            Some(PositionSide::Short)
        } else {
            None
        }
    }
}

/// Some positive or negative number of atoms.
///
/// Allowed to be any i64.
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct SignedQuantityOfAtoms(i64);

impl SignedQuantityOfAtoms {
    /// Create a SignedQuantityOfAtoms with size zero.
    pub const ZERO: Self = Self(0);

    /// Create a SignedQuantityOfAtoms with the minimal possible value.
    pub const MIN: Self = Self(i64::MIN);

    /// Create a SignedQuantityOfAtoms.
    #[inline(always)]
    pub const fn new(size: i64) -> Self {
        Self(size)
    }

    /// Convert to an i64 value.
    #[inline(always)]
    pub const fn to_i64(&self) -> i64 {
        self.0
    }

    /// Check if the absolute value of this quantity is greater than
    /// or equal to the absolute value of another quantity.
    ///
    /// Returns true if |self| >= |other|.
    #[inline]
    pub fn abs_geq(&self, other: SignedQuantityOfAtoms) -> bool {
        self.0.unsigned_abs() >= other.0.unsigned_abs()
    }

    /// Return whichever of `self` and `other` has the larger absolute value.
    ///
    /// Ties are broken in favour of `self`.
    #[inline]
    pub fn abs_max(self, other: SignedQuantityOfAtoms) -> SignedQuantityOfAtoms {
        if self.abs_geq(other) { self } else { other }
    }

    /// Return whichever of `self` and `other` has the smaller absolute value.
    ///
    /// Ties are broken in favour of `self`.
    #[inline]
    pub fn abs_min(self, other: SignedQuantityOfAtoms) -> SignedQuantityOfAtoms {
        if other.abs_geq(self) { self } else { other }
    }

    /// Get the absolute value as an unsigned quantity.
    #[inline]
    pub fn unsigned_abs(&self) -> QuantityOfAtoms {
        QuantityOfAtoms::new(self.0.unsigned_abs())
    }

    /// Round towards zero to a whole multiple of `step`.
    ///
    /// `step` must be representable as `i64` (market step sizes are small constants).
    #[inline]
    pub fn round_towards_zero_to_multiple_of(self, step: NonZeroQuantity) -> Self {
        let step = step.get().to_u64() as i64;
        // Rust's `%` truncates towards zero, so this rounds towards zero for either sign.
        Self(self.0 - self.0 % step)
    }

    /// Compute the notional value of a quantity given a price.
    #[inline]
    pub fn compute_notional_value(&self, price: PriceOfAtom) -> Notional {
        // By assumption, price.0 < 2^63 and |self.0| < 2^63.
        // Hence their product fits in a u128 without overflow.
        Notional((price.0 as u128) * (self.0.unsigned_abs() as u128))
    }

    /// Compute the notional value of a quantity given a price.
    ///
    /// Adjust the result to be in Centicents (10^-4 dollars) rounding down.
    ///
    /// Returns None if the result would overflow a i64.
    ///
    /// Safety:
    /// This check has an additional assumption (namely that the notional value < 900 trillion
    /// dollars). We can avoid returning an Option here if we can encode this assumption
    /// elsewhere.
    #[inline]
    pub fn compute_notional_value_in_centicents(
        &self,
        price: PriceOfAtom,
    ) -> Option<UnsignedCentiCents> {
        // NB: `notional_value` is in {0, ..., 2^126 - 2^63}.
        self.compute_notional_value(price).to_centi_cents().ok()
    }

    /// Signed variant of [`Self::compute_notional_value_in_centicents`].
    ///
    /// Preserves the sign of the position: positive for longs, negative for shorts.
    /// Uses the optimized `divide_i128_by_1e12_into_i64` to avoid raw i128 division.
    #[inline]
    pub fn compute_signed_notional_value_in_centicents(
        &self,
        price: PriceOfAtom,
    ) -> Option<CentiCents> {
        // i64 × u63 fits in i127, within i128.
        let signed_notional = self.0 as i128 * price.0 as i128;
        divide_i128_by_1e12_into_i64(signed_notional).map(CentiCents::new)
    }

    /// The signed notional value of the quantity at `price`, unrounded.
    #[inline]
    pub fn compute_signed_notional(&self, price: PriceOfAtom) -> SignedNotional {
        // i64 × u63 fits in i127, within i128.
        SignedNotional(self.0 as i128 * price.0 as i128)
    }

    /// Check if the quantity is zero.
    #[inline(always)]
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }

    /// Check if the quantity is greater than zero.
    #[inline(always)]
    pub fn is_pos(&self) -> bool {
        self.0 > 0
    }

    /// Check if the quantity is less than zero.
    #[inline(always)]
    pub fn is_neg(&self) -> bool {
        self.0 < 0
    }

    /// Negate the quantity.
    ///
    /// Returns None if overflow occurs (i.e. if the value is -2^63).
    #[inline]
    pub fn checked_neg(&self) -> Result<SignedQuantityOfAtoms, AccountingError> {
        self.0
            .checked_neg()
            .map(SignedQuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Negate the quantity.
    ///
    /// Panics if overflow occurs. See [Self::checked_neg] if you want to handle the error.
    #[inline]
    pub fn strict_neg(&self) -> SignedQuantityOfAtoms {
        let Some(negated) = self.0.checked_neg() else {
            panic!("signed quantity negation overflowed");
        };
        Self(negated)
    }

    /// Checked addition of two quantities.
    ///
    /// Returns an error if overflow occurs.
    #[inline]
    pub fn checked_add(
        &self,
        other: SignedQuantityOfAtoms,
    ) -> Result<SignedQuantityOfAtoms, AccountingError> {
        self.0
            .checked_add(other.0)
            .map(SignedQuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked subtraction of two quantities.
    ///
    /// Returns an error if overflow occurs.
    #[inline]
    pub fn checked_sub(
        &self,
        other: SignedQuantityOfAtoms,
    ) -> Result<SignedQuantityOfAtoms, AccountingError> {
        self.0
            .checked_sub(other.0)
            .map(SignedQuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked addition of a signed quantity and an unsigned quantity.
    ///
    /// Returns an error if overflow occurs (i.e. the result does not fit in an i64).
    #[inline]
    pub fn checked_add_unsigned(
        &self,
        other: QuantityOfAtoms,
    ) -> Result<SignedQuantityOfAtoms, AccountingError> {
        let other_u64: u64 = other.to_u64();
        self.0
            .checked_add_unsigned(other_u64)
            .map(SignedQuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked subtraction of an unsigned quantity from a signed quantity.
    ///
    /// Returns an error if overflow occurs (i.e. the result does not fit in an i64).
    #[inline]
    pub fn checked_sub_unsigned(
        &self,
        other: QuantityOfAtoms,
    ) -> Result<SignedQuantityOfAtoms, AccountingError> {
        let other_u64: u64 = other.to_u64();
        self.0
            .checked_sub_unsigned(other_u64)
            .map(SignedQuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Calculate the PnL from purchasing a quantity of atoms currently valued at `mark_price` at
    /// `trade_price`.
    ///
    /// Explicitly, the instant pnl is given by (mark_price - trade_price) * quantity.
    ///
    /// If the absolute value of the PnL is larger than 2^63 centi-cents, in other
    /// words 900 trillion dollars, (which should never happen in practice), an error is returned.
    #[inline]
    pub fn instant_pnl(
        &self,
        mark_price: PriceOfAtom,
        trade_price: PriceOfAtom,
    ) -> Result<CashPnL, AccountingError> {
        pnl(trade_price, mark_price, *self)
    }
}

impl Default for SignedQuantityOfAtoms {
    #[inline(always)]
    fn default() -> Self {
        Self::ZERO
    }
}

impl Sum<SignedQuantityOfAtoms> for Result<SignedQuantityOfAtoms, AccountingError> {
    #[inline]
    fn sum<I: Iterator<Item = SignedQuantityOfAtoms>>(mut iter: I) -> Self {
        iter.try_fold(SignedQuantityOfAtoms::ZERO, |acc, x| acc.checked_add(x))
    }
}

/// A notional value at full precision, in the units of [`PriceOfAtom`] times atoms (10^-16
/// dollars).
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Notional(u128);

impl Notional {
    pub const ZERO: Self = Self(0);

    /// Create a notional from its raw value, in units of 10^-16 dollars.
    #[inline(always)]
    pub const fn new(raw: u128) -> Self {
        Self(raw)
    }

    /// The raw value, in units of 10^-16 dollars.
    #[inline(always)]
    pub const fn to_u128(self) -> u128 {
        self.0
    }

    /// Check if the notional is zero.
    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Checked addition of two notionals.
    #[inline]
    pub fn checked_add(self, other: Self) -> Result<Self, AccountingError> {
        self.0
            .checked_add(other.0)
            .map(Self)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked subtraction of two notionals.
    ///
    /// Returns an error if `other` is the larger.
    #[inline]
    pub fn checked_sub(self, other: Self) -> Result<Self, AccountingError> {
        self.0
            .checked_sub(other.0)
            .map(Self)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Saturating addition of two notionals.
    #[inline(always)]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }

    /// The notional in centi-cents, rounded down.
    ///
    /// Returns an error if the result does not fit in an `i64`, which takes a notional of more
    /// than 900 trillion dollars.
    #[inline]
    pub fn to_centi_cents(self) -> Result<UnsignedCentiCents, AccountingError> {
        debug_assert_eq!(
            CENTI_CENTS_IN_ATOM_PRICE_SCALE, 1_000_000_000_000,
            "optimized routine not compatible with constant"
        );

        divide_u128_by_1e12_into_i64(self.0)
            .and_then(UnsignedCentiCents::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// The most whole atoms this notional covers at `price`: `self / price`, rounded down.
    ///
    /// Returns `None` if the price is zero or the quotient is more atoms than a quantity holds.
    #[inline]
    pub fn whole_atoms_at(self, price: PriceOfAtom) -> Option<QuantityOfAtoms> {
        let atoms = self.0.checked_div(u128::from(price.0))?;
        u64::try_from(atoms).ok().map(QuantityOfAtoms)
    }
}

/// A cash amount at the precision of a notional. Exact: 2^63 centi-cents at 10^12 a
/// centi-cent is below 2^103.
impl From<UnsignedCentiCents> for Notional {
    #[inline]
    fn from(amount: UnsignedCentiCents) -> Self {
        Self(u128::from(amount.to_u64()) * u128::from(CENTI_CENTS_IN_ATOM_PRICE_SCALE))
    }
}

/// A signed notional value at full precision, in the units of [`PriceOfAtom`] times atoms
/// (10^-16 dollars).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignedNotional(i128);

impl SignedNotional {
    pub const ZERO: Self = Self(0);

    /// Checked addition of two notionals.
    #[inline]
    pub fn checked_add(self, other: Self) -> Result<Self, AccountingError> {
        self.0
            .checked_add(other.0)
            .map(Self)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked subtraction of two notionals.
    #[inline]
    pub fn checked_sub(self, other: Self) -> Result<Self, AccountingError> {
        self.0
            .checked_sub(other.0)
            .map(Self)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// The notional in centi-cents, rounded towards zero.
    #[inline]
    pub fn to_centi_cents(self) -> Result<CentiCents, AccountingError> {
        divide_i128_by_1e12_into_i64(self.0)
            .map(CentiCents::new)
            .ok_or(AccountingError::ValueOverflow)
    }
}

/// A positive (or zero) number of atoms.
///
/// Allowed to be any u64.
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(transparent)]
pub struct QuantityOfAtoms(u64);

impl QuantityOfAtoms {
    /// Create a `QuantityOfAtoms`.
    #[inline(always)]
    pub const fn new(size: u64) -> Self {
        Self(size)
    }

    pub const ZERO: Self = Self(0);

    #[inline(always)]
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }

    /// True iff this quantity is a whole multiple of `step`.
    #[inline]
    pub fn is_multiple_of(self, step: Self) -> bool {
        self.0.is_multiple_of(step.0)
    }

    /// Round down to a whole multiple of `step`.
    #[inline]
    pub fn round_down_to_multiple_of(self, step: NonZeroQuantity) -> Self {
        let step = step.get().0;
        Self::new(self.0 - self.0 % step)
    }

    /// Compute `self + other`, saturating at `u64::MAX`.
    #[inline]
    pub fn saturating_add(self, other: Self) -> Self {
        Self::new(self.0.saturating_add(other.0))
    }

    /// Compute `self - other`, saturating to [`Self::ZERO`] when `other > self`.
    #[inline]
    pub fn saturating_sub(self, other: Self) -> Self {
        Self::new(self.0.saturating_sub(other.0))
    }

    /// Round up to the next whole multiple of `step`.
    ///
    /// Returns `None` if the result would overflow.
    #[inline]
    pub fn round_up_to_multiple_of(self, step: NonZeroQuantity) -> Option<Self> {
        let step = step.get().0;
        self.0.div_ceil(step).checked_mul(step).map(Self::new)
    }

    /// Halve the contained value rounding down.
    #[inline(always)]
    pub const fn halve(&self) -> Self {
        Self(self.0 / 2)
    }

    /// Convert to an u64 value.
    #[inline(always)]
    pub const fn to_u64(&self) -> u64 {
        self.0
    }

    /// Checked addition of two `QuantityOfAtoms`.
    ///
    /// Returns an error if overflow occurs.
    #[inline]
    pub fn checked_add(&self, other: QuantityOfAtoms) -> Result<QuantityOfAtoms, AccountingError> {
        self.0
            .checked_add(other.0)
            .map(QuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked addition of a `QuantityOfAtoms` and a `SignedQuantityOfAtoms`.
    ///
    /// Returns an error if overflow occurs or if the result would be negative.
    #[inline]
    pub fn checked_add_signed(
        &self,
        other: SignedQuantityOfAtoms,
    ) -> Result<QuantityOfAtoms, AccountingError> {
        self.0
            .checked_add_signed(other.0)
            .map(QuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked subtraction of two `QuantityOfAtoms`.
    ///
    /// Returns an error if underflow occurs.
    #[inline]
    pub fn checked_sub(&self, other: QuantityOfAtoms) -> Result<QuantityOfAtoms, AccountingError> {
        self.0
            .checked_sub(other.0)
            .map(QuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked subtraction of a `QuantityOfAtoms` and a `SignedQuantityOfAtoms`.
    ///
    /// Returns an error if overflow occurs or if the result would be negative.
    #[inline]
    pub fn checked_sub_signed(
        &self,
        other: SignedQuantityOfAtoms,
    ) -> Result<QuantityOfAtoms, AccountingError> {
        self.0
            .checked_sub_signed(other.0)
            .map(QuantityOfAtoms::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Compute the notional value of a quantity given a price.
    #[inline]
    pub fn compute_notional_value(&self, price: PriceOfAtom) -> Notional {
        // By assumption, price.0 < 2^63 and self.0 < 2^64.
        // Hence their product fits in a u128 without overflow.
        Notional((price.0 as u128) * (self.0 as u128))
    }

    /// The average price per atom when this quantity carries `notional`: `notional / self`,
    /// rounded down. This inverts [`Self::compute_notional_value`].
    ///
    /// Returns `None` if the quantity is zero or the quotient is larger than any price.
    #[inline]
    pub fn average_price(&self, notional: Notional) -> Option<PriceOfAtom> {
        PriceOfAtom::new_from_u128(notional.0.checked_div(u128::from(self.0))?)
    }

    /// [`Self::average_price`], rounded to the nearest price unit with halves rounding up.
    #[inline]
    pub fn average_price_half_up(&self, notional: Notional) -> Option<PriceOfAtom> {
        let size = u128::from(self.0);
        let quotient = notional.0.checked_div(size)?;
        // `remainder < size <= u64::MAX`, so doubling it cannot overflow a `u128`.
        let remainder = notional.0 % size;
        PriceOfAtom::new_from_u128(quotient + u128::from(remainder * 2 >= size))
    }

    /// Compute the notional value of a quantity given a price, in centicents.
    ///
    /// Returns None if the result would overflow an i64.
    pub fn compute_notional_value_in_centicents(
        &self,
        price: PriceOfAtom,
    ) -> Option<UnsignedCentiCents> {
        self.compute_notional_value(price).to_centi_cents().ok()
    }
}

impl Sum<QuantityOfAtoms> for Result<QuantityOfAtoms, AccountingError> {
    #[inline]
    fn sum<I: Iterator<Item = QuantityOfAtoms>>(mut iter: I) -> Self {
        iter.try_fold(QuantityOfAtoms::ZERO, |acc, x| acc.checked_add(x))
    }
}

impl TryFrom<QuantityOfAtoms> for SignedQuantityOfAtoms {
    type Error = AccountingError;

    /// Convert a `QuantityOfAtoms` to a `SignedQuantityOfAtoms`.
    ///
    /// Returns an error if the value is too large to fit in an i64.
    #[inline]
    fn try_from(value: QuantityOfAtoms) -> Result<Self, Self::Error> {
        value
            .0
            .try_into()
            .map(SignedQuantityOfAtoms::new)
            .map_err(|_| AccountingError::ValueOverflow)
    }
}

impl TryFrom<SignedQuantityOfAtoms> for QuantityOfAtoms {
    type Error = AccountingError;

    /// Convert a `SignedQuantityOfAtoms` to a `QuantityOfAtoms`.
    ///
    /// Returns an error if the value is negative.
    #[inline]
    fn try_from(value: SignedQuantityOfAtoms) -> Result<Self, Self::Error> {
        value
            .0
            .try_into()
            .map(QuantityOfAtoms::new)
            .map_err(|_| AccountingError::IncorrectSign)
    }
}

/// The price of a single atom of an asset.
///
/// PriceOfAtoms are measured in $10^{-16}.
///
/// A PriceOfAtom is guaranteed to be less than 2^63 meaning the maximum
/// price of an Atom is $2^{63}10^{-16} ~ $922. In particular
/// this also means that differences in prices are guaranteed to fit in an i64.
///
/// The size of an Atom is chosen so that typical atom prices sit near $10^{-7}, leaving wide
/// headroom in both directions before precision or range limits are reached.
// `SchemaRead` (wincode) and `Deserialize` (serde) are hand-written to enforce the `MAX_INTERN`
// bound. There is no zerocopy decode impl (`TryFromBytes`) as this bound cannot be enforced.
#[derive(SchemaWrite)] // wincode stuff
#[derive(IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
#[repr(transparent)] // Required to ensure the layout matches its raw form (`u64`).
pub struct PriceOfAtom(u64);

impl PriceOfAtom {
    pub const ZERO: Self = Self(0);

    pub const ONE_CENTI_CENT: Self = Self(CENTI_CENTS_IN_ATOM_PRICE_SCALE);
    pub const ONE_DOLLAR: Self = Self(ONE_DOLLAR_IN_ATOM_PRICE_SCALE);

    /// Maximum possible value of a `PriceOfAtom`.
    pub const MAX: Self = Self(Self::MAX_INTERN);

    const MAX_INTERN: u64 = (1 << 63) - 1;

    /// Create a PriceOfAtom allowing for const initialization.
    ///
    /// This will panic at runtime (or compile-time in a const context) if the price is invalid.
    #[inline(always)]
    pub const fn new_const(price: u64) -> Self {
        assert!(
            price <= Self::MAX_INTERN,
            "Price exceeds maximum allowed value"
        );
        Self(price)
    }

    /// Create a PriceOfAtom.
    ///
    /// Returns none if the price is > 2^63.
    #[inline(always)]
    pub fn new(price: u64) -> Option<Self> {
        (price <= Self::MAX_INTERN).then_some(Self(price))
    }

    /// Create a PriceOfAtom.
    ///
    /// Returns none if the price is > 2^63.
    #[inline(always)]
    pub fn new_from_u128(price: u128) -> Option<Self> {
        (price <= Self::MAX_INTERN as u128).then_some(Self(price as u64))
    }

    /// Check if the price is zero.
    #[inline(always)]
    pub const fn is_zero(&self) -> bool {
        self.to_u64() == 0
    }

    /// True iff this price is a whole multiple of `tick`.
    #[inline]
    pub fn is_multiple_of(self, tick: Self) -> bool {
        self.to_u64().is_multiple_of(tick.to_u64())
    }

    /// Round down to the nearest whole multiple of `tick` (towards zero).
    ///
    /// Infallible: the result is `<= self`, so it cannot overflow.
    #[inline]
    pub fn round_down_to_multiple_of(self, tick: NonZeroPrice) -> Self {
        let tick = tick.get().to_u64();
        Self(self.to_u64() - self.to_u64() % tick)
    }

    /// Round up to the nearest whole multiple of `tick`.
    ///
    /// Returns `None` if the result would exceed [`Self::MAX`].
    #[inline]
    pub fn round_up_to_multiple_of(self, tick: NonZeroPrice) -> Option<Self> {
        let tick = tick.get().to_u64();
        self.to_u64()
            .div_ceil(tick)
            .checked_mul(tick)
            .and_then(Self::new)
    }

    /// Round onto the tick grid in the passive direction for `side` (down for a buy, up for a
    /// sell) and never below one tick.
    #[inline]
    pub fn round_to_tick(self, tick: NonZeroPrice, side: OrderSide) -> NonZeroPrice {
        let snapped = match side {
            OrderSide::Buy => self.round_down_to_multiple_of(tick),
            OrderSide::Sell => self
                .round_up_to_multiple_of(tick)
                .unwrap_or_else(|| self.round_down_to_multiple_of(tick)),
        };
        tick.max_with(snapped)
    }

    /// Round to the nearest whole multiple of `tick`, with ties rounding to even
    /// (banker's rounding).
    ///
    /// Ties round to the even multiple rather than always up, so repeatedly rounding
    /// averaged values doesn't accumulate a directional bias.
    ///
    /// Infallible: if rounding up would exceed [`Self::MAX`] the rounded-down multiple is
    /// returned instead.
    #[inline]
    pub fn round_to_nearest_multiple_of(self, tick: NonZeroPrice) -> Self {
        let down = self.round_down_to_multiple_of(tick);
        let remainder = self.to_u64() - down.to_u64();
        let tick = tick.get();
        // Distance to the next multiple up. Comparing against this (rather than `remainder * 2`)
        // avoids overflow near the top of the range.
        let complement = tick.to_u64() - remainder;
        let round_up = if remainder == complement {
            // Exact tie: round to even. Round up iff the lower multiple is odd, so the result
            // lands on the even multiple.
            (self.to_u64() / tick.to_u64()) % 2 == 1
        } else {
            remainder > complement
        };
        if round_up {
            down.checked_add(tick).unwrap_or(down)
        } else {
            down
        }
    }

    /// Create an PriceOfAtom without checking the value.
    ///
    /// # Safety
    /// The caller must ensure that price < 2^63.
    #[inline(always)]
    pub unsafe fn new_unchecked(price: u64) -> Self {
        Self(price)
    }

    /// Compute the sum of two prices.
    ///
    /// This can overflow (> 2^63), in which case `None` is returned.
    #[inline]
    pub fn checked_add(&self, other: Self) -> Option<Self> {
        // This sum cannot overflow as both inputs are < 2^63.
        let sum = self.to_u64() + other.to_u64();
        (sum <= Self::MAX_INTERN).then_some(Self(sum))
    }

    /// The next representable price, or `None` above the highest.
    #[inline]
    pub fn checked_next(self) -> Option<Self> {
        self.checked_add(Self(1))
    }

    /// The previous representable price, or `None` below zero.
    #[inline]
    pub fn checked_prev(self) -> Option<Self> {
        self.checked_sub(Self(1))
    }

    /// Compute the difference between two prices.
    ///
    /// Returns `None` if `other > self`.
    #[inline]
    pub fn checked_sub(&self, other: Self) -> Option<Self> {
        self.to_u64()
            .checked_sub(other.to_u64())
            // The difference is < self.0 < 2^63 so is a valid element.
            .map(Self)
    }

    /// Compute `self + other`, saturating to [`Self::MAX`] on overflow.
    #[inline]
    pub fn saturating_add(self, other: Self) -> Self {
        self.checked_add(other).unwrap_or(Self::MAX)
    }

    /// Compute `self - other`, saturating to [`Self::ZERO`] when `other > self`.
    #[inline]
    pub fn saturating_sub(self, other: Self) -> Self {
        self.checked_sub(other).unwrap_or(Self::ZERO)
    }

    /// Compute the difference between two prices.
    ///
    /// The result fits in an `i64` because `PriceOfAtom < 2^63`.
    #[inline]
    pub fn price_difference(&self, other: Self) -> i64 {
        // As self.0 and other.0 are < 2^63, casting to i64 is safe and the
        // sub never overflows.
        (self.to_u64() as i64) - (other.to_u64() as i64)
    }

    /// Compute `self - other`, saturating to `0` when `other > self`.
    ///
    /// Result is always non-negative and fits in `i64` because `PriceOfAtom < 2^63`.
    #[inline]
    pub fn saturating_price_difference(self, other: Self) -> i64 {
        self.to_u64().saturating_sub(other.to_u64()) as i64
    }

    /// Compute the mean of a pair of prices.
    #[inline]
    pub fn mean_2(&self, b: Self) -> Self {
        let sum = self.to_u64() as u128 + b.to_u64() as u128;
        let mean = sum >> 1;
        unsafe { Self::new_unchecked(mean as u64) }
    }

    /// Compute the mean of a set of prices.
    ///
    /// This cannot overflow for any realistic size and price.
    #[inline]
    pub fn mean<const N: usize>(set: &[Self; N]) -> Self {
        match N {
            1 => set[0],
            2 => set[0].mean_2(set[1]),
            _ => {
                let sum = set.iter().fold(0_u128, |acc, x| acc + x.to_u64() as u128);

                // Safety: The mean of any set of elements is at most the max element so
                // provided all inputs are `< 2^63` the output will also be.
                unsafe { Self::new_unchecked(sum.div(N as u128) as u64) }
            }
        }
    }

    /// Median of three prices.
    #[inline]
    pub fn median3(a: Self, b: Self, c: Self) -> Self {
        // Quick proof that the following gives the median:
        // WLOG assume a <= b (the expression is symmetric in a/b)
        // Then the expression simplifies to b.min(c).max(a):
        //     - If c >= b this returns b (correct as a <= b <= c).
        //     - If c <= b returns c.max(a) (correct as a, c <= b).

        a.max(b).min(c).max(a.min(b))
    }

    #[inline(always)]
    pub const fn to_u64(&self) -> u64 {
        // SAFETY: every constructor checks the bound (`new_unchecked`'s caller guarantees it).
        // Telling the optimiser lets it drop range checks on casts and arithmetic downstream.
        unsafe { std::hint::assert_unchecked(self.0 <= Self::MAX_INTERN) };
        self.0
    }

    /// Apply slippage to the price.
    ///
    /// The `slippage_deci_bps` is a tenth of a basis point (e.g. 10 = 1bps = 0.01%)
    /// given as a u16. Thus the maximum allowed slippage is 65.535%.
    ///
    /// For Buy: price * (100000 + slippage) / 100000 (Make it more expensive to ensure buy)
    /// For Sell: price * (100000 - slippage) / 100000 (Make it cheaper to ensure sell)
    /// A Buy result above [`Self::MAX`] clamps to it.
    #[inline]
    pub fn apply_slippage(&self, slippage_deci_bps: u16, side: OrderSide) -> Self {
        let price_u128 = self.to_u64() as u128;
        let whole = u64::from(DECI_BPS_PER_WHOLE);

        let factor = match side {
            // As slippage_deci_bps is a u16 and thus <= 65535,
            // These addition/subtractions will never overflow.
            OrderSide::Buy => whole + (slippage_deci_bps as u64),
            OrderSide::Sell => whole - (slippage_deci_bps as u64),
        };

        // (price * factor) / 100000
        // Since both price and factor are based on u64, their product fits in u128 without
        // overflow.
        let result = (price_u128 * (factor as u128)) / u128::from(whole);

        // Clamp to the valid PriceOfAtom range.
        let clamped = result.min(Self::MAX_INTERN as u128);
        Self::new(clamped as u64).unwrap_or(Self::ZERO)
    }

    /// Whether `self` sits inside the slippage envelope of `reference` on `side`'s aggressive
    /// edge: at most `slippage_deci_bps` (a tenth of a basis point, as in [`Self::apply_slippage`])
    /// above `reference` for a Buy, at most that far below it for a Sell.
    #[inline]
    pub fn within_slippage_of(
        self,
        reference: PriceOfAtom,
        slippage_deci_bps: u16,
        side: OrderSide,
    ) -> bool {
        let worst_allowed = reference.apply_slippage(slippage_deci_bps, side);
        match side {
            OrderSide::Buy => self <= worst_allowed,
            OrderSide::Sell => self >= worst_allowed,
        }
    }

    /// Scale this price by `bps` basis points: `self * bps / 10_000`, truncating toward zero and
    /// saturating to [`Self::MAX`] on overflow. `bps == 10_000` returns `self` unchanged.
    #[inline]
    pub fn scale_bps(self, bps: u16) -> Self {
        // `self < 2^63` and `bps < 2^16`, so the product fits in u128 without overflow.
        let scaled = (self.to_u64() as u128) * (bps as u128) / 10_000;
        let clamped = scaled.min(Self::MAX_INTERN as u128);
        Self::new(clamped as u64).unwrap_or(Self::MAX)
    }
}

/// If the sum overflows, then `None` is returned.
impl Sum<PriceOfAtom> for Option<PriceOfAtom> {
    #[inline]
    fn sum<I: Iterator<Item = PriceOfAtom>>(mut iter: I) -> Self {
        iter.try_fold(PriceOfAtom::ZERO, |acc, x| acc.checked_add(x))
    }
}

impl Default for PriceOfAtom {
    #[inline(always)]
    fn default() -> Self {
        Self::ZERO
    }
}

/// Parse a raw atom-price integer, enforcing [`PriceOfAtom::MAX`].
impl FromStr for PriceOfAtom {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw: u64 = s.parse().map_err(|e| format!("invalid price: {e}"))?;
        Self::new(raw).ok_or_else(|| format!("price {raw} exceeds the maximum of {}", Self::MAX.0))
    }
}

// Hand-written to enforce the invariant: the raw price must not exceed `MAX_INTERN`.
//
// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for PriceOfAtom
where
    u64: SchemaRead<'de, C, Dst = u64>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let raw = <u64 as SchemaRead<'de, C>>::get(reader)?;
        let Some(price) = Self::new(raw) else {
            return Err(ReadError::Custom("price exceeds the maximum allowed value"));
        };
        dst.write(price);
        Ok(())
    }
}

/// Validating deserialize: reject raw values above [`PriceOfAtom::MAX`].
impl<'de> Deserialize<'de> for PriceOfAtom {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u64::deserialize(deserializer)?;
        Self::new(raw).ok_or_else(|| D::Error::custom("price exceeds the maximum allowed value"))
    }
}

/// Error for checked conversions out of unvalidated wire values: the raw price exceeds
/// [`PriceOfAtom::MAX`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("price exceeds the maximum allowed value")]
pub struct PriceExceedsMax;

// SAFETY: both `PriceOfAtom` and its raw form are `repr(transparent)` over `u64`, and
// `from_raw` (= `new`) returns the wrapped input unchanged, so `Some` implies the raw bytes are
// a valid `PriceOfAtom`.
unsafe impl Invariant for PriceOfAtom {
    type Raw = u64;

    #[inline]
    fn from_raw(raw: u64) -> Option<Self> {
        Self::new(raw)
    }
}

impl TryFrom<Wire<PriceOfAtom>> for PriceOfAtom {
    type Error = PriceExceedsMax;

    #[inline]
    fn try_from(raw: Wire<PriceOfAtom>) -> Result<Self, Self::Error> {
        raw.check().ok_or(PriceExceedsMax)
    }
}

/// A monetary amount measured in centi-cents, i.e. 10^{-4} dollars.
///
/// This is used for Cash, IMR, Equity, etc.
///
/// The value is any i64 and so will lie in [-2^63, 2^63) so can support amounts
/// up to ~ 900 trillion dollars.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Deserialize, Serialize)] // serde stuff
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(transparent)]
pub struct CentiCents(i64);

impl CentiCents {
    /// Create a CentiCents with value zero.
    pub const ZERO: Self = Self(0);

    /// Create a CentiCents with the given value.
    #[inline(always)]
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    /// Create a CentiCents from a cent amount.
    #[inline(always)]
    pub fn from_cents(cents: i64) -> Option<Self> {
        cents.checked_mul(100).map(Self::new)
    }

    /// Create a CentiCents from a dollar amount.
    #[inline(always)]
    pub fn from_dollars(dollars: i64) -> Option<Self> {
        dollars.checked_mul(CENTI_CENTS_PER_DOLLAR).map(Self::new)
    }

    /// Find the contained value.
    #[inline(always)]
    pub const fn value(self) -> i64 {
        self.0
    }

    #[inline(always)]
    pub fn is_zero(&self) -> bool {
        *self == Self::ZERO
    }

    #[inline(always)]
    pub fn is_pos(&self) -> bool {
        self.0 > 0
    }

    #[inline(always)]
    pub fn is_neg(&self) -> bool {
        self.0 < 0
    }

    /// Negate the position.
    #[inline(always)]
    pub fn checked_neg(&self) -> Result<CentiCents, AccountingError> {
        self.0
            .checked_neg()
            .map(CentiCents::new)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Halve the value of the centi-cents.
    ///
    /// Rounds down.
    #[inline(always)]
    pub fn halve(&self) -> Self {
        Self(self.0 >> 1)
    }

    /// `self / divisor`, rounded towards zero.
    ///
    /// An `i64` divided by a positive divisor cannot overflow.
    #[inline(always)]
    pub fn div_towards_zero(self, divisor: NonZeroU32) -> Self {
        Self(self.0 / i64::from(divisor.get()))
    }

    /// Checked addition of two CentiCents values.
    #[inline(always)]
    pub fn checked_add(&self, other: CentiCents) -> Result<Self, AccountingError> {
        self.0
            .checked_add(other.0)
            .map(Self)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked subtraction of two CentiCents values.
    #[inline(always)]
    pub fn checked_sub(&self, other: CentiCents) -> Result<Self, AccountingError> {
        self.0
            .checked_sub(other.0)
            .map(Self)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked addition of a non-negative amount.
    #[inline(always)]
    pub fn checked_add_unsigned(&self, other: UnsignedCentiCents) -> Result<Self, AccountingError> {
        self.checked_add(other.signed())
    }

    /// Checked subtraction of a non-negative amount.
    #[inline(always)]
    pub fn checked_sub_unsigned(&self, other: UnsignedCentiCents) -> Result<Self, AccountingError> {
        self.checked_sub(other.signed())
    }

    /// Saturating addition: clamps to `i64::MIN` / `i64::MAX` on overflow instead of erroring.
    #[inline(always)]
    pub fn saturating_add(self, other: CentiCents) -> Self {
        Self(self.0.saturating_add(other.0))
    }

    /// Saturating subtraction: clamps to `i64::MIN` / `i64::MAX` on overflow instead of erroring.
    #[inline(always)]
    pub fn saturating_sub(self, other: CentiCents) -> Self {
        Self(self.0.saturating_sub(other.0))
    }

    /// The magnitude of this amount at the precision of a [`Notional`].
    #[inline(always)]
    pub fn abs_notional(self) -> Notional {
        Notional(self.0.unsigned_abs() as u128 * CENTI_CENTS_IN_ATOM_PRICE_SCALE as u128)
    }
}

/// A non-negative [`CentiCents`].
///
/// The value lies in `[0, 2^63)`, so it always converts losslessly into a [`CentiCents`].
// `SchemaRead` (wincode) and `Deserialize` (serde) are hand-written to reject negatives.
#[derive(IntoBytes, KnownLayout, Immutable)] // zerocopy stuff; decoding goes through its `Invariant`
#[derive(
    Serialize, SchemaWrite, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash,
)]
#[serde(transparent)]
#[repr(transparent)]
pub struct UnsignedCentiCents(i64);

impl UnsignedCentiCents {
    pub const ZERO: Self = Self(0);

    pub const MAX: Self = Self(i64::MAX);

    /// Returns `None` if `value` is negative.
    #[inline(always)]
    pub const fn new(value: i64) -> Option<Self> {
        if value >= 0 { Some(Self(value)) } else { None }
    }

    /// Wrap a value known to be non-negative.
    ///
    /// This will panic if `value` is negative.
    #[inline(always)]
    pub const fn new_panicking(value: i64) -> Self {
        assert!(value >= 0, "expected a non-negative amount");
        Self(value)
    }

    /// Returns `None` if `value` is at least `2^63`.
    #[inline(always)]
    pub const fn from_u64(value: u64) -> Option<Self> {
        if value <= i64::MAX as u64 {
            Some(Self(value as i64))
        } else {
            None
        }
    }

    /// Create from a dollar amount. Returns `None` if `dollars` is negative or the scaled
    /// value overflows.
    #[inline(always)]
    pub fn from_dollars(dollars: i64) -> Option<Self> {
        dollars
            .checked_mul(CENTI_CENTS_PER_DOLLAR)
            .and_then(Self::new)
    }

    #[inline(always)]
    pub const fn value(self) -> i64 {
        // SAFETY: every constructor checks that the value is non-negative. Telling the
        // optimiser lets it drop sign and overflow checks downstream.
        unsafe { assert_unchecked(self.0 >= 0) };
        self.0
    }

    #[inline(always)]
    pub const fn to_u64(self) -> u64 {
        self.value() as u64
    }

    /// The amount as a signed [`CentiCents`].
    #[inline(always)]
    pub const fn signed(self) -> CentiCents {
        CentiCents(self.value())
    }

    /// The amount negated, as a signed [`CentiCents`]. Total: `-(2^63 - 1)` fits in an `i64`.
    #[inline(always)]
    pub const fn negated(self) -> CentiCents {
        CentiCents(-self.value())
    }

    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        self.value() == 0
    }

    /// Checked addition, erroring past [`Self::MAX`].
    #[inline(always)]
    pub fn checked_add(self, other: Self) -> Result<Self, AccountingError> {
        self.value()
            .checked_add(other.value())
            .map(Self)
            .ok_or(AccountingError::ValueOverflow)
    }

    /// Checked subtraction, erroring if `other > self`.
    #[inline(always)]
    pub fn checked_sub(self, other: Self) -> Result<Self, AccountingError> {
        // Both are non-negative, so the difference cannot overflow an `i64`; only the sign
        // can be wrong.
        Self::new(self.value() - other.value()).ok_or(AccountingError::IncorrectSign)
    }

    /// Saturating addition: clamps to [`Self::MAX`].
    #[inline(always)]
    pub fn saturating_add(self, other: Self) -> Self {
        Self(self.value().saturating_add(other.value()))
    }

    /// Saturating subtraction: clamps to zero.
    #[inline(always)]
    pub fn saturating_sub(self, other: Self) -> Self {
        Self(self.value().saturating_sub(other.value()).max(0))
    }

    /// `self / divisor`, rounded up.
    ///
    /// A non-negative value divided by a nonzero divisor cannot overflow.
    #[inline(always)]
    pub fn div_ceil(self, divisor: NonZeroU32) -> Self {
        Self(self.to_u64().div_ceil(u64::from(divisor.get())) as i64)
    }

    /// `self / divisor`, rounded down.
    ///
    /// A non-negative value divided by a nonzero divisor cannot overflow.
    #[inline(always)]
    pub fn div_floor(self, divisor: NonZeroU32) -> Self {
        Self(self.value() / i64::from(divisor.get()))
    }
}

impl From<UnsignedCentiCents> for CentiCents {
    #[inline(always)]
    fn from(amount: UnsignedCentiCents) -> Self {
        amount.signed()
    }
}

impl TryFrom<CentiCents> for UnsignedCentiCents {
    type Error = AccountingError;

    /// Errors with [`AccountingError::IncorrectSign`] if `amount` is negative.
    #[inline(always)]
    fn try_from(amount: CentiCents) -> Result<Self, AccountingError> {
        Self::new(amount.0).ok_or(AccountingError::IncorrectSign)
    }
}

/// If the sum overflows, then `None` is returned.
impl Sum<UnsignedCentiCents> for Option<UnsignedCentiCents> {
    #[inline]
    fn sum<I: Iterator<Item = UnsignedCentiCents>>(mut iter: I) -> Self {
        iter.try_fold(UnsignedCentiCents::ZERO, |acc, x| acc.checked_add(x).ok())
    }
}

// Hand-written to enforce the invariant: the raw value must not be negative.
//
// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for UnsignedCentiCents
where
    i64: SchemaRead<'de, C, Dst = i64>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let raw = <i64 as SchemaRead<'de, C>>::get(reader)?;
        let Some(amount) = Self::new(raw) else {
            return Err(ReadError::Custom("expected a non-negative amount"));
        };
        dst.write(amount);
        Ok(())
    }
}

/// Validating deserialize: reject negative values.
impl<'de> Deserialize<'de> for UnsignedCentiCents {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = i64::deserialize(deserializer)?;
        Self::new(raw).ok_or_else(|| D::Error::custom("expected a non-negative amount"))
    }
}

// SAFETY: `UnsignedCentiCents` is `repr(transparent)` over `i64`, so the layouts are identical,
// and `from_raw` (= `new`) returns the wrapped input unchanged, so `Some` implies the raw bytes
// are a valid `UnsignedCentiCents`.
unsafe impl Invariant for UnsignedCentiCents {
    type Raw = i64;

    #[inline]
    fn from_raw(raw: i64) -> Option<Self> {
        Self::new(raw)
    }
}

/// Milli-basis points (1 milli-bps = 0.001 bps = 0.00001%, i.e. 10^-7): the fixed-point
/// representation shared by all funding-related rates, including config quotes (interest rate, rate
/// caps), computed funding rates, and premium indices. A raw value of
/// [`Self::UNITS_PER_ONE`] represents 1.0 (100%).
///
/// The decimal scale keeps quoted values exact (e.g. the hourly interest quote of 0.00125% is
/// exactly 125 milli-bps), where whole basis points are too coarse.
///
/// Role-specific aliases: [`FundingRate`], [`PremiumIndex`].
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy
#[derive(Deserialize, Serialize)] // serde
#[derive(SchemaRead, SchemaWrite)] // wincode
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(transparent)]
pub struct MilliBps(i32);

impl MilliBps {
    /// Milli-basis points per 1.0 (100%): 10,000 bps × 1,000.
    pub const UNITS_PER_ONE: i32 = 10_000_000;

    pub const ZERO: Self = Self(0);

    /// 1.0 (100%).
    pub const ONE: Self = Self(Self::UNITS_PER_ONE);

    #[inline(always)]
    pub const fn new(raw: i32) -> Self {
        Self(raw)
    }

    #[inline(always)]
    pub const fn value(self) -> i32 {
        self.0
    }

    /// A whole number of basis points, as milli-basis points. Panics if the scaled value
    /// overflows `i32` (|bps| ≥ ~2.1M, far outside any rate this type represents).
    #[inline(always)]
    pub const fn from_bps(bps: i32) -> Self {
        match bps.checked_mul(1_000) {
            Some(raw) => Self(raw),
            None => panic!("whole-bps value overflows i32 at milli-bps scale"),
        }
    }

    /// Create from a fractional value `numerator / denominator`, converting to milli-basis
    /// points with truncation toward zero.
    ///
    /// Returns [`AccountingError::DivisionByZero`] if `denominator` is zero, or
    /// [`AccountingError::ValueOverflow`] if the scaled quotient does not fit in `i32`
    /// (|ratio| ≥ ~214.7, i.e. ~21,470%).
    pub fn from_ratio(numerator: i64, denominator: i64) -> Result<Self, AccountingError> {
        if denominator == 0 {
            return Err(AccountingError::DivisionByZero);
        }
        // numerator (i64) × UNITS_PER_ONE (10^7 < 2^24) fits comfortably in i128 (worst case
        // ~2^87), and dividing by a non-zero i64 cannot trigger the i128::MIN / -1 overflow
        // case, so plain `*` and `/` are safe here.
        let scaled = numerator as i128 * Self::UNITS_PER_ONE as i128;
        let raw = scaled / denominator as i128;
        i32::try_from(raw)
            .map(Self)
            .map_err(|_| AccountingError::ValueOverflow)
    }

    /// Compute the funding payment for a position at a given mark price, treating `self` as a
    /// funding rate.
    ///
    /// Convention: positive rate means longs pay shorts.
    /// - Long (positive size) + positive rate → negative payment (debit).
    /// - Short (negative size) + positive rate → positive payment (credit).
    ///
    /// Integer division truncates toward zero.
    ///
    /// Returns `None` on theoretical i64 overflow (should not happen with realistic values).
    pub fn compute_payment(
        self,
        position_size: SignedQuantityOfAtoms,
        mark_price: PriceOfAtom,
    ) -> Option<CentiCents> {
        let signed_notional_cc =
            position_size.compute_signed_notional_value_in_centicents(mark_price)?;

        // Integer division truncates toward zero, keeping longs and shorts symmetric (a
        // floor-style rounding would debit longs more than it credits shorts).
        let payment =
            -(signed_notional_cc.value() as i128 * self.0 as i128) / Self::UNITS_PER_ONE as i128;
        i64::try_from(payment).ok().map(CentiCents::new)
    }
}

/// The funding rate for a perpetual asset, in [`MilliBps`].
///
/// Convention: positive rate means longs pay shorts; see [`MilliBps::compute_payment`].
pub type FundingRate = MilliBps;

/// The premium index (PI) for a perpetual asset: measures how far the perp's
/// mark price deviates from the underlying index price. In [`MilliBps`].
///
/// Sampled every funding interval and accumulated into a TWAP that feeds the
/// funding rate calculation.
pub type PremiumIndex = MilliBps;

/// The current position in the given asset in number of atoms.
///
/// Can be any value in [-2^63, 2^63)
pub type Position = SignedQuantityOfAtoms;

/// The change in position from a trade.
///
/// Can be any value in [-2^63, 2^63)
pub type PositionChange = SignedQuantityOfAtoms;

/// The profit and loss (PnL) in cash terms from a trade.
///
/// PnL is measured in centi-cents, i.e. 10^{-4} dollars.
///
/// Can be any value in [-2^63, 2^63)
pub type CashPnL = CentiCents;

/// Errors that can occur during accounting operations.
#[derive(Debug, Error, Copy, Clone, PartialEq, Eq)]
pub enum AccountingError {
    #[error("Value overflow")]
    ValueOverflow,
    #[error("Value underflow")]
    ValueUnderflow,
    #[error("Incorrect sign")]
    IncorrectSign,
    #[error("Division by zero")]
    DivisionByZero,
    #[error("Invalid Input")]
    InvalidInput,
}

/// Compute the profit or loss (PnL) from exiting a position of given size at price `exit_price`
/// if it was originally entered at average price `entry_price`.
///
/// Explicitly, PnL is given by (exit_price - entry_price) * size.
#[inline]
pub fn pnl(
    entry_price: PriceOfAtom,
    exit_price: PriceOfAtom,
    size: SignedQuantityOfAtoms,
) -> Result<CashPnL, AccountingError> {
    // To sanity check the above formula, note that if the original position is long
    // then size > 0 and so this is positive if exit_price > entry_price, i.e. the
    // price has gone up.

    // First we compute the pnl in units of (10^{-16} dollars * atoms).
    // Prices are always < 2^63 so the is no risk of overflow here.
    let price_diff = exit_price.price_difference(entry_price);
    let pnl = (price_diff as i128) * (size.0 as i128);

    // Then we convert to centi-cents by dividing by 10^{12}.
    divide_i128_by_1e12_into_i64(pnl)
        .map(CentiCents::new)
        .ok_or(AccountingError::ValueOverflow)
}

#[cfg(test)]
mod tests {
    use crate::test_codec::{decode, encode};

    use super::*;

    #[test]
    fn quantities_sum_to_their_total_or_report_the_overflow() {
        let sum = |sizes: &[u64]| {
            sizes
                .iter()
                .map(|&size| QuantityOfAtoms::new(size))
                .sum::<Result<QuantityOfAtoms, AccountingError>>()
        };

        assert_eq!(sum(&[]), Ok(QuantityOfAtoms::ZERO));
        assert_eq!(sum(&[3, 4, 5]), Ok(QuantityOfAtoms::new(12)));
        assert_eq!(sum(&[u64::MAX - 1, 1]), Ok(QuantityOfAtoms::new(u64::MAX)));
        assert!(sum(&[u64::MAX, 1]).is_err());
    }

    #[test]
    fn milli_bps_from_ratio_truncates_toward_zero() {
        // 1/3 = 33.33..% → 3,333,333.3 milli-bps, truncated symmetrically for both signs.
        assert_eq!(
            MilliBps::from_ratio(1, 3).unwrap(),
            MilliBps::new(3_333_333)
        );
        assert_eq!(
            MilliBps::from_ratio(-1, 3).unwrap(),
            MilliBps::new(-3_333_333)
        );
        assert_eq!(
            MilliBps::from_ratio(1, 1).unwrap(),
            MilliBps::new(MilliBps::UNITS_PER_ONE)
        );
    }

    #[test]
    fn milli_bps_from_ratio_rejects_degenerate_inputs() {
        assert_eq!(
            MilliBps::from_ratio(1, 0),
            Err(AccountingError::DivisionByZero)
        );
        // |ratio| ≥ ~214.7 overflows the i32 raw representation.
        assert_eq!(
            MilliBps::from_ratio(215, 1),
            Err(AccountingError::ValueOverflow)
        );
    }

    /// Simple helper function to make test logic more concise.
    ///
    /// Assumes that it will never fail (and if it does then the test will also fail)
    fn price_of_atom(v: u64) -> PriceOfAtom {
        PriceOfAtom::new(v).unwrap_or_else(|| panic!("Failed to create a PriceOfAtom from {}", v))
    }

    #[test]
    fn median3_picks_the_middle_value() {
        let p = price_of_atom;
        assert_eq!(PriceOfAtom::median3(p(1), p(2), p(3)), p(2));
        assert_eq!(PriceOfAtom::median3(p(3), p(1), p(2)), p(2));
        assert_eq!(PriceOfAtom::median3(p(5), p(5), p(7)), p(5));
        assert_eq!(PriceOfAtom::median3(p(5), p(5), p(5)), p(5));
    }

    #[test]
    fn test_position_in_atoms_new() {
        let pos = SignedQuantityOfAtoms::new(100);
        assert_eq!(pos.0, 100);

        let pos = SignedQuantityOfAtoms::new(-100);
        assert_eq!(pos.0, -100);
    }

    #[test]
    fn round_towards_zero_to_multiple_of_truncates_both_signs() {
        let step = NonZeroQuantity::from_non_zero_u64(100);
        let r = |v: i64| SignedQuantityOfAtoms::new(v).round_towards_zero_to_multiple_of(step);
        assert_eq!(r(950), SignedQuantityOfAtoms::new(900));
        assert_eq!(r(-950), SignedQuantityOfAtoms::new(-900));
        assert_eq!(r(900), SignedQuantityOfAtoms::new(900));
        assert_eq!(r(-900), SignedQuantityOfAtoms::new(-900));
        assert_eq!(r(99), SignedQuantityOfAtoms::ZERO);
        assert_eq!(r(-99), SignedQuantityOfAtoms::ZERO);
        assert_eq!(r(0), SignedQuantityOfAtoms::ZERO);
    }

    #[test]
    fn round_up_to_multiple_of_rounds_up() {
        let step = NonZeroQuantity::from_non_zero_u64(100);
        let r = |v: u64| QuantityOfAtoms::new(v).round_up_to_multiple_of(step);
        assert_eq!(r(901), Some(QuantityOfAtoms::new(1000)));
        assert_eq!(r(900), Some(QuantityOfAtoms::new(900)));
        assert_eq!(r(1), Some(QuantityOfAtoms::new(100)));
        assert_eq!(r(0), Some(QuantityOfAtoms::ZERO));
        // Rounding up near the top of the range overflows.
        assert_eq!(r(u64::MAX - 1), None);
    }

    #[test]
    fn price_of_atom_from_str_enforces_the_range() {
        assert_eq!(
            "12345".parse::<PriceOfAtom>(),
            Ok(PriceOfAtom::new(12_345).unwrap())
        );
        assert_eq!(
            PriceOfAtom::MAX.0.to_string().parse::<PriceOfAtom>(),
            Ok(PriceOfAtom::MAX)
        );
        assert!(
            (PriceOfAtom::MAX.0 + 1)
                .to_string()
                .parse::<PriceOfAtom>()
                .is_err()
        );
        assert!("not a price".parse::<PriceOfAtom>().is_err());
        assert!("-1".parse::<PriceOfAtom>().is_err());
    }

    #[test]
    fn price_of_atom_deserialize_enforces_the_range() {
        assert_eq!(
            serde_json::from_str::<PriceOfAtom>("12345").unwrap(),
            PriceOfAtom::new(12_345).unwrap()
        );
        assert_eq!(
            serde_json::from_str::<PriceOfAtom>(&PriceOfAtom::MAX.0.to_string()).unwrap(),
            PriceOfAtom::MAX
        );
        let over_max = (PriceOfAtom::MAX.0 + 1).to_string();
        assert!(serde_json::from_str::<PriceOfAtom>(&over_max).is_err());
        // Map keys deserialize through serde_json's string-keyed path; the bound must hold
        // there too.
        let keyed = format!("{{\"{over_max}\": 1}}");
        assert!(
            serde_json::from_str::<std::collections::BTreeMap<PriceOfAtom, u64>>(&keyed).is_err()
        );
    }

    #[test]
    fn decode_rejects_out_of_range_price() {
        // Craft the on-wire form of an out-of-range price by encoding the raw u64 directly:
        // a newtype encodes as its single field, so this reproduces the `PriceOfAtom` layout.
        let bytes = encode(&(PriceOfAtom::MAX.0 + 1));
        let result: Result<PriceOfAtom, _> = decode(&bytes);
        assert!(
            matches!(result, Err(ReadError::Custom(_))),
            "expected ReadError::Custom, got {result:?}"
        );

        // The boundary value itself round-trips.
        let bytes = encode(&PriceOfAtom::MAX);
        assert_eq!(decode::<PriceOfAtom>(&bytes).unwrap(), PriceOfAtom::MAX);
    }

    #[test]
    fn price_round_down_to_multiple_of_floors() {
        let tick = NonZeroPrice::from_non_zero_u64(100);
        let r = |v: u64| PriceOfAtom::new(v).unwrap().round_down_to_multiple_of(tick);
        assert_eq!(r(950), PriceOfAtom::new(900).unwrap());
        assert_eq!(r(900), PriceOfAtom::new(900).unwrap());
        assert_eq!(r(99), PriceOfAtom::ZERO);
        assert_eq!(r(0), PriceOfAtom::ZERO);
    }

    #[test]
    fn price_round_up_to_multiple_of_ceils() {
        let tick = NonZeroPrice::from_non_zero_u64(100);
        let r = |v: u64| PriceOfAtom::new(v).unwrap().round_up_to_multiple_of(tick);
        assert_eq!(r(901), Some(PriceOfAtom::new(1000).unwrap()));
        assert_eq!(r(900), Some(PriceOfAtom::new(900).unwrap()));
        assert_eq!(r(1), Some(PriceOfAtom::new(100).unwrap()));
        assert_eq!(r(0), Some(PriceOfAtom::ZERO));
        // Rounding up past the representable range returns None rather than wrapping.
        assert_eq!(PriceOfAtom::MAX.round_up_to_multiple_of(tick), None);
    }

    #[test]
    fn round_to_tick_is_passive_and_floored() {
        let tick = NonZeroPrice::from_non_zero_u64(100);
        let r = |v: u64, side| PriceOfAtom::new(v).unwrap().round_to_tick(tick, side).get();
        // Down for a buy, up for a sell; on-tick values pass through.
        assert_eq!(r(950, OrderSide::Buy), PriceOfAtom::new(900).unwrap());
        assert_eq!(r(950, OrderSide::Sell), PriceOfAtom::new(1000).unwrap());
        assert_eq!(r(900, OrderSide::Buy), PriceOfAtom::new(900).unwrap());
        assert_eq!(r(900, OrderSide::Sell), PriceOfAtom::new(900).unwrap());
        // Never below one tick, whichever way the rounding went.
        assert_eq!(r(0, OrderSide::Buy), tick.get());
        assert_eq!(r(0, OrderSide::Sell), tick.get());
        assert_eq!(r(1, OrderSide::Buy), tick.get());
        assert_eq!(r(1, OrderSide::Sell), tick.get());
        // A sell that cannot round up without overflowing rounds down instead.
        let top = PriceOfAtom::MAX.round_to_tick(tick, OrderSide::Sell).get();
        assert!(top <= PriceOfAtom::MAX);
        assert!(top.is_multiple_of(tick.get()));
        assert!(PriceOfAtom::MAX.0 - top.0 < tick.get().0);
    }

    #[test]
    fn price_round_to_nearest_multiple_of_rounds_half_to_even() {
        let tick = NonZeroPrice::from_non_zero_u64(100);
        let r = |v: u64| {
            PriceOfAtom::new(v)
                .unwrap()
                .round_to_nearest_multiple_of(tick)
        };
        assert_eq!(r(900), PriceOfAtom::new(900).unwrap()); // exact multiple unchanged
        assert_eq!(r(949), PriceOfAtom::new(900).unwrap()); // below half rounds down
        assert_eq!(r(951), PriceOfAtom::new(1000).unwrap()); // above half rounds up
        assert_eq!(r(0), PriceOfAtom::ZERO);

        // Exact ties round to the even multiple, not always up.
        assert_eq!(r(850), PriceOfAtom::new(800).unwrap()); // 8 ticks (even) → stay
        assert_eq!(r(950), PriceOfAtom::new(1000).unwrap()); // 9 ticks (odd) → up to 10
        assert_eq!(r(1150), PriceOfAtom::new(1200).unwrap()); // 11 ticks (odd) → up to 12
        assert_eq!(r(50), PriceOfAtom::ZERO); // 0 ticks (even) → stay at zero

        // When rounding up would exceed the representable range, fall back to rounding down
        // (MAX's remainder against this tick is past the halfway point, so nearest wants up).
        let big_tick = NonZeroPrice::from_non_zero_u64(1_000_000_000);
        assert_eq!(
            PriceOfAtom::MAX.round_to_nearest_multiple_of(big_tick),
            PriceOfAtom::MAX.round_down_to_multiple_of(big_tick)
        );
    }

    #[test]
    fn test_compute_notional_value() {
        let pos = SignedQuantityOfAtoms::new(1000);
        let price = PriceOfAtom::new(500).unwrap();
        assert_eq!(pos.compute_notional_value(price), Notional::new(500_000));
    }

    #[test]
    fn a_notional_encodes_exactly_as_its_raw_value() {
        // Retyping a persisted `u128` notional as `Notional` leaves its bytes unchanged.
        for raw in [0, 1, 127, 128, 1 << 70, u128::MAX] {
            let notional = Notional::new(raw);
            assert_eq!(encode(&notional), encode(&raw));
            assert_eq!(decode::<Notional>(&encode(&raw)).unwrap(), notional);
            assert_eq!(
                serde_json::to_string(&notional).unwrap(),
                serde_json::to_string(&raw).unwrap()
            );
        }
    }

    #[test]
    fn a_cash_amount_converts_to_a_notional_and_back() {
        let amount = UnsignedCentiCents::new_panicking(7);
        let notional = Notional::from(amount);
        assert_eq!(
            notional,
            Notional::new(7 * u128::from(CENTI_CENTS_IN_ATOM_PRICE_SCALE))
        );
        assert_eq!(notional.to_centi_cents(), Ok(amount));
        assert_eq!(CentiCents::new(-7).abs_notional(), notional);
        assert_eq!(
            Notional::from(UnsignedCentiCents::MAX).to_centi_cents(),
            Ok(UnsignedCentiCents::MAX)
        );
        assert!(Notional::new(u128::MAX).to_centi_cents().is_err());
    }

    #[test]
    fn a_notional_covers_whole_atoms_at_a_price() {
        let price = PriceOfAtom::new(100).unwrap();
        assert_eq!(
            Notional::new(250).whole_atoms_at(price),
            Some(QuantityOfAtoms::new(2))
        );
        assert_eq!(Notional::new(250).whole_atoms_at(PriceOfAtom::ZERO), None);
        // More atoms than a quantity holds.
        let one = PriceOfAtom::new(1).unwrap();
        assert_eq!(
            Notional::new(u128::from(u64::MAX) + 1).whole_atoms_at(one),
            None
        );
    }

    #[test]
    fn an_unsigned_amount_encodes_exactly_as_the_signed_one() {
        // UnsignedCentiCents uses the same signed i64 wire representation as CentiCents.
        for value in [0, 1, 63, 64, 1 << 40, i64::MAX] {
            let amount = UnsignedCentiCents::new(value).unwrap();
            assert_eq!(encode(&amount), encode(&CentiCents::new(value)));
            assert_eq!(
                decode::<UnsignedCentiCents>(&encode(&amount)).unwrap(),
                amount
            );
            assert_eq!(amount.as_bytes(), CentiCents::new(value).as_bytes());
            assert_eq!(
                serde_json::to_string(&amount).unwrap(),
                serde_json::to_string(&CentiCents::new(value)).unwrap()
            );
        }
    }

    #[test]
    fn an_unsigned_amount_refuses_negatives_at_every_entry() {
        assert_eq!(UnsignedCentiCents::new(-1), None);
        assert_eq!(UnsignedCentiCents::from_u64(1 << 63), None);
        assert_eq!(
            UnsignedCentiCents::try_from(CentiCents::new(-1)),
            Err(AccountingError::IncorrectSign)
        );
        assert!(decode::<UnsignedCentiCents>(&encode(&CentiCents::new(-1))).is_err());
        assert!(serde_json::from_str::<UnsignedCentiCents>("-1").is_err());
        assert_eq!(<UnsignedCentiCents as Invariant>::from_raw(-1), None);
    }

    #[test]
    fn unsigned_arithmetic_stays_in_range() {
        let one = UnsignedCentiCents::new_panicking(1);
        assert_eq!(
            UnsignedCentiCents::MAX.checked_add(one),
            Err(AccountingError::ValueOverflow)
        );
        assert_eq!(
            UnsignedCentiCents::ZERO.checked_sub(one),
            Err(AccountingError::IncorrectSign)
        );
        assert_eq!(
            UnsignedCentiCents::MAX.saturating_add(one),
            UnsignedCentiCents::MAX
        );
        assert_eq!(
            UnsignedCentiCents::ZERO.saturating_sub(one),
            UnsignedCentiCents::ZERO
        );
        assert_eq!(
            UnsignedCentiCents::new_panicking(7).div_ceil(NonZeroU32::new(2).unwrap()),
            UnsignedCentiCents::new_panicking(4)
        );
        assert_eq!(
            UnsignedCentiCents::MAX.negated(),
            CentiCents::new(-i64::MAX)
        );
    }

    #[test]
    fn test_compute_notional_value_in_centicents() {
        let pos = SignedQuantityOfAtoms::new(1_000_000_000_000);
        let price = PriceOfAtom::new(1_000_000_000_000).unwrap();
        let result = pos.compute_notional_value_in_centicents(price);
        assert_eq!(result, UnsignedCentiCents::new(1_000_000_000_000));
    }

    #[test]
    fn test_compute_notional_value_in_centicents_large() {
        let pos = SignedQuantityOfAtoms::new(1 << 62);
        let price = PriceOfAtom::new(1_000_000_000_000 << 2).unwrap();
        let result = pos.compute_notional_value_in_centicents(price);
        assert_eq!(result, None);
    }

    #[test]
    fn test_quantity_compute_notional_value_in_centicents() {
        let qty = QuantityOfAtoms::new(1_000_000_000_000);
        let price = PriceOfAtom::new(1_000_000_000_000).unwrap();
        let result = qty.compute_notional_value_in_centicents(price);
        assert_eq!(result, UnsignedCentiCents::new(1_000_000_000_000));
    }

    #[test]
    fn an_average_price_inverts_the_notional_and_rounds_down() {
        let qty = QuantityOfAtoms::new(5);
        let price = PriceOfAtom::new(104).unwrap();
        assert_eq!(
            qty.average_price(qty.compute_notional_value(price)),
            Some(price)
        );
        assert_eq!(qty.average_price(Notional::new(524)), Some(price));

        assert_eq!(
            QuantityOfAtoms::ZERO.average_price(Notional::new(524)),
            None
        );
        // One atom carrying more than the largest price has no price.
        let too_large = u128::from(PriceOfAtom::MAX.to_u64()) + 1;
        let one = QuantityOfAtoms::new(1);
        assert_eq!(one.average_price(Notional::new(too_large)), None);
        assert_eq!(
            one.average_price(Notional::new(too_large - 1)),
            Some(PriceOfAtom::MAX)
        );
    }

    #[test]
    fn a_half_up_average_price_rounds_to_the_nearest_unit() {
        let qty = QuantityOfAtoms::new(4);
        let price = |p| PriceOfAtom::new(p).unwrap();
        assert_eq!(
            qty.average_price_half_up(Notional::new(401)),
            Some(price(100))
        );
        assert_eq!(
            qty.average_price_half_up(Notional::new(402)),
            Some(price(101))
        );
        assert_eq!(
            qty.average_price_half_up(Notional::new(403)),
            Some(price(101))
        );
        assert_eq!(
            QuantityOfAtoms::ZERO.average_price_half_up(Notional::new(1)),
            None
        );
    }

    #[test]
    fn test_price_of_atom_new() {
        assert!(PriceOfAtom::new((1 << 63) - 1) == Some(PriceOfAtom((1 << 63) - 1)));
        assert!(PriceOfAtom::new(1 << 63).is_none());
        assert!(PriceOfAtom::new(0) == Some(PriceOfAtom(0)));
    }

    #[test]
    fn test_price_of_atom_new_unchecked() {
        unsafe {
            assert!(PriceOfAtom::new_unchecked((1 << 63) - 1) == PriceOfAtom((1 << 63) - 1));
            assert!(PriceOfAtom::new_unchecked(0) == PriceOfAtom(0));
        }
    }

    #[test]
    fn test_price_of_atom_add() {
        assert_eq!(
            price_of_atom(1).checked_add(price_of_atom(2)),
            Some(price_of_atom(3))
        );
    }

    #[test]
    fn test_price_of_atom_add_overflow() {
        assert_eq!(PriceOfAtom::MAX.checked_add(price_of_atom(1)), None);
    }

    #[test]
    fn test_price_of_atom_difference() {
        assert_eq!(price_of_atom(2).price_difference(price_of_atom(1)), 1);
    }

    #[test]
    fn test_price_of_atom_sum() {
        assert_eq!(
            [price_of_atom(1), price_of_atom(2), price_of_atom(3)]
                .into_iter()
                .sum::<Option<PriceOfAtom>>(),
            Some(price_of_atom(6))
        );
    }

    #[test]
    fn test_price_of_atom_sum_overflow() {
        assert_eq!(
            [price_of_atom(1), price_of_atom(2), PriceOfAtom::MAX]
                .into_iter()
                .sum::<Option<PriceOfAtom>>(),
            None
        );
    }

    #[test]
    fn test_price_of_atom_mean() {
        assert_eq!(
            PriceOfAtom::mean(&[price_of_atom(1), price_of_atom(2), price_of_atom(3)]),
            price_of_atom(2)
        );
    }

    #[test]
    fn test_price_of_atom_mean_giant() {
        assert_eq!(
            PriceOfAtom::mean(&[PriceOfAtom::MAX, PriceOfAtom::MAX]),
            PriceOfAtom::MAX
        );
    }

    #[test]
    fn test_centi_cents_new() {
        let cc = CentiCents::new(12345);
        assert_eq!(cc.0, 12345);
    }

    /// A sum of notionals rounds once: two positions whose notionals are each under a
    /// centi-cent add up to one.
    #[test]
    fn a_signed_notional_sum_rounds_once() {
        let half_a_centi_cent = PriceOfAtom::new(CENTI_CENTS_IN_ATOM_PRICE_SCALE / 2).unwrap();
        let half = SignedQuantityOfAtoms::new(1).compute_signed_notional(half_a_centi_cent);
        assert_eq!(half.to_centi_cents(), Ok(CentiCents::ZERO));
        assert_eq!(
            half.checked_add(half)
                .and_then(SignedNotional::to_centi_cents),
            Ok(CentiCents::new(1))
        );
        let short = SignedQuantityOfAtoms::new(-3).compute_signed_notional(half_a_centi_cent);
        assert_eq!(short.to_centi_cents(), Ok(CentiCents::new(-1)));
        let max = SignedQuantityOfAtoms::new(i64::MAX).compute_signed_notional(PriceOfAtom::MAX);
        assert_eq!(max.to_centi_cents(), Err(AccountingError::ValueOverflow));
    }

    // ── abs_max tests ──────────────────────────────────────────────────

    #[test]
    fn test_abs_max_both_positive() {
        let a = SignedQuantityOfAtoms::new(10);
        let b = SignedQuantityOfAtoms::new(20);
        assert_eq!(a.abs_max(b), b);
        assert_eq!(b.abs_max(a), b);
    }

    #[test]
    fn test_abs_max_both_negative() {
        let a = SignedQuantityOfAtoms::new(-10);
        let b = SignedQuantityOfAtoms::new(-20);
        assert_eq!(a.abs_max(b), b);
        assert_eq!(b.abs_max(a), b);
    }

    #[test]
    fn test_abs_max_mixed_signs() {
        let pos = SignedQuantityOfAtoms::new(5);
        let neg = SignedQuantityOfAtoms::new(-15);
        assert_eq!(pos.abs_max(neg), neg);
        assert_eq!(neg.abs_max(pos), neg);
    }

    #[test]
    fn test_abs_max_tie_favours_self() {
        let a = SignedQuantityOfAtoms::new(10);
        let b = SignedQuantityOfAtoms::new(-10);
        // Tie: self wins
        assert_eq!(a.abs_max(b), a);
        assert_eq!(b.abs_max(a), b);
    }

    #[test]
    fn test_abs_max_with_zero() {
        let zero = SignedQuantityOfAtoms::ZERO;
        let pos = SignedQuantityOfAtoms::new(7);
        let neg = SignedQuantityOfAtoms::new(-3);
        assert_eq!(zero.abs_max(zero), zero);
        assert_eq!(zero.abs_max(pos), pos);
        assert_eq!(pos.abs_max(zero), pos);
        assert_eq!(zero.abs_max(neg), neg);
        assert_eq!(neg.abs_max(zero), neg);
    }

    #[test]
    fn test_abs_max_extreme_values() {
        let max = SignedQuantityOfAtoms::new(i64::MAX);
        let min = SignedQuantityOfAtoms::new(i64::MIN);
        // |i64::MIN| = i64::MAX + 1, so MIN has the larger absolute value
        assert_eq!(max.abs_max(min), min);
        assert_eq!(min.abs_max(max), min);
    }

    // ── checked arithmetic wrappers ────────────────────────────────────
    // One-line delegations to the std checked ops: each test pins the
    // delegation target, operand order, and the None → error mapping.

    #[test]
    fn signed_quantity_checked_ops_delegate_correctly() {
        let a = SignedQuantityOfAtoms::new(10);
        let b = SignedQuantityOfAtoms::new(3);
        assert_eq!(a.checked_add(b).unwrap(), SignedQuantityOfAtoms::new(13));
        assert_eq!(a.checked_sub(b).unwrap(), SignedQuantityOfAtoms::new(7));
        assert!(matches!(
            SignedQuantityOfAtoms::new(i64::MAX).checked_add(SignedQuantityOfAtoms::new(1)),
            Err(AccountingError::ValueOverflow)
        ));
        assert!(matches!(
            SignedQuantityOfAtoms::new(i64::MIN).checked_sub(SignedQuantityOfAtoms::new(1)),
            Err(AccountingError::ValueOverflow)
        ));
    }

    #[test]
    fn signed_quantity_checked_unsigned_ops_delegate_correctly() {
        let a = SignedQuantityOfAtoms::new(-10);
        let b = QuantityOfAtoms::new(3);
        assert_eq!(
            a.checked_add_unsigned(b).unwrap(),
            SignedQuantityOfAtoms::new(-7)
        );
        assert_eq!(
            a.checked_sub_unsigned(b).unwrap(),
            SignedQuantityOfAtoms::new(-13)
        );
        // The full u64 range is usable: i64::MIN + u64::MAX = i64::MAX and
        // i64::MAX - u64::MAX = i64::MIN.
        assert_eq!(
            SignedQuantityOfAtoms::new(i64::MIN)
                .checked_add_unsigned(QuantityOfAtoms::new(u64::MAX))
                .unwrap(),
            SignedQuantityOfAtoms::new(i64::MAX)
        );
        assert_eq!(
            SignedQuantityOfAtoms::new(i64::MAX)
                .checked_sub_unsigned(QuantityOfAtoms::new(u64::MAX))
                .unwrap(),
            SignedQuantityOfAtoms::new(i64::MIN)
        );
        assert!(matches!(
            SignedQuantityOfAtoms::new(i64::MAX).checked_add_unsigned(QuantityOfAtoms::new(1)),
            Err(AccountingError::ValueOverflow)
        ));
        assert!(matches!(
            SignedQuantityOfAtoms::new(i64::MIN).checked_sub_unsigned(QuantityOfAtoms::new(1)),
            Err(AccountingError::ValueOverflow)
        ));
    }

    #[test]
    fn quantity_checked_ops_delegate_correctly() {
        let a = QuantityOfAtoms::new(10);
        let b = QuantityOfAtoms::new(3);
        assert_eq!(a.checked_add(b).unwrap(), QuantityOfAtoms::new(13));
        assert_eq!(a.checked_sub(b).unwrap(), QuantityOfAtoms::new(7));
        assert!(matches!(
            QuantityOfAtoms::new(u64::MAX).checked_add(QuantityOfAtoms::new(1)),
            Err(AccountingError::ValueOverflow)
        ));
        assert!(matches!(
            b.checked_sub(a),
            Err(AccountingError::ValueOverflow)
        ));
    }

    #[test]
    fn quantity_checked_signed_ops_delegate_correctly() {
        let q = QuantityOfAtoms::new(10);
        assert_eq!(
            q.checked_add_signed(SignedQuantityOfAtoms::new(-3))
                .unwrap(),
            QuantityOfAtoms::new(7)
        );
        assert_eq!(
            q.checked_sub_signed(SignedQuantityOfAtoms::new(-3))
                .unwrap(),
            QuantityOfAtoms::new(13)
        );
        // Both a would-be-negative result and u64 overflow map to ValueOverflow.
        assert!(matches!(
            q.checked_add_signed(SignedQuantityOfAtoms::new(-11)),
            Err(AccountingError::ValueOverflow)
        ));
        assert!(matches!(
            q.checked_sub_signed(SignedQuantityOfAtoms::new(11)),
            Err(AccountingError::ValueOverflow)
        ));
        assert!(matches!(
            QuantityOfAtoms::new(u64::MAX).checked_sub_signed(SignedQuantityOfAtoms::new(-1)),
            Err(AccountingError::ValueOverflow)
        ));
    }

    #[test]
    fn centi_cents_checked_ops_delegate_correctly() {
        let a = CentiCents::new(10);
        let b = CentiCents::new(3);
        assert_eq!(a.checked_add(b).unwrap(), CentiCents::new(13));
        assert_eq!(a.checked_sub(b).unwrap(), CentiCents::new(7));
        assert!(matches!(
            CentiCents::new(i64::MAX).checked_add(CentiCents::new(1)),
            Err(AccountingError::ValueOverflow)
        ));
        assert!(matches!(
            CentiCents::new(i64::MIN).checked_sub(CentiCents::new(1)),
            Err(AccountingError::ValueOverflow)
        ));
    }

    #[test]
    fn centi_cents_is_pos_excludes_zero_and_negative() {
        assert!(CentiCents::new(1).is_pos());
        assert!(!CentiCents::ZERO.is_pos());
        assert!(!CentiCents::new(-1).is_pos());
    }

    #[test]
    fn price_of_atom_checked_sub_delegates_correctly() {
        let a = price_of_atom(10);
        let b = price_of_atom(3);
        assert_eq!(a.checked_sub(b), Some(price_of_atom(7)));
        assert_eq!(b.checked_sub(a), None);
    }
}
