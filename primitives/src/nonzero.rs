//! Nonzero variants of `QuantityOfAtoms`, `SignedQuantityOfAtoms`, `PriceOfAtom`,
//! `UnsignedCentiCents` and the vault's `Shares`.

use std::hint::assert_unchecked;
use std::mem::MaybeUninit;
use std::num::{NonZeroI64, NonZeroU64};
use std::ops::Neg;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wincode::config::Config;
use wincode::error::ReadError;
use wincode::io::Reader;
use wincode::{ReadResult, SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout};

use crate::common::OrderSide;
use crate::invariant::Invariant;
use crate::price_and_positions::{
    AccountingError, CentiCents, PriceOfAtom, QuantityOfAtoms, SignedQuantityOfAtoms,
    UnsignedCentiCents,
};
use crate::vault::Shares;

/// The value a nonzero witness was asked to wrap was zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("expected a nonzero value")]
pub struct ZeroValue;

/// The value a [`NonZeroSignedQuantity`] was asked to wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidSignedQuantity {
    #[error("expected a nonzero value")]
    Zero,
    /// `i64::MIN`.
    #[error("expected a signed quantity whose magnitude fits in an i64")]
    Unrepresentable,
}

/// A nonzero number of vault [`Shares`].
#[derive(IntoBytes, KnownLayout, Immutable)] // zerocopy stuff; decoded through `Invariant` to enforce `Shares::MAX`
#[derive(SchemaWrite)] // wincode stuff; `SchemaRead` is hand-written to reject zero and a count past `Shares::MAX`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct NonZeroShares(NonZeroU64);

// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for NonZeroShares
where
    Shares: SchemaRead<'de, C, Dst = Shares>,
{
    type Dst = Self;

    #[inline]
    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let shares = <Shares as SchemaRead<'de, C>>::get(reader)?;
        let Some(shares) = Self::new(shares) else {
            return Err(ReadError::Custom("expected a nonzero share count"));
        };
        dst.write(shares);
        Ok(())
    }
}

impl NonZeroShares {
    /// Returns `None` if `shares` is zero.
    #[inline]
    pub const fn new(shares: Shares) -> Option<Self> {
        match NonZeroU64::new(shares.to_u64()) {
            Some(shares) => Some(Self(shares)),
            None => None,
        }
    }

    #[inline(always)]
    pub const fn get(self) -> Shares {
        // Every constructor wraps a valid `Shares`, so the bound check cannot fire.
        Shares::new_const(self.0.get())
    }
}

// SAFETY: `NonZeroShares` is `repr(transparent)` over `NonZeroU64`, which has the layout of
// `u64`, and `from_raw` returns the wrapped input unchanged, so `Some` implies the raw bytes are a
// nonzero `u64` within `Shares::MAX`, hence a valid `NonZeroShares`.
unsafe impl Invariant for NonZeroShares {
    type Raw = u64;

    #[inline]
    fn from_raw(raw: u64) -> Option<Self> {
        Shares::new(raw).and_then(Self::new)
    }
}

/// A nonzero [`QuantityOfAtoms`].
#[derive(SchemaWrite)] // wincode stuff; `SchemaRead` is hand-written to reject zero
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "QuantityOfAtoms", into = "QuantityOfAtoms")]
pub struct NonZeroQuantity(NonZeroU64);

// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for NonZeroQuantity
where
    QuantityOfAtoms: SchemaRead<'de, C, Dst = QuantityOfAtoms>,
{
    type Dst = Self;

    #[inline]
    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let quantity = <QuantityOfAtoms as SchemaRead<'de, C>>::get(reader)?;
        let Some(quantity) = Self::new(quantity) else {
            return Err(ReadError::Custom("expected a nonzero quantity"));
        };
        dst.write(quantity);
        Ok(())
    }
}

impl NonZeroQuantity {
    /// Returns `None` if `quantity` is zero.
    #[inline]
    pub fn new(quantity: QuantityOfAtoms) -> Option<Self> {
        NonZeroU64::new(quantity.to_u64()).map(Self)
    }

    /// Wrap a quantity known to be nonzero, allowing for const initialization.
    ///
    /// This will panic at runtime (or compile-time in a const context) if `quantity` is zero.
    #[inline(always)]
    pub const fn new_panicking(quantity: QuantityOfAtoms) -> Self {
        match NonZeroU64::new(quantity.to_u64()) {
            Some(quantity) => Self(quantity),
            None => panic!("expected a nonzero quantity"),
        }
    }

    /// Wrap a quantity known to be nonzero without checking.
    ///
    /// # Safety
    /// The provided quantity must be non-zero.
    #[inline(always)]
    pub const unsafe fn new_unchecked(quantity: QuantityOfAtoms) -> Self {
        // SAFETY: the caller guarantees `quantity` is nonzero.
        Self(unsafe { NonZeroU64::new_unchecked(quantity.to_u64()) })
    }

    #[inline(always)]
    pub const fn get(self) -> QuantityOfAtoms {
        QuantityOfAtoms::new(self.0.get())
    }

    /// A nonzero quantity from a literal, for test fixtures. Panics on zero.
    #[cfg(any(test, feature = "test_utils"))]
    pub fn from_non_zero_u64(quantity: u64) -> Self {
        Self::new(QuantityOfAtoms::new(quantity)).expect("fixture quantity must be nonzero")
    }
}

impl From<NonZeroQuantity> for QuantityOfAtoms {
    #[inline(always)]
    fn from(quantity: NonZeroQuantity) -> Self {
        quantity.get()
    }
}

impl TryFrom<QuantityOfAtoms> for NonZeroQuantity {
    type Error = ZeroValue;

    #[inline]
    fn try_from(quantity: QuantityOfAtoms) -> Result<Self, ZeroValue> {
        Self::new(quantity).ok_or(ZeroValue)
    }
}

/// A nonzero [`SignedQuantityOfAtoms`] that is not `i64::MIN`. an order size whose sign is its
/// side and whose magnitude fits back into an `i64`.
#[derive(IntoBytes, KnownLayout, Immutable)] // zerocopy stuff; decoding goes through its `Invariant`
#[derive(SchemaWrite)] // wincode stuff; `SchemaRead` is hand-written to enforce the bounds
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "SignedQuantityOfAtoms", into = "SignedQuantityOfAtoms")]
#[repr(transparent)]
pub struct NonZeroSignedQuantity(NonZeroI64);

// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for NonZeroSignedQuantity
where
    SignedQuantityOfAtoms: SchemaRead<'de, C, Dst = SignedQuantityOfAtoms>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let quantity = <SignedQuantityOfAtoms as SchemaRead<'de, C>>::get(reader)?;
        let quantity = match Self::try_from(quantity) {
            Ok(quantity) => quantity,
            Err(InvalidSignedQuantity::Zero) => {
                return Err(ReadError::Custom("expected a nonzero signed quantity"));
            }
            Err(InvalidSignedQuantity::Unrepresentable) => {
                return Err(ReadError::Custom(
                    "expected a signed quantity whose magnitude fits in an i64",
                ));
            }
        };
        dst.write(quantity);
        Ok(())
    }
}

impl NonZeroSignedQuantity {
    /// Returns `None` if `quantity` is zero or `i64::MIN`.
    #[inline]
    pub fn new(quantity: SignedQuantityOfAtoms) -> Option<Self> {
        Self::try_from(quantity).ok()
    }

    /// Wrap a quantity known to be nonzero and not `i64::MIN`, allowing for const
    /// initialization.
    ///
    /// This will panic at runtime (or compile-time in a const context) otherwise.
    #[inline(always)]
    pub const fn new_panicking(quantity: SignedQuantityOfAtoms) -> Self {
        assert!(
            quantity.to_i64() != i64::MIN,
            "expected a quantity whose magnitude fits in an i64"
        );
        match NonZeroI64::new(quantity.to_i64()) {
            Some(quantity) => Self(quantity),
            None => panic!("expected a nonzero quantity"),
        }
    }

    /// Wrap a quantity known to be nonzero and not `i64::MIN` without checking.
    ///
    /// # Safety
    /// The provided quantity must be nonzero and not `i64::MIN`.
    #[inline(always)]
    pub const unsafe fn new_unchecked(quantity: SignedQuantityOfAtoms) -> Self {
        // SAFETY: the caller guarantees `quantity` is nonzero.
        Self(unsafe { NonZeroI64::new_unchecked(quantity.to_i64()) })
    }

    /// The size `magnitude` on `side`: positive for a buy, negative for a sell.
    ///
    /// Errors only when the magnitude does not fit in an `i64`.
    #[inline]
    pub fn from_side(side: OrderSide, magnitude: NonZeroQuantity) -> Result<Self, AccountingError> {
        // A nonzero magnitude that fits in an `i64` gives a nonzero quantity above `i64::MIN`.
        side.convert_unsigned_to_signed(magnitude.get())
            .map(Self::new_panicking)
    }

    #[inline(always)]
    pub const fn get(self) -> SignedQuantityOfAtoms {
        let quantity = self.0.get();
        // SAFETY: every constructor refuses `i64::MIN` (`new_unchecked`'s caller guarantees it).
        // Telling the optimiser lets it drop overflow checks on negation and `abs`.
        unsafe { assert_unchecked(quantity != i64::MIN) };
        SignedQuantityOfAtoms::new(quantity)
    }

    /// A nonzero signed quantity from a literal, for test fixtures.
    ///
    /// Panics on zero and `i64::MIN`.
    #[cfg(any(test, feature = "test_utils"))]
    pub fn from_valid_i64(quantity: i64) -> Self {
        Self::new(SignedQuantityOfAtoms::new(quantity))
            .expect("fixture quantity must be nonzero and not i64::MIN")
    }

    /// Buy for a positive quantity, Sell for a negative one.
    #[inline]
    pub fn side(self) -> OrderSide {
        if self.get().is_pos() {
            OrderSide::Buy
        } else {
            OrderSide::Sell
        }
    }

    /// The absolute size.
    #[inline]
    pub fn abs(self) -> NonZeroQuantity {
        NonZeroQuantity(self.0.unsigned_abs())
    }
}

/// The same size on the opposite side. Total: the magnitude fits either sign.
impl Neg for NonZeroSignedQuantity {
    type Output = Self;

    #[inline]
    fn neg(self) -> Self {
        Self(-self.0)
    }
}

impl From<NonZeroSignedQuantity> for SignedQuantityOfAtoms {
    #[inline(always)]
    fn from(quantity: NonZeroSignedQuantity) -> Self {
        quantity.get()
    }
}

impl TryFrom<SignedQuantityOfAtoms> for NonZeroSignedQuantity {
    type Error = InvalidSignedQuantity;

    #[inline]
    fn try_from(quantity: SignedQuantityOfAtoms) -> Result<Self, InvalidSignedQuantity> {
        match NonZeroI64::new(quantity.to_i64()) {
            None => Err(InvalidSignedQuantity::Zero),
            Some(_) if quantity == SignedQuantityOfAtoms::MIN => {
                Err(InvalidSignedQuantity::Unrepresentable)
            }
            Some(quantity) => Ok(Self(quantity)),
        }
    }
}

/// A nonzero [`PriceOfAtom`].
#[derive(SchemaWrite)] // wincode stuff; `SchemaRead` is hand-written to reject zero
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "PriceOfAtom", into = "PriceOfAtom")]
pub struct NonZeroPrice(NonZeroU64);

// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for NonZeroPrice
where
    PriceOfAtom: SchemaRead<'de, C, Dst = PriceOfAtom>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let price = <PriceOfAtom as SchemaRead<'de, C>>::get(reader)?;
        let Some(price) = Self::new(price) else {
            return Err(ReadError::Custom("expected a nonzero price"));
        };
        dst.write(price);
        Ok(())
    }
}

impl NonZeroPrice {
    /// Returns `None` if `price` is zero.
    #[inline]
    pub fn new(price: PriceOfAtom) -> Option<Self> {
        NonZeroU64::new(price.to_u64()).map(Self)
    }

    /// Wrap a price known to be nonzero, allowing for const initialization.
    ///
    /// This will panic at runtime (or compile-time in a const context) if `price` is zero.
    #[inline(always)]
    pub const fn new_panicking(price: PriceOfAtom) -> Self {
        match NonZeroU64::new(price.to_u64()) {
            Some(price) => Self(price),
            None => panic!("expected a nonzero price"),
        }
    }

    /// Wrap a price known to be nonzero without checking.
    ///
    /// # Safety
    /// The provided price must be non-zero.
    #[inline(always)]
    pub const unsafe fn new_unchecked(price: PriceOfAtom) -> Self {
        // SAFETY: the caller guarantees `price` is nonzero.
        Self(unsafe { NonZeroU64::new_unchecked(price.to_u64()) })
    }

    /// The larger of `self` and `price`, which is nonzero whichever it is.
    #[inline]
    pub fn max_with(self, price: PriceOfAtom) -> Self {
        if price > self.get() {
            Self::new_panicking(price)
        } else {
            self
        }
    }

    #[inline(always)]
    pub const fn get(self) -> PriceOfAtom {
        let price = self.0.get();
        // SAFETY: every constructor wraps a valid `PriceOfAtom`, so `price <= PriceOfAtom::MAX`.
        // Telling the optimiser lets `new_const` drop its bound check.
        unsafe { assert_unchecked(price <= PriceOfAtom::MAX.to_u64()) };
        PriceOfAtom::new_const(price)
    }

    /// A nonzero price from a literal, for test fixtures. Panics on zero or an out-of-range
    /// price.
    #[cfg(any(test, feature = "test_utils"))]
    pub const fn from_non_zero_u64(price: u64) -> Self {
        Self::new_panicking(PriceOfAtom::new_const(price))
    }
}

impl From<NonZeroPrice> for PriceOfAtom {
    #[inline(always)]
    fn from(price: NonZeroPrice) -> Self {
        price.get()
    }
}

impl TryFrom<PriceOfAtom> for NonZeroPrice {
    type Error = ZeroValue;

    #[inline]
    fn try_from(price: PriceOfAtom) -> Result<Self, ZeroValue> {
        Self::new(price).ok_or(ZeroValue)
    }
}

/// A positive [`UnsignedCentiCents`].
#[derive(IntoBytes, KnownLayout, Immutable)] // zerocopy stuff; decoding goes through its `Invariant`
#[derive(SchemaWrite)] // wincode stuff; `SchemaRead` is hand-written to reject non-positives
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "UnsignedCentiCents", into = "UnsignedCentiCents")]
#[repr(transparent)]
pub struct PositiveCentiCents(NonZeroI64);

// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for PositiveCentiCents
where
    i64: SchemaRead<'de, C, Dst = i64>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let raw = <i64 as SchemaRead<'de, C>>::get(reader)?;
        let Some(amount) = Self::from_i64(raw) else {
            return Err(ReadError::Custom("expected a positive amount"));
        };
        dst.write(amount);
        Ok(())
    }
}

impl PositiveCentiCents {
    /// Returns `None` if `amount` is zero.
    #[inline]
    pub const fn new(amount: UnsignedCentiCents) -> Option<Self> {
        Self::from_i64(amount.value())
    }

    /// Returns `None` unless `value` is positive.
    #[inline]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match NonZeroI64::new(value) {
            Some(nonzero) if value > 0 => Some(Self(nonzero)),
            _ => None,
        }
    }

    /// Create from a dollar amount. Returns `None` unless `dollars` is positive and the scaled
    /// value fits.
    #[inline]
    pub fn from_dollars(dollars: i64) -> Option<Self> {
        UnsignedCentiCents::from_dollars(dollars).and_then(Self::new)
    }

    /// Wrap a value known to be positive.
    ///
    /// This will panic if `value` less than or equal to 0.
    #[inline(always)]
    pub const fn new_panicking(value: i64) -> Self {
        match Self::from_i64(value) {
            Some(amount) => amount,
            None => panic!("expected a positive amount"),
        }
    }

    #[inline(always)]
    pub const fn get(self) -> UnsignedCentiCents {
        UnsignedCentiCents::new_panicking(self.value())
    }

    #[inline(always)]
    pub const fn value(self) -> i64 {
        let value = self.0.get();
        // SAFETY: every constructor checks that the value is positive. Telling the optimiser
        // lets it drop sign and overflow checks downstream.
        unsafe { assert_unchecked(value > 0) };
        value
    }

    /// The amount as a signed [`CentiCents`].
    #[inline(always)]
    pub const fn signed(self) -> CentiCents {
        self.get().signed()
    }

    /// The amount negated, as a signed [`CentiCents`].
    #[inline(always)]
    pub const fn negated(self) -> CentiCents {
        self.get().negated()
    }

    /// Checked addition, erroring past [`UnsignedCentiCents::MAX`]. The sum of two positive
    /// amounts is positive.
    #[inline(always)]
    pub fn checked_add(self, other: Self) -> Result<Self, AccountingError> {
        self.get()
            .checked_add(other.get())
            .map(|sum| Self::new_panicking(sum.value()))
    }

    /// Checked addition of a non-negative amount, erroring past [`UnsignedCentiCents::MAX`]. A
    /// positive amount plus a non-negative one is positive.
    #[inline(always)]
    pub fn checked_add_unsigned(self, other: UnsignedCentiCents) -> Result<Self, AccountingError> {
        self.get()
            .checked_add(other)
            .map(|sum| Self::new_panicking(sum.value()))
    }
}

impl From<PositiveCentiCents> for UnsignedCentiCents {
    #[inline(always)]
    fn from(amount: PositiveCentiCents) -> Self {
        amount.get()
    }
}

impl From<PositiveCentiCents> for CentiCents {
    #[inline(always)]
    fn from(amount: PositiveCentiCents) -> Self {
        amount.signed()
    }
}

impl TryFrom<CentiCents> for PositiveCentiCents {
    type Error = AccountingError;

    /// Errors with [`AccountingError::IncorrectSign`] unless `amount` is positive.
    #[inline]
    fn try_from(amount: CentiCents) -> Result<Self, AccountingError> {
        Self::from_i64(amount.value()).ok_or(AccountingError::IncorrectSign)
    }
}

impl TryFrom<UnsignedCentiCents> for PositiveCentiCents {
    type Error = ZeroValue;

    #[inline]
    fn try_from(amount: UnsignedCentiCents) -> Result<Self, ZeroValue> {
        Self::new(amount).ok_or(ZeroValue)
    }
}

// SAFETY: `NonZeroSignedQuantity` is `repr(transparent)` over `NonZeroI64`, which has the layout of
// `i64`, and `from_raw` returns the wrapped input unchanged, so `Some` implies the raw bytes are a
// nonzero `i64` other than `i64::MIN`, hence a valid `NonZeroSignedQuantity`.
unsafe impl Invariant for NonZeroSignedQuantity {
    type Raw = i64;

    #[inline]
    fn from_raw(raw: i64) -> Option<Self> {
        Self::new(SignedQuantityOfAtoms::new(raw))
    }
}

// SAFETY: `PositiveCentiCents` is `repr(transparent)` over `NonZeroI64`, which has the layout of
// `i64`, and `from_raw` returns the wrapped input unchanged, so `Some` implies the raw bytes are a
// positive `i64`, hence a valid `PositiveCentiCents`.
unsafe impl Invariant for PositiveCentiCents {
    type Raw = i64;

    #[inline]
    fn from_raw(raw: i64) -> Option<Self> {
        Self::from_i64(raw)
    }
}

#[cfg(test)]
mod tests {
    use zerocopy::TryFromBytes;

    use super::*;
    use crate::invariant::Wire;
    use crate::test_codec::{decode, encode};

    #[test]
    fn signed_quantity_wire_form_holds_only_what_the_witness_can() {
        let quantity = NonZeroSignedQuantity::from_valid_i64(-5);
        assert_eq!(NonZeroSignedQuantity::from_raw(-5), Some(quantity));
        assert_eq!(NonZeroSignedQuantity::from_raw(0), None);
        assert_eq!(NonZeroSignedQuantity::from_raw(i64::MIN), None);
    }

    /// Backing the witnesses with `std::num::NonZero*` leaves every encoding as the wrapped
    /// value's.
    #[test]
    fn witnesses_encode_as_the_value_they_wrap() {
        let quantity = NonZeroQuantity::from_non_zero_u64(300);
        assert_eq!(encode(&quantity), encode(&quantity.get()));
        assert_eq!(
            decode::<NonZeroQuantity>(&encode(&quantity)).unwrap(),
            quantity
        );
        assert_eq!(serde_json::to_string(&quantity).unwrap(), "300");

        let price = NonZeroPrice::new_panicking(PriceOfAtom::MAX);
        assert_eq!(encode(&price), encode(&PriceOfAtom::MAX));
        assert_eq!(decode::<NonZeroPrice>(&encode(&price)).unwrap(), price);
        assert!(decode::<NonZeroPrice>(&encode(&(1u64 << 63))).is_err());

        for raw in [-300, 300, i64::MAX, i64::MIN + 1] {
            let signed = NonZeroSignedQuantity::from_valid_i64(raw);
            assert_eq!(encode(&signed), encode(&SignedQuantityOfAtoms::new(raw)));
            assert_eq!(
                decode::<NonZeroSignedQuantity>(&encode(&signed)).unwrap(),
                signed
            );
            assert_eq!(serde_json::to_string(&signed).unwrap(), raw.to_string());
            assert_eq!((-signed).get().to_i64(), -raw);
            assert_eq!(signed.abs().get().to_u64(), raw.unsigned_abs());
        }
    }

    #[test]
    fn zero_is_refused_everywhere() {
        assert!(NonZeroQuantity::new(QuantityOfAtoms::ZERO).is_none());
        assert!(NonZeroSignedQuantity::new(SignedQuantityOfAtoms::ZERO).is_none());
        assert!(NonZeroPrice::new(PriceOfAtom::ZERO).is_none());
    }

    #[test]
    fn a_positive_amount_plus_a_non_negative_one_stays_positive() {
        let five = PositiveCentiCents::new_panicking(5);
        let one = UnsignedCentiCents::new_panicking(1);
        assert_eq!(
            five.checked_add_unsigned(one).unwrap(),
            PositiveCentiCents::new_panicking(6)
        );
        assert_eq!(
            five.checked_add_unsigned(UnsignedCentiCents::ZERO).unwrap(),
            five
        );
        assert!(five.checked_add_unsigned(UnsignedCentiCents::MAX).is_err());
    }

    #[test]
    fn signed_side_and_magnitude() {
        let buy = NonZeroSignedQuantity::new(SignedQuantityOfAtoms::new(7)).unwrap();
        let sell = NonZeroSignedQuantity::new(SignedQuantityOfAtoms::new(-7)).unwrap();
        assert_eq!(buy.side(), OrderSide::Buy);
        assert_eq!(sell.side(), OrderSide::Sell);
        assert_eq!(buy.abs().get(), QuantityOfAtoms::new(7));
        assert_eq!(sell.abs().get(), QuantityOfAtoms::new(7));
        assert_eq!(-buy, sell);
        assert_eq!(-sell, buy);
        assert_eq!(
            NonZeroSignedQuantity::from_side(OrderSide::Sell, buy.abs()).unwrap(),
            sell
        );
    }

    /// `i64::MIN` is nonzero but has no `i64` magnitude, so it is refused at every entry and
    /// negation never has to fail.
    #[test]
    fn i64_min_is_refused_everywhere() {
        let min = SignedQuantityOfAtoms::MIN;
        assert!(NonZeroSignedQuantity::new(min).is_none());
        assert_eq!(
            NonZeroSignedQuantity::try_from(min),
            Err(InvalidSignedQuantity::Unrepresentable)
        );
        assert_eq!(
            NonZeroSignedQuantity::try_from(SignedQuantityOfAtoms::ZERO),
            Err(InvalidSignedQuantity::Zero)
        );
        assert!(decode::<NonZeroSignedQuantity>(&encode(&min)).is_err());
        assert!(serde_json::from_str::<NonZeroSignedQuantity>(&i64::MIN.to_string()).is_err());

        // Its neighbour is admitted, and negates to the largest buy.
        let largest_sell =
            NonZeroSignedQuantity::new(SignedQuantityOfAtoms::new(i64::MIN + 1)).unwrap();
        assert_eq!((-largest_sell).get(), SignedQuantityOfAtoms::new(i64::MAX));
    }

    #[test]
    fn max_with_keeps_the_floor() {
        let floor = NonZeroPrice::new(PriceOfAtom::new(100).unwrap()).unwrap();
        assert_eq!(floor.max_with(PriceOfAtom::ZERO), floor);
        assert_eq!(floor.max_with(PriceOfAtom::new(99).unwrap()), floor);
        assert_eq!(
            floor.max_with(PriceOfAtom::new(101).unwrap()).get(),
            PriceOfAtom::new(101).unwrap()
        );
    }

    #[test]
    fn wincode_encodes_as_the_primitive_and_rejects_zero() {
        let price = NonZeroPrice::new(PriceOfAtom::new(7).unwrap()).unwrap();
        let bytes = encode(&price);
        assert_eq!(bytes, encode(&PriceOfAtom::new(7).unwrap()));
        assert_eq!(decode::<NonZeroPrice>(&bytes).unwrap(), price);
        assert!(decode::<NonZeroPrice>(&encode(&PriceOfAtom::ZERO)).is_err());

        let quantity = NonZeroQuantity::new(QuantityOfAtoms::new(7)).unwrap();
        assert_eq!(encode(&quantity), encode(&QuantityOfAtoms::new(7)));
        assert!(decode::<NonZeroQuantity>(&encode(&QuantityOfAtoms::ZERO)).is_err());

        let signed = NonZeroSignedQuantity::new(SignedQuantityOfAtoms::new(-7)).unwrap();
        assert_eq!(encode(&signed), encode(&SignedQuantityOfAtoms::new(-7)));
        assert_eq!(
            decode::<NonZeroSignedQuantity>(&encode(&signed)).unwrap(),
            signed
        );
        assert!(decode::<NonZeroSignedQuantity>(&encode(&SignedQuantityOfAtoms::ZERO)).is_err());

        let shares = NonZeroShares::new(Shares::new_const(7)).unwrap();
        assert_eq!(encode(&shares), encode(&Shares::new_const(7)));
        assert_eq!(decode::<NonZeroShares>(&encode(&shares)).unwrap(), shares);
        assert!(decode::<NonZeroShares>(&encode(&Shares::ZERO)).is_err());
        let past_max = Shares::MAX.to_u64() + 1;
        assert!(decode::<NonZeroShares>(&encode(&past_max)).is_err());
    }

    #[test]
    fn serde_round_trips_and_rejects_zero() {
        let price = NonZeroPrice::new(PriceOfAtom::new(7).unwrap()).unwrap();
        let json = serde_json::to_string(&price).unwrap();
        assert_eq!(json, "7");
        assert_eq!(serde_json::from_str::<NonZeroPrice>(&json).unwrap(), price);
        assert!(serde_json::from_str::<NonZeroPrice>("0").is_err());
        assert!(serde_json::from_str::<NonZeroQuantity>("0").is_err());
    }

    #[test]
    fn a_positive_amount_refuses_zero_and_negatives_at_every_entry() {
        assert!(PositiveCentiCents::from_i64(0).is_none());
        assert!(PositiveCentiCents::from_i64(-1).is_none());
        assert_eq!(
            PositiveCentiCents::try_from(UnsignedCentiCents::ZERO),
            Err(ZeroValue)
        );
        assert_eq!(
            PositiveCentiCents::try_from(CentiCents::new(-1)),
            Err(AccountingError::IncorrectSign)
        );

        let amount = PositiveCentiCents::new_panicking(7);
        assert_eq!(encode(&amount), encode(&CentiCents::new(7)));
        assert_eq!(amount.as_bytes(), 7i64.as_bytes());
        assert_eq!(size_of::<Option<PositiveCentiCents>>(), size_of::<i64>());
        assert_eq!(
            decode::<PositiveCentiCents>(&encode(&amount)).unwrap(),
            amount
        );
        for raw in [0, -7] {
            assert!(decode::<PositiveCentiCents>(&encode(&CentiCents::new(raw))).is_err());
            assert!(serde_json::from_str::<PositiveCentiCents>(&raw.to_string()).is_err());
            let wire = Wire::<PositiveCentiCents>::try_read_from_bytes(&raw.to_le_bytes()).unwrap();
            assert!(wire.check().is_none());
        }
        assert_eq!(serde_json::to_string(&amount).unwrap(), "7");
        assert_eq!(amount.negated(), CentiCents::new(-7));
    }

    #[test]
    fn a_nonzero_share_count_refuses_zero_and_past_max_at_every_entry() {
        assert!(NonZeroShares::new(Shares::ZERO).is_none());
        let wire = Wire::<NonZeroShares>::try_read_from_bytes(&0u64.to_le_bytes()).unwrap();
        assert!(wire.check().is_none());
        let past_max = Shares::MAX.to_u64() + 1;
        let wire = Wire::<NonZeroShares>::try_read_from_bytes(&past_max.to_le_bytes()).unwrap();
        assert!(wire.check().is_none());

        let shares = NonZeroShares::new(Shares::new_const(7)).unwrap();
        assert_eq!(shares.get(), Shares::new_const(7));
        assert_eq!(shares.as_bytes(), 7u64.as_bytes());
        assert_eq!(size_of::<Option<NonZeroShares>>(), size_of::<u64>());
        let wire = Wire::<NonZeroShares>::try_read_from_bytes(&7u64.to_le_bytes()).unwrap();
        assert_eq!(wire.check(), Some(shares));
    }

    #[test]
    fn from_side_rejects_unrepresentable_magnitude() {
        let too_big = NonZeroQuantity::new(QuantityOfAtoms::new(u64::MAX)).unwrap();
        assert!(NonZeroSignedQuantity::from_side(OrderSide::Buy, too_big).is_err());
    }
}
