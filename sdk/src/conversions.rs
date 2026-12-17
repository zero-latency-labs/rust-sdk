//! Conversions between human units (dollars per unit, base-asset units, USDC)
//! and the wire's atom representations.
//!
//! Prices on the wire are 1e16-scaled dollars per atom; sizes are integer
//! atom counts (see [`Asset::atoms_per_unit`](crate::types::Asset::atoms_per_unit));
//! cash is centi-cents (1e-4 USDC). The arithmetic is `primitives::decimal`;
//! these wrappers take the market, whose base asset sets the atom scale, and map
//! failures to [`SdkError::Conversion`].

use primitives::decimal::{
    atom_price_to_decimal, atoms_to_units, centi_cents_to_decimal, decimal_to_atom_price,
    decimal_to_centi_cents, signed_atoms_to_units, units_to_atoms,
};
use requests::TrailingPercentBps;
use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;

use crate::error::{Result, SdkError};
use crate::types::{
    CentiCents, PerpMarket, PositiveCentiCents, PriceOfAtom, QuantityOfAtoms, SignedQuantityOfAtoms,
};

fn conversion(msg: impl std::fmt::Display) -> SdkError {
    SdkError::Conversion(msg.to_string())
}

/// Dollars per unit (e.g. "65000.00" per BTC) → price per atom:
/// `(price / atoms_per_unit) * 1e16`.
///
/// # Errors
///
/// Negative or out-of-range prices fail.
pub fn price_to_atoms(market: PerpMarket, price_per_unit: Decimal) -> Result<PriceOfAtom> {
    decimal_to_atom_price(price_per_unit, market.base_asset().atoms_per_unit()).map_err(conversion)
}

/// Price per atom → dollars per unit: `(price / 1e16) * atoms_per_unit`.
pub fn price_from_atoms(market: PerpMarket, price: PriceOfAtom) -> Decimal {
    atom_price_to_decimal(price, market.base_asset().atoms_per_unit())
}

/// Base-asset units (e.g. 0.25 BTC) → atoms. Fractions of an atom truncate
/// toward zero.
///
/// # Errors
///
/// Negative or out-of-range sizes fail.
pub fn size_to_atoms(market: PerpMarket, size: Decimal) -> Result<QuantityOfAtoms> {
    units_to_atoms(size, market.base_asset().atoms_per_unit()).map_err(conversion)
}

/// Atoms → base-asset units.
pub fn size_from_atoms(market: PerpMarket, atoms: QuantityOfAtoms) -> Decimal {
    atoms_to_units(atoms, market.base_asset().atoms_per_unit())
}

/// Signed atoms → signed base-asset units.
pub fn signed_size_from_atoms(market: PerpMarket, atoms: SignedQuantityOfAtoms) -> Decimal {
    signed_atoms_to_units(atoms, market.base_asset().atoms_per_unit())
}

/// Base-asset units with a sign carried separately (positive = buy/long,
/// negative = sell/short) → the signed atom quantity the wire wants.
///
/// # Errors
///
/// Negative or out-of-range sizes fail.
pub fn signed_size_to_atoms(
    market: PerpMarket,
    size: Decimal,
    negate: bool,
) -> Result<SignedQuantityOfAtoms> {
    let atoms = size_to_atoms(market, size)?;
    let magnitude = i64::try_from(atoms.to_u64())
        .map_err(|_| SdkError::Conversion(format!("size out of range: {size}")))?;
    Ok(SignedQuantityOfAtoms::new(if negate {
        -magnitude
    } else {
        magnitude
    }))
}

/// Percent (2.00 = 2%) → whole basis points.
///
/// # Errors
///
/// Fails unless `percent` is a whole number of basis points between 0.01
/// and 99.99.
pub fn percent_to_bps(percent: Decimal) -> Result<TrailingPercentBps> {
    let bps = percent
        .checked_mul(Decimal::ONE_HUNDRED)
        .ok_or_else(|| SdkError::Conversion(format!("percent out of range: {percent}")))?;
    if bps != bps.trunc() {
        return Err(SdkError::Conversion(format!(
            "percent must be a whole number of basis points: {percent}"
        )));
    }
    if bps < Decimal::ONE || bps >= Decimal::from(10_000u32) {
        return Err(SdkError::Conversion(format!(
            "percent must be between 0.01 and 99.99: {percent}"
        )));
    }
    let bps = bps
        .to_u16()
        .ok_or_else(|| SdkError::Conversion(format!("percent out of range: {percent}")))?;
    Ok(TrailingPercentBps(bps))
}

/// USDC → the wire's 1e-4-USDC cash representation. Precision beyond four
/// decimal places truncates.
///
/// # Errors
///
/// Out-of-range amounts fail.
pub fn cash_to_centi_cents(usdc: Decimal) -> Result<CentiCents> {
    decimal_to_centi_cents(usdc).map_err(conversion)
}

/// A positive USDC amount to move (a withdrawal or transfer) → the wire's 1e-4-USDC cash
/// representation. Precision beyond four decimal places truncates.
///
/// # Errors
///
/// Amounts that are out of range or not positive after truncation fail.
pub fn positive_cash_to_centi_cents(usdc: Decimal) -> Result<PositiveCentiCents> {
    cash_to_centi_cents(usdc)?
        .try_into()
        .map_err(|_| SdkError::Conversion(format!("amount must be positive: {usdc}")))
}

/// The wire's 1e-4-USDC cash representation → USDC.
pub fn cash_from_centi_cents(cash: CentiCents) -> Decimal {
    centi_cents_to_decimal(cash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::market::PERP_MARKETS;
    use std::str::FromStr;

    #[test]
    fn price_round_trips() {
        let price = Decimal::from_str("65000").unwrap();
        let atoms = price_to_atoms(PERP_MARKETS.btc, price).unwrap();
        assert_eq!(atoms.to_u64(), 6_500_000_000_000);
        assert_eq!(price_from_atoms(PERP_MARKETS.btc, atoms).normalize(), price);
    }

    #[test]
    fn price_rejects_negative_and_overflow() {
        assert!(price_to_atoms(PERP_MARKETS.btc, Decimal::from_str("-1").unwrap()).is_err());
        // UNI has 10^4 atoms per unit, so a $10 billion price overflows the u64 per-atom price.
        assert!(price_to_atoms(PERP_MARKETS.uni, Decimal::from(10_000_000_000u64)).is_err());
    }

    #[test]
    fn size_round_trips_and_truncates() {
        let size = Decimal::from_str("0.25").unwrap();
        let atoms = size_to_atoms(PERP_MARKETS.btc, size).unwrap();
        assert_eq!(atoms.to_u64(), 25_000_000);
        assert_eq!(size_from_atoms(PERP_MARKETS.btc, atoms), size);

        // Finer than one atom truncates toward zero.
        let atoms = size_to_atoms(PERP_MARKETS.uni, Decimal::from_str("1.23456").unwrap()).unwrap();
        assert_eq!(atoms.to_u64(), 12_345);

        assert!(size_to_atoms(PERP_MARKETS.btc, Decimal::from_str("-1").unwrap()).is_err());
    }

    #[test]
    fn signed_sizes_carry_the_sign() {
        let sell = signed_size_to_atoms(PERP_MARKETS.btc, Decimal::from_str("0.5").unwrap(), true);
        assert_eq!(sell.unwrap().to_i64(), -50_000_000);
        let short =
            signed_size_from_atoms(PERP_MARKETS.btc, SignedQuantityOfAtoms::new(-150_000_000));
        assert_eq!(short, Decimal::from_str("-1.5").unwrap());
    }

    #[test]
    fn cash_round_trips() {
        let cash = cash_to_centi_cents(Decimal::from_str("123.4567").unwrap()).unwrap();
        assert_eq!(cash.value(), 1_234_567);
        assert_eq!(
            cash_from_centi_cents(cash),
            Decimal::from_str("123.4567").unwrap()
        );
    }
}
