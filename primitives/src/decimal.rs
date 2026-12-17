//! Conversions between the exchange's integer units and [`Decimal`] amounts in human units:
//! centi-cents and dollars, atom prices and prices per unit, atoms and units, and basis points
//! and ratios.

use crate::price_and_positions::{
    CentiCents, PRICE_SCALE_POWER, PriceOfAtom, QuantityOfAtoms, SignedQuantityOfAtoms,
};
use crate::slippage::DECI_BPS_PER_WHOLE;
use anyhow::{Context, Result, bail};
use rust_decimal::Decimal;
use rust_decimal::prelude::*;

const CENTI_CENTS_SCALE: i64 = 10_000; // 4 decimal places ($0.0001)

/// Converts CentiCents (integer representation of 1/100 of a cent) to Decimal (dollars).
///
/// 1 CentiCent = $0.0001
///
/// Example: 15_000 CentiCents -> $1.50
#[inline]
pub fn centi_cents_to_decimal(centi_cents: impl Into<CentiCents>) -> Decimal {
    let raw = centi_cents.into().value();
    Decimal::from(raw) / Decimal::from(CENTI_CENTS_SCALE)
}

/// Converts Decimal (dollars) to CentiCents.
///
/// Warning: Truncates precision beyond 4 decimal places.
#[inline]
pub fn decimal_to_centi_cents(dollars: Decimal) -> Result<CentiCents> {
    let scale = Decimal::from(CENTI_CENTS_SCALE);
    let raw = dollars
        .checked_mul(scale)
        .context("CentiCents calculation overflow")?
        .to_i64()
        .context("Value too large for CentiCents (i64)")?;
    Ok(CentiCents::new(raw))
}

/// Converts a decimal price per standard unit (e.g. "$2000.00" per ETH) into the internal atom
/// price format.
///
/// The internal format represents the price of a single atom (smallest unit of the asset).
///
/// Formula: `(price_per_unit / atoms_per_unit) * 10^16`
///
/// The scale factor (10^16) constrains the valid decimal range.
/// The `to_u64()` call returns `None` if the value doesn't fit.
#[inline]
pub fn decimal_to_atom_price(price_per_unit: Decimal, atoms_per_unit: u64) -> Result<PriceOfAtom> {
    if price_per_unit.is_sign_negative() {
        bail!("Price cannot be negative");
    }
    if atoms_per_unit == 0 {
        bail!("Atoms per unit cannot be zero");
    }

    // Create 10^16 as a decimal
    let scale = Decimal::from(10u64.pow(PRICE_SCALE_POWER));
    let atoms_per_unit_dec = Decimal::from(atoms_per_unit);

    // We want (price / atoms_per_unit) * scale
    // To preserve precision, we do (price * scale) / atoms_per_unit
    let raw_value_decimal = price_per_unit
        .checked_mul(scale)
        .context("Price calculation overflow (multiplication)")?
        .checked_div(atoms_per_unit_dec)
        .context("Price calculation overflow (division)")?;

    let raw_value_u64 = raw_value_decimal
        .to_u64()
        .context("Price is too large or invalid for u64")?;

    PriceOfAtom::new(raw_value_u64).context("Invalid atom price (too large)")
}

/// Converts an internal atom price to a decimal price per standard unit.
///
/// Formula: `(internal_price / 10^16) * atoms_per_unit`
#[inline]
pub fn atom_price_to_decimal(price: PriceOfAtom, atoms_per_unit: u64) -> Decimal {
    let raw_value = price.to_u64();
    let mut d = Decimal::from(raw_value);
    d.set_scale(PRICE_SCALE_POWER).expect("Scale is valid");

    // Price per Unit = Price per Atom * Atoms per Unit
    let atoms_per_unit_dec = Decimal::from(atoms_per_unit);

    // We assume this won't overflow reasonable price ranges for display
    d.checked_mul(atoms_per_unit_dec).unwrap_or(Decimal::MAX)
}

/// Basis points as the fraction the API reports, like a fee or funding rate: 200 bps is
/// `0.0200`.
#[inline]
pub fn bps_to_ratio(bps: impl Into<i64>) -> Decimal {
    Decimal::new(bps.into(), 4)
}

/// Deci-basis-points as the fraction the API reports: 1500 deci-bps is `0.01500`.
#[inline]
pub fn deci_bps_to_ratio(deci_bps: impl Into<i64>) -> Decimal {
    Decimal::new(deci_bps.into(), DECI_BPS_PER_WHOLE.ilog10())
}

/// Converts a quantity in asset units (e.g. 0.25 ETH) to atoms (u64).
///
/// Warning: If the conversion results in a fractional number of atoms, the value is
/// truncated (rounded towards zero). This happens if the scale of `units` is finer
/// than the atomicity defined by `atoms_per_unit`.
#[inline]
pub fn units_to_atoms(units: Decimal, atoms_per_unit: u64) -> Result<QuantityOfAtoms> {
    if units.is_sign_negative() {
        bail!("Quantity cannot be negative");
    }

    let atoms_per_unit_dec = Decimal::from(atoms_per_unit);
    let atoms_dec = units
        .checked_mul(atoms_per_unit_dec)
        .context("Quantity calculation overflow")?;

    atoms_dec
        .to_u64()
        .context("Quantity is too large or invalid for u64")
        .map(QuantityOfAtoms::new)
}

/// Converts a quantity in atoms (u64) to asset units (e.g. ETH).
#[inline]
pub fn atoms_to_units(atoms: QuantityOfAtoms, atoms_per_unit: u64) -> Decimal {
    if atoms_per_unit == 0 {
        return Decimal::ZERO;
    }
    let atoms_dec = Decimal::from(atoms.to_u64());
    let per_unit_dec = Decimal::from(atoms_per_unit);
    atoms_dec / per_unit_dec
}

/// Converts a signed quantity in atoms to asset units, preserving sign (negative for shorts).
#[inline]
pub fn signed_atoms_to_units(atoms: SignedQuantityOfAtoms, atoms_per_unit: u64) -> Decimal {
    let magnitude = atoms_to_units(atoms.unsigned_abs(), atoms_per_unit);
    if atoms.is_neg() {
        -magnitude
    } else {
        magnitude
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_decimal_to_atom_price_success() {
        // Example: Asset with 10^18 atoms per unit (like ETH)
        // Price: $2000.00 per ETH
        // Atoms per unit: 10^18
        // Price per atom = 2000 / 10^18 = 2 * 10^-15
        // Internal representation = (2 * 10^-15) * 10^16 = 20

        let price = Decimal::from_str("2000.0").unwrap();
        let atoms_per_unit = 1_000_000_000_000_000_000; // 10^18
        let atom_price = decimal_to_atom_price(price, atoms_per_unit).unwrap();
        assert_eq!(atom_price.to_u64(), 20);

        // Example: Asset with 10^6 atoms per unit (like USDC)
        // Price: $1.00 per USDC
        // Atoms per unit: 10^6
        // Price per atom = 1 / 10^6 = 10^-6
        // Internal representation = 10^-6 * 10^16 = 10^10

        let price = Decimal::from_str("1.0").unwrap();
        let atoms_per_unit = 1_000_000; // 10^6
        let atom_price = decimal_to_atom_price(price, atoms_per_unit).unwrap();
        assert_eq!(atom_price.to_u64(), 10_000_000_000);

        // Example: Asset with 1 atom per unit
        // Price: $1.00
        // Atoms per unit: 1
        // Price per atom = 1
        // Internal representation = 1 * 10^16
        let price = Decimal::from_str("1.0").unwrap();
        let atoms_per_unit = 1;
        let atom_price = decimal_to_atom_price(price, atoms_per_unit).unwrap();
        assert_eq!(atom_price, PriceOfAtom::ONE_DOLLAR);
    }

    #[test]
    #[should_panic(expected = "Price cannot be negative")]
    fn test_decimal_to_atom_price_negative() {
        let price = Decimal::from_str("-1.0").unwrap();
        decimal_to_atom_price(price, 100).unwrap();
    }

    #[test]
    #[should_panic(expected = "Atoms per unit cannot be zero")]
    fn test_decimal_to_atom_price_zero_atoms_per_unit() {
        let price = Decimal::from_str("1.0").unwrap();
        decimal_to_atom_price(price, 0).unwrap();
    }

    #[test]
    fn test_decimal_to_atom_price_overflow() {
        // Price: 20000.0
        // Atoms per unit: 1
        // Result: 20000 * 10^16 = 2 * 10^20 -> Overflows u64
        let price = Decimal::from_str("20000.0").unwrap();
        let result = decimal_to_atom_price(price, 1);
        assert!(result.is_err());
    }

    #[test]
    fn test_atom_price_to_decimal() {
        // Reverse of first example above
        // Internal: 20
        // Atoms per unit: 10^18
        // Expected: 2000.0
        let atom_price = PriceOfAtom::new(20).unwrap();
        let atoms_per_unit = 1_000_000_000_000_000_000;
        let decimal = atom_price_to_decimal(atom_price, atoms_per_unit);
        // 20 * 10^-16 * 10^18 = 20 * 100 = 2000
        assert_eq!(decimal.to_string(), "2000.0000000000000000");

        // Reverse of second example
        // Internal: 10^10
        // Atoms per unit: 10^6
        // Expected: 1.0
        let atom_price = PriceOfAtom::new(10_000_000_000).unwrap();
        let atoms_per_unit = 1_000_000;
        let decimal = atom_price_to_decimal(atom_price, atoms_per_unit);
        assert_eq!(decimal.to_string(), "1.0000000000000000");
    }

    #[test]
    fn test_round_trip_price() {
        let original = Decimal::from_str("123.456").unwrap();
        let atoms_per_unit = 1_000_000;
        let atom_price = decimal_to_atom_price(original, atoms_per_unit).unwrap();
        let back = atom_price_to_decimal(atom_price, atoms_per_unit);
        assert_eq!(original, back.normalize());
    }

    #[test]
    fn test_units_to_atoms() {
        let atoms_per_unit = 1_000_000_000; // 10^9 (e.g. Gwei equivalent or similar)

        // 1 unit
        let units = Decimal::from_str("1.0").unwrap();
        let atoms = units_to_atoms(units, atoms_per_unit).unwrap();
        assert_eq!(atoms, QuantityOfAtoms::new(1_000_000_000));

        // 0.5 units
        let units = Decimal::from_str("0.5").unwrap();
        let atoms = units_to_atoms(units, atoms_per_unit).unwrap();
        assert_eq!(atoms, QuantityOfAtoms::new(500_000_000));

        // Negative
        let units = Decimal::from_str("-1.0").unwrap();
        let result = units_to_atoms(units, atoms_per_unit);
        assert!(result.is_err());
    }

    #[test]
    fn test_units_to_atoms_truncation() {
        let atoms_per_unit = 100;
        // 1.234 * 100 = 123.4 -> 123
        let units = Decimal::from_str("1.234").unwrap();
        let atoms = units_to_atoms(units, atoms_per_unit).unwrap();
        assert_eq!(atoms, QuantityOfAtoms::new(123));
    }

    #[test]
    fn test_atoms_to_units() {
        let atoms_per_unit = 100;

        // 100 atoms -> 1 unit
        let units = atoms_to_units(QuantityOfAtoms::new(100), atoms_per_unit);
        assert_eq!(units, Decimal::from(1));

        // 50 atoms -> 0.5 units
        let units = atoms_to_units(QuantityOfAtoms::new(50), atoms_per_unit);
        assert_eq!(units, Decimal::from_str("0.5").unwrap());

        // Zero atoms per unit
        let units = atoms_to_units(QuantityOfAtoms::new(100), 0);
        assert_eq!(units, Decimal::ZERO);
    }

    #[test]
    fn test_signed_atoms_to_units() {
        let atoms_per_unit = 100;

        // Positive (long): 150 atoms -> 1.5 units.
        let long = signed_atoms_to_units(SignedQuantityOfAtoms::new(150), atoms_per_unit);
        assert_eq!(long, Decimal::from_str("1.5").unwrap());

        // Negative (short): the sign is preserved.
        let short = signed_atoms_to_units(SignedQuantityOfAtoms::new(-150), atoms_per_unit);
        assert_eq!(short, Decimal::from_str("-1.5").unwrap());

        // Zero stays zero.
        let zero = signed_atoms_to_units(SignedQuantityOfAtoms::ZERO, atoms_per_unit);
        assert_eq!(zero, Decimal::ZERO);
    }
}
