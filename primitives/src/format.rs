use crate::{
    asset::Asset,
    decimal::{atom_price_to_decimal, atoms_to_units},
    price_and_positions::{
        CENTI_CENTS_PER_DOLLAR, CentiCents, FundingRate, MilliBps, Notional,
        ONE_DOLLAR_IN_ATOM_PRICE_SCALE, PremiumIndex, PriceOfAtom, QuantityOfAtoms,
        SignedQuantityOfAtoms,
    },
};

pub fn percent(pc: f64) -> String {
    format!("{pc:.4}")
}

pub fn price(price: PriceOfAtom, asset: Asset) -> String {
    atom_price_to_decimal(price, asset.atoms_per_unit())
        .normalize()
        .to_string()
}

pub fn price_change(price_change: i64, asset: Asset) -> String {
    // A difference of two prices has magnitude at most `PriceOfAtom::MAX`;
    let abs_px = PriceOfAtom::new(price_change.unsigned_abs()).unwrap_or(PriceOfAtom::MAX);
    let dec = if price_change < 0 {
        -atom_price_to_decimal(abs_px, asset.atoms_per_unit())
    } else {
        atom_price_to_decimal(abs_px, asset.atoms_per_unit())
    };
    dec.normalize().to_string()
}

pub fn quantity(qty: QuantityOfAtoms, asset: Asset) -> String {
    atoms_to_units(qty, asset.atoms_per_unit())
        .normalize()
        .to_string()
}

/// A signed base-unit quantity: the magnitude as [`quantity`], with a leading `-` when
/// negative.
pub fn signed_quantity(size: SignedQuantityOfAtoms, asset: Asset) -> String {
    let magnitude = quantity(size.unsigned_abs(), asset);
    if size < SignedQuantityOfAtoms::ZERO {
        format!("-{magnitude}")
    } else {
        magnitude
    }
}

/// Format a quote volume (`sum(price_of_atom * qty_atoms)`) as a decimal dollar string.
///
/// The notional is at the atom-price scale, rescaled here to dollars. We avoid `Decimal` as a
/// `u128` can exceed its 96-bit mantissa.
pub fn quote_volume(notional: Notional) -> String {
    const SCALE: u128 = ONE_DOLLAR_IN_ATOM_PRICE_SCALE as u128;
    let raw = notional.to_u128();
    let integer = raw / SCALE;
    let remainder = raw % SCALE;
    if remainder == 0 {
        integer.to_string()
    } else {
        let frac = format!("{:016}", remainder);
        format!("{}.{}", integer, frac.trim_end_matches('0'))
    }
}

/// Format a [`CentiCents`] amount as a signed decimal dollar string (one centi-cent =
/// 10^-4 dollars), exact to 4 fractional digits with trailing zeros trimmed.
pub fn centi_cents(amount: impl Into<CentiCents>) -> String {
    const UNITS: u64 = 10_000;
    let raw = amount.into().value();
    let sign = if raw < 0 { "-" } else { "" };
    let abs = raw.unsigned_abs();
    let integer = abs / UNITS;
    let remainder = abs % UNITS;
    if remainder == 0 {
        format!("{sign}{integer}")
    } else {
        let frac = format!("{remainder:04}");
        format!("{sign}{integer}.{}", frac.trim_end_matches('0'))
    }
}

/// Parse a signed decimal dollar string into [`CentiCents`], the exact inverse of
/// [`centi_cents`]. Accepts an optional leading `-`, at least one integer digit, and an
/// optional `.` followed by 1-4 fractional digits; anything else, or a value outside `i64`
/// centi-cents, is rejected.
pub fn parse_centi_cents(s: &str) -> Result<CentiCents, String> {
    const UNITS: u64 = CENTI_CENTS_PER_DOLLAR as u64;
    let invalid = || format!("invalid dollar amount {s:?}");
    let is_digits = |d: &str| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit());

    let (negative, magnitude) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let (integer, fraction) = magnitude.split_once('.').unwrap_or((magnitude, ""));
    if !is_digits(integer)
        || (magnitude.contains('.') && !is_digits(fraction))
        || fraction.len() > 4
    {
        return Err(invalid());
    }

    let integer: u64 = integer.parse().map_err(|_| invalid())?;
    let fraction = fraction.parse::<u64>().unwrap_or(0) * 10u64.pow(4 - fraction.len() as u32);
    let raw = integer
        .checked_mul(UNITS)
        .and_then(|units| units.checked_add(fraction))
        .and_then(|abs| {
            if negative {
                0i64.checked_sub_unsigned(abs)
            } else {
                i64::try_from(abs).ok()
            }
        })
        .ok_or_else(|| format!("dollar amount {s:?} is out of range"))?;
    Ok(CentiCents::new(raw))
}

/// Serde adapter carrying a [`CentiCents`] as a decimal dollar string for `#[serde(with =
/// "format::dollars")]`.
pub mod dollars {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    use super::{centi_cents, parse_centi_cents};
    use crate::price_and_positions::CentiCents;

    pub fn serialize<S: Serializer>(amount: &CentiCents, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&centi_cents(*amount))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<CentiCents, D::Error> {
        parse_centi_cents(&String::deserialize(d)?).map_err(D::Error::custom)
    }

    /// [`dollars`](super::dollars) for an `Option<CentiCents>`, with `None` as `null`.
    pub mod option {
        use serde::{Deserialize, Deserializer, Serializer, de::Error};

        use super::super::{centi_cents, parse_centi_cents};
        use crate::price_and_positions::CentiCents;

        pub fn serialize<S: Serializer>(
            amount: &Option<CentiCents>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match amount {
                Some(amount) => s.serialize_some(&centi_cents(*amount)),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<CentiCents>, D::Error> {
            Option::<String>::deserialize(d)?
                .map(|s| parse_centi_cents(&s).map_err(D::Error::custom))
                .transpose()
        }
    }
}

/// Format a [`MilliBps`] value as a signed decimal string, exact to 7 fractional digits
/// (one milli-bps = 10^-7) with trailing zeros trimmed.
fn funding_scaled(value: MilliBps) -> String {
    const UNITS: u64 = MilliBps::UNITS_PER_ONE as u64;
    let raw = value.value();
    let sign = if raw < 0 { "-" } else { "" };
    let abs = i64::from(raw).unsigned_abs();
    let integer = abs / UNITS;
    let remainder = abs % UNITS;
    if remainder == 0 {
        format!("{sign}{integer}")
    } else {
        let frac = format!("{remainder:07}");
        format!("{sign}{integer}.{}", frac.trim_end_matches('0'))
    }
}

/// Format a funding rate as a signed decimal string with trailing fractional zeros trimmed.
pub fn funding_rate(rate: FundingRate) -> String {
    funding_scaled(rate)
}

/// Format a premium index as a signed decimal string with trailing fractional zeros trimmed.
pub fn premium_index(pi: PremiumIndex) -> String {
    funding_scaled(pi)
}

#[cfg(test)]
mod tests {
    use super::{centi_cents, funding_rate, parse_centi_cents, premium_index, price_change};
    use crate::asset::ASSETS;
    use crate::price_and_positions::{CentiCents, FundingRate, MilliBps, PremiumIndex};

    const SCALE: i32 = MilliBps::UNITS_PER_ONE;

    fn rate(raw: i32) -> FundingRate {
        FundingRate::new(raw)
    }

    #[test]
    fn formats_zero_and_whole_numbers() {
        assert_eq!(funding_rate(FundingRate::ZERO), "0");
        assert_eq!(funding_rate(rate(SCALE)), "1");
        assert_eq!(funding_rate(rate(-SCALE)), "-1");
    }

    #[test]
    fn trims_trailing_zeros_and_keeps_sign() {
        assert_eq!(funding_rate(rate(SCALE / 2)), "0.5");
        assert_eq!(funding_rate(rate(-(SCALE / 8))), "-0.125");
    }

    #[test]
    fn smallest_unit_renders_without_negative_zero() {
        // One milli-bps (10^-7) renders exactly; it never renders as "-0".
        assert_eq!(funding_rate(rate(1)), "0.0000001");
        assert_eq!(funding_rate(rate(-1)), "-0.0000001");
    }

    #[test]
    fn parse_centi_cents_round_trips_the_formatter() {
        for raw in [
            0,
            1,
            -1,
            5_000,
            12_345,
            500_000_000,
            -500_000_000,
            i64::MAX,
            i64::MIN,
        ] {
            let amount = CentiCents::new(raw);
            assert_eq!(parse_centi_cents(&centi_cents(amount)), Ok(amount), "{raw}");
        }
    }

    #[test]
    fn parse_centi_cents_accepts_untrimmed_fractions() {
        assert_eq!(parse_centi_cents("1.50"), Ok(CentiCents::new(15_000)));
        assert_eq!(parse_centi_cents("0.0001"), Ok(CentiCents::new(1)));
        assert_eq!(parse_centi_cents("-0"), Ok(CentiCents::ZERO));
    }

    #[test]
    fn parse_centi_cents_rejects_malformed_and_out_of_range_input() {
        for s in [
            "",
            "-",
            ".",
            "1.",
            ".5",
            "+1",
            " 1",
            "1 ",
            "1e6",
            "--1",
            "1.-2",
            "1.23456",
            "abc",
            "1,000",
            "922337203685477.5808",
            "-922337203685477.5809",
        ] {
            assert!(parse_centi_cents(s).is_err(), "{s:?} parsed");
        }
    }

    #[test]
    fn centi_cents_renders_dollars_with_trimmed_fraction() {
        assert_eq!(centi_cents(CentiCents::ZERO), "0");
        assert_eq!(
            centi_cents(CentiCents::from_dollars(50_000).unwrap()),
            "50000"
        );
        assert_eq!(centi_cents(CentiCents::from_cents(50).unwrap()), "0.5");
        assert_eq!(centi_cents(CentiCents::new(1)), "0.0001");
        assert_eq!(centi_cents(CentiCents::new(-1)), "-0.0001");
        assert_eq!(centi_cents(CentiCents::new(12_345)), "1.2345");
    }

    #[test]
    fn premium_index_shares_the_fixed_point_formatting() {
        // `premium_index` delegates to the same scaled formatter as `funding_rate`.
        assert_eq!(premium_index(PremiumIndex::ZERO), "0");
        assert_eq!(premium_index(PremiumIndex::new(SCALE / 2)), "0.5");
        assert_eq!(premium_index(PremiumIndex::new(-(SCALE / 8))), "-0.125");
    }

    /// No difference of two prices reaches `i64::MIN`, but formatting one saturates rather than
    /// wrapping into an out-of-range price.
    #[test]
    fn price_change_saturates_at_i64_min() {
        assert_eq!(
            price_change(i64::MIN, ASSETS.btc),
            price_change(-i64::MAX, ASSETS.btc)
        );
        assert!(price_change(i64::MIN, ASSETS.btc).starts_with('-'));
    }
}
