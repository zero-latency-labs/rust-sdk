//! Conversions between raw on-chain USDC amounts and centi-cents.

use crate::price_and_positions::{CentiCents, UnsignedCentiCents};

/// A raw USDC amount counts the token's smallest on-chain unit, 1e-6 USDC. USDC has 6 decimals
/// and `CentiCents` has 4, so one centi-cent is 100 raw USDC.
pub const USDC_RAW_PER_CENTI_CENT: u64 = 100;

// Any u64 raw amount divided by the raw-per-centi-cent scale fits in i64, so the
// conversion below never overflows.
const _: () = assert!(u64::MAX / USDC_RAW_PER_CENTI_CENT <= i64::MAX as u64);

/// Converts a raw USDC amount to CentiCents. `None` if the amount is not a whole number of
/// centi-cents.
#[inline]
pub fn usdc_raw_to_centi_cents(raw: u64) -> Option<UnsignedCentiCents> {
    raw.is_multiple_of(USDC_RAW_PER_CENTI_CENT)
        .then_some(raw / USDC_RAW_PER_CENTI_CENT)
        .and_then(UnsignedCentiCents::from_u64)
}

/// Converts CentiCents to a raw USDC amount. `None` for a negative amount.
#[inline]
pub fn centi_cents_to_usdc_raw(centi_cents: CentiCents) -> Option<u64> {
    u64::try_from(centi_cents.value())
        .ok()
        .and_then(|v| v.checked_mul(USDC_RAW_PER_CENTI_CENT))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usdc_raw_conversions() {
        assert_eq!(usdc_raw_to_centi_cents(0), Some(UnsignedCentiCents::ZERO));
        assert_eq!(
            usdc_raw_to_centi_cents(1_500_000),
            UnsignedCentiCents::new(15_000)
        );
        assert_eq!(
            usdc_raw_to_centi_cents(u64::MAX - u64::MAX % USDC_RAW_PER_CENTI_CENT),
            UnsignedCentiCents::from_u64(u64::MAX / USDC_RAW_PER_CENTI_CENT)
        );
        assert_eq!(usdc_raw_to_centi_cents(150), None);

        assert_eq!(
            centi_cents_to_usdc_raw(CentiCents::new(15_000)),
            Some(1_500_000)
        );
        assert_eq!(centi_cents_to_usdc_raw(CentiCents::new(-1)), None);

        // Round trip over the aligned domain.
        let raw = 12_345_678_900;
        let cc = usdc_raw_to_centi_cents(raw).unwrap();
        assert_eq!(centi_cents_to_usdc_raw(cc.into()), Some(raw));
    }
}
