// See `divide_by_1e12_correctness.txt` in this directory for a formal
// correctness argument covering both division functions below.

use likely_stable::unlikely;

/// Extract the sign of an i128: returns 0 if non-negative, -1 if negative.
///
/// The result is suitable for passing to [`branchless_abs_i64`],
/// [`branchless_abs_i128`], and [`apply_sign`].
#[inline(always)]
fn sign_of(value: i128) -> i64 {
    (value >> 127) as i64
}

/// Branchless absolute value of an i64.
///
/// `sign` must be the result of [`sign_of`] (i.e. 0 or -1). Any other
/// value will produce garbage (but not UB).
#[inline(always)]
fn branchless_abs_i64(value: i64, sign: i64) -> u64 {
    // Hacker's Delight, §2-4.
    ((value ^ sign).wrapping_sub(sign)) as u64
}

/// Branchless absolute value of an i128.
///
/// `sign` must be the result of [`sign_of`] (i.e. 0 or -1). Any other
/// value will produce garbage (but not UB).
#[inline(always)]
fn branchless_abs_i128(value: i128, sign: i64) -> u128 {
    // Hacker's Delight, §2-4.
    // sign as i128 sign-extends: 0 → 0, -1 → all 128 bits set.
    ((value ^ sign as i128).wrapping_sub(sign as i128)) as u128
}

/// Branchless conditional negate: restores the sign of an unsigned result.
///
/// Returns `result as i64` when `sign == 0`, `(result as i64).wrapping_neg()`
/// when `sign == -1`. `sign` must be the result of [`sign_of`], and `result`
/// must be representable as an i64 (or, if `sign == -1`, its negation must
/// be). Any other inputs will produce garbage (but not UB).
#[inline(always)]
fn apply_sign(result: u64, sign: i64) -> i64 {
    // Hacker's Delight, §2-4.
    (result as i64 ^ sign).wrapping_sub(sign)
}

#[inline]
pub(crate) fn divide_u128_by_1e12_into_i64(value: u128) -> Option<i64> {
    if value == 0 {
        return Some(0);
    }
    // Fast path: value fits in u64, single division-by-constant (~99.5% of non-zero inputs).
    // Result is at most u64::MAX / 1e12 ≈ 1.8e7, always fits in i64.
    if value <= u64::MAX as u128 {
        let result = (value as u64 / 1_000_000_000_000) as i64;
        debug_assert_eq!(
            result as u128,
            value / 1_000_000_000_000,
            "u64 fast path returned incorrect result"
        );
        return Some(result);
    }

    // floor(x / 10^12) = floor(floor(x / 2^12) / 5^12).
    let shifted = value >> 12;
    const D: u64 = 244_140_625; // 5^12

    // Mid path: shifted fits in u64 (value up to 76 bits). Single division-by-constant.
    if shifted <= u64::MAX as u128 {
        let result = (shifted as u64 / D) as i64;
        debug_assert_eq!(
            result as u128,
            value / 1_000_000_000_000,
            "mid path returned incorrect result"
        );
        return Some(result);
    }

    // Overflow check (never hit in practice).
    // Equivalent to `value >= 1_000_000_000_000 << 63` but uses `shifted` so the
    // compiler doesn't need to keep `value` alive in a register past this point.
    if unlikely(shifted >= (D as u128) << 63) {
        return None;
    }

    // Two-limb division. shifted is 65–91 bits here (shifted < 5^12 × 2^63 < 2^91).
    let d1 = (shifted >> 32) as u64;
    let d0 = shifted as u64 & 0xFFFFFFFF;

    let q1 = d1 / D;
    let r1 = d1 - q1 * D;

    let n0 = (r1 << 32) | d0;
    let q0 = n0 / D;

    let value_div_1e12 = (q1 << 32) | q0;

    debug_assert_eq!(
        value_div_1e12 as u128,
        value / 1_000_000_000_000,
        "optimized routine returned incorrect result"
    );

    Some(value_div_1e12 as i64)
}

#[inline]
pub(crate) fn divide_i128_by_1e12_into_i64(value: i128) -> Option<i64> {
    if value == 0 {
        return Some(0);
    }

    let sign = sign_of(value);

    // Fast path: abs fits in u64, single division-by-constant.
    // The top 65 bits are all identical iff value ∈ {i64::MIN, …, i64::MAX}.
    if sign == (value >> 63) as i64 {
        let abs_value = branchless_abs_i64(value as i64, sign);
        let result = abs_value / 1_000_000_000_000;
        let signed_result = apply_sign(result, sign);
        debug_assert_eq!(
            signed_result as i128,
            value / 1_000_000_000_000,
            "signed division returned incorrect result (u64 fast path)"
        );
        return Some(signed_result);
    }

    // Branchless abs: avoid a sign-dependent branch that LLVM "optimises" by
    // cloning the entire unsigned division body into both arms.
    let abs_value = branchless_abs_i128(value, sign);

    // floor(x / 10^12) = floor(floor(x / 2^12) / 5^12).
    let shifted = abs_value >> 12;
    const D: u64 = 244_140_625; // 5^12

    // Mid path: shifted fits in u64.
    if shifted <= u64::MAX as u128 {
        let result = shifted as u64 / D;
        let signed_result = apply_sign(result, sign);
        debug_assert_eq!(
            signed_result as i128,
            value / 1_000_000_000_000,
            "signed division returned incorrect result (mid path)"
        );
        return Some(signed_result);
    }

    // Overflow check (never hit in practice).
    if unlikely(shifted >= (D as u128) << 63) {
        // For negative values, the result could still be exactly i64::MIN (-2^63).
        // floor(shifted / D) == 2^63 iff shifted ∈ [D << 63, D << 63 + D).
        // We already know shifted >= D << 63 from the check above.
        if sign != 0 && shifted < (D as u128) << 63 | D as u128 {
            return Some(i64::MIN);
        }
        return None;
    }

    // Two-limb division. shifted is 65–91 bits here (abs_value < 2^103, shifted < 2^91).
    let d1 = (shifted >> 32) as u64;
    let d0 = shifted as u64 & 0xFFFFFFFF;

    let q1 = d1 / D;
    let r1 = d1 - q1 * D;

    let n0 = (r1 << 32) | d0;
    let q0 = n0 / D;

    let result = (q1 << 32) | q0;
    let signed_result = apply_sign(result, sign);
    debug_assert_eq!(
        signed_result as i128,
        value / 1_000_000_000_000,
        "signed division returned incorrect result (two-limb path)"
    );
    Some(signed_result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRILLION: u128 = 1_000_000_000_000;
    const TRILLION_SIGNED: i128 = 1_000_000_000_000;

    // --- unsigned tests ---

    #[test]
    fn test_u128_div_zero() {
        assert_eq!(divide_u128_by_1e12_into_i64(0), Some(0));
    }

    #[test]
    fn test_u128_div_less_than_1e12() {
        assert_eq!(divide_u128_by_1e12_into_i64(1), Some(0));
        assert_eq!(divide_u128_by_1e12_into_i64(TRILLION - 1), Some(0));
    }

    #[test]
    fn test_u128_div_exact_multiples() {
        assert_eq!(divide_u128_by_1e12_into_i64(TRILLION), Some(1));
        assert_eq!(divide_u128_by_1e12_into_i64(TRILLION * 2), Some(2));
        assert_eq!(
            divide_u128_by_1e12_into_i64(TRILLION * 1_000_000),
            Some(1_000_000)
        );
    }

    #[test]
    fn test_u128_div_with_remainder() {
        assert_eq!(divide_u128_by_1e12_into_i64(TRILLION + 1), Some(1));
        assert_eq!(
            divide_u128_by_1e12_into_i64(TRILLION * 3 + TRILLION - 1),
            Some(3)
        );
    }

    #[test]
    fn test_u128_div_u64_boundary() {
        let v = u64::MAX as u128;
        assert_eq!(divide_u128_by_1e12_into_i64(v), Some((v / TRILLION) as i64));
        let v = u64::MAX as u128 + 1;
        assert_eq!(divide_u128_by_1e12_into_i64(v), Some((v / TRILLION) as i64));
    }

    #[test]
    fn test_u128_div_mid_path_boundary() {
        let v = 1u128 << 76;
        assert_eq!(divide_u128_by_1e12_into_i64(v), Some((v / TRILLION) as i64));
        let v = 1u128 << 77;
        assert_eq!(divide_u128_by_1e12_into_i64(v), Some((v / TRILLION) as i64));
    }

    #[test]
    fn test_u128_div_two_limb_path() {
        for bits in [77, 80, 90, 100] {
            let v = (1u128 << bits) - 1;
            assert_eq!(
                divide_u128_by_1e12_into_i64(v),
                Some((v / TRILLION) as i64),
                "failed for {bits}-bit value"
            );
        }
    }

    #[test]
    fn test_u128_div_max_valid() {
        let v = TRILLION * (i64::MAX as u128);
        assert_eq!(divide_u128_by_1e12_into_i64(v), Some(i64::MAX));
        assert_eq!(
            divide_u128_by_1e12_into_i64(v + TRILLION - 1),
            Some(i64::MAX)
        );
    }

    #[test]
    fn test_u128_div_overflow() {
        let v = TRILLION * (i64::MAX as u128 + 1);
        assert_eq!(divide_u128_by_1e12_into_i64(v), None);
        assert_eq!(divide_u128_by_1e12_into_i64(u128::MAX), None);
    }

    #[test]
    fn test_u128_div_extreme_values() {
        assert_eq!(divide_u128_by_1e12_into_i64(u128::MAX), None);
        assert_eq!(divide_u128_by_1e12_into_i64(u128::MAX - 1), None);
        let max_valid = TRILLION * (i64::MAX as u128) + TRILLION - 1;
        assert_eq!(divide_u128_by_1e12_into_i64(max_valid), Some(i64::MAX));
        assert_eq!(divide_u128_by_1e12_into_i64(max_valid + 1), None);
    }

    #[test]
    fn test_u128_div_all_powers_of_two() {
        for bits in 0..128 {
            let v = 1u128 << bits;
            let expected = v / TRILLION;
            if expected <= i64::MAX as u128 {
                assert_eq!(
                    divide_u128_by_1e12_into_i64(v),
                    Some(expected as i64),
                    "failed for 2^{bits}"
                );
            } else {
                assert_eq!(divide_u128_by_1e12_into_i64(v), None, "failed for 2^{bits}");
            }
        }
    }

    #[test]
    fn test_u128_div_path_boundaries_with_remainder() {
        let boundaries: &[u128] = &[
            u64::MAX as u128,
            u64::MAX as u128 + 1,
            1u128 << 76,
            (1u128 << 76) + 1,
            (1u128 << 77) - 1,
            1u128 << 77,
        ];
        for &v in boundaries {
            for offset in [0u128, 1, TRILLION - 1] {
                let val = v.saturating_add(offset);
                let expected = val / TRILLION;
                if expected <= i64::MAX as u128 {
                    assert_eq!(
                        divide_u128_by_1e12_into_i64(val),
                        Some(expected as i64),
                        "failed for {val} (base 2^{} + {offset})",
                        128 - v.leading_zeros()
                    );
                }
            }
        }
    }

    // --- signed tests ---

    #[test]
    fn test_i128_div_zero() {
        assert_eq!(divide_i128_by_1e12_into_i64(0), Some(0));
    }

    #[test]
    fn test_i128_div_positive_small() {
        assert_eq!(divide_i128_by_1e12_into_i64(1), Some(0));
        assert_eq!(divide_i128_by_1e12_into_i64(TRILLION_SIGNED - 1), Some(0));
        assert_eq!(divide_i128_by_1e12_into_i64(TRILLION_SIGNED), Some(1));
        assert_eq!(
            divide_i128_by_1e12_into_i64(TRILLION_SIGNED * 42 + 123),
            Some(42)
        );
    }

    #[test]
    fn test_i128_div_negative_small() {
        assert_eq!(divide_i128_by_1e12_into_i64(-1), Some(0));
        assert_eq!(
            divide_i128_by_1e12_into_i64(-(TRILLION_SIGNED - 1)),
            Some(0)
        );
        assert_eq!(divide_i128_by_1e12_into_i64(-TRILLION_SIGNED), Some(-1));
        assert_eq!(
            divide_i128_by_1e12_into_i64(-TRILLION_SIGNED * 42 - 123),
            Some(-42)
        );
    }

    #[test]
    fn test_i128_div_truncates_toward_zero() {
        assert_eq!(divide_i128_by_1e12_into_i64(TRILLION_SIGNED + 1), Some(1));
        assert_eq!(
            divide_i128_by_1e12_into_i64(TRILLION_SIGNED * 2 - 1),
            Some(1)
        );
        assert_eq!(divide_i128_by_1e12_into_i64(-TRILLION_SIGNED - 1), Some(-1));
        assert_eq!(
            divide_i128_by_1e12_into_i64(-TRILLION_SIGNED * 2 + 1),
            Some(-1)
        );
    }

    #[test]
    fn test_i128_div_i64_boundary() {
        let v = i64::MAX as i128;
        assert_eq!(
            divide_i128_by_1e12_into_i64(v),
            Some((v / TRILLION_SIGNED) as i64)
        );
        let v = i64::MIN as i128;
        assert_eq!(
            divide_i128_by_1e12_into_i64(v),
            Some((v / TRILLION_SIGNED) as i64)
        );
    }

    #[test]
    fn test_i128_div_u64_abs_boundary() {
        let v = u64::MAX as i128 + 1;
        assert_eq!(
            divide_i128_by_1e12_into_i64(v),
            Some((v / TRILLION_SIGNED) as i64)
        );
        let v = -(u64::MAX as i128 + 1);
        assert_eq!(
            divide_i128_by_1e12_into_i64(v),
            Some((v / TRILLION_SIGNED) as i64)
        );
    }

    #[test]
    fn test_i128_div_fast_path_boundary() {
        let cases: &[i128] = &[
            i64::MAX as i128,
            i64::MAX as i128 + 1,
            i64::MIN as i128,
            i64::MIN as i128 - 1,
            u64::MAX as i128,
            u64::MAX as i128 + 1,
            -(u64::MAX as i128),
            -(u64::MAX as i128) - 1,
        ];
        for &v in cases {
            let expected = v / TRILLION_SIGNED;
            assert_eq!(
                divide_i128_by_1e12_into_i64(v),
                i64::try_from(expected).ok(),
                "failed for {v}"
            );
        }
    }

    #[test]
    fn test_i128_div_mid_path() {
        for bits in [65, 70, 76] {
            let v = (1i128 << bits) - 1;
            assert_eq!(
                divide_i128_by_1e12_into_i64(v),
                Some((v / TRILLION_SIGNED) as i64),
                "failed for positive {bits}-bit value"
            );
            assert_eq!(
                divide_i128_by_1e12_into_i64(-v),
                Some((-v / TRILLION_SIGNED) as i64),
                "failed for negative {bits}-bit value"
            );
        }
    }

    #[test]
    fn test_i128_div_two_limb_path() {
        for bits in [77, 80, 90, 100] {
            let v = (1i128 << bits) - 1;
            assert_eq!(
                divide_i128_by_1e12_into_i64(v),
                Some((v / TRILLION_SIGNED) as i64),
                "failed for positive {bits}-bit value"
            );
            assert_eq!(
                divide_i128_by_1e12_into_i64(-v),
                Some((-v / TRILLION_SIGNED) as i64),
                "failed for negative {bits}-bit value"
            );
        }
    }

    #[test]
    fn test_i128_div_max_valid_positive() {
        let v = TRILLION_SIGNED * (i64::MAX as i128);
        assert_eq!(divide_i128_by_1e12_into_i64(v), Some(i64::MAX));
    }

    #[test]
    fn test_i128_div_max_valid_negative() {
        let v = TRILLION_SIGNED * (i64::MIN as i128);
        assert_eq!(divide_i128_by_1e12_into_i64(v), Some(i64::MIN));
    }

    #[test]
    fn test_i128_div_i64_min_exact() {
        let v = -TRILLION_SIGNED * (1i128 << 63);
        assert_eq!(divide_i128_by_1e12_into_i64(v), Some(i64::MIN));
        let v = -TRILLION_SIGNED * (1i128 << 63) - (TRILLION_SIGNED - 1);
        assert_eq!(divide_i128_by_1e12_into_i64(v), Some(i64::MIN));
    }

    #[test]
    fn test_i128_div_overflow_positive() {
        let v = TRILLION_SIGNED * (i64::MAX as i128 + 1);
        assert_eq!(divide_i128_by_1e12_into_i64(v), None);
    }

    #[test]
    fn test_i128_div_overflow_negative() {
        let v = TRILLION_SIGNED * (i64::MIN as i128 - 1);
        assert_eq!(divide_i128_by_1e12_into_i64(v), None);
    }

    #[test]
    fn test_i128_div_extreme_values() {
        assert_eq!(divide_i128_by_1e12_into_i64(i128::MIN), None);
        assert_eq!(divide_i128_by_1e12_into_i64(i128::MAX), None);
        assert_eq!(divide_i128_by_1e12_into_i64(i128::MIN + 1), None);
        assert_eq!(divide_i128_by_1e12_into_i64(i128::MAX - 1), None);
    }

    #[test]
    fn test_i128_div_near_overflow_with_remainder() {
        let v = TRILLION_SIGNED * (i64::MAX as i128) + TRILLION_SIGNED - 1;
        assert_eq!(divide_i128_by_1e12_into_i64(v), Some(i64::MAX));
        let v = TRILLION_SIGNED * (i64::MIN as i128) - TRILLION_SIGNED + 1;
        assert_eq!(divide_i128_by_1e12_into_i64(v), Some(i64::MIN));
    }

    #[test]
    fn test_i128_div_symmetry() {
        for x in [
            TRILLION_SIGNED,
            TRILLION_SIGNED * 7,
            TRILLION_SIGNED * 1_000_000,
            (1i128 << 80) / TRILLION_SIGNED * TRILLION_SIGNED,
        ] {
            let pos = divide_i128_by_1e12_into_i64(x).unwrap();
            let neg = divide_i128_by_1e12_into_i64(-x).unwrap();
            assert_eq!(pos, -neg, "symmetry broken for x={x}");
        }
    }

    #[test]
    fn test_i128_div_all_powers_of_two() {
        for bits in 0..127 {
            let v = 1i128 << bits;
            let expected = v / TRILLION_SIGNED;
            assert_eq!(
                divide_i128_by_1e12_into_i64(v),
                i64::try_from(expected).ok(),
                "failed for +2^{bits}"
            );
            assert_eq!(
                divide_i128_by_1e12_into_i64(-v),
                i64::try_from(-expected).ok(),
                "failed for -2^{bits}"
            );
        }
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(100_000))]

            #[test]
            fn u128_div_matches_naive(value: u128) {
                let expected = value / TRILLION;
                let result = divide_u128_by_1e12_into_i64(value);
                if expected <= i64::MAX as u128 {
                    prop_assert_eq!(result, Some(expected as i64));
                } else {
                    prop_assert_eq!(result, None);
                }
            }

            #[test]
            fn i128_div_matches_naive(value: i128) {
                let expected = value / TRILLION_SIGNED;
                let result = divide_i128_by_1e12_into_i64(value);
                match i64::try_from(expected) {
                    Ok(e) => prop_assert_eq!(result, Some(e)),
                    Err(_) => prop_assert_eq!(result, None),
                }
            }
        }
    }
}
