//! Vault share counts.

use std::mem::MaybeUninit;

use serde::{Deserialize, Serialize};
use wincode::config::Config;
use wincode::error::ReadError;
use wincode::io::Reader;
use wincode::{ReadResult, SchemaRead, SchemaWrite};

use crate::id::decimal_string_id;

/// The minimum size for vault deposits and withdrawals. A withdrawal of all shares an account holds
/// is also accepted.
pub const VAULT_MIN_REQUEST_SHARES: Shares = Shares::new_const(100_000);

/// The maximum size for a vault deposit.
pub const VAULT_MAX_DEPOSIT_SHARES: Shares = Shares::new_const(1_000_000_000_000);

/// A number of shares in the vault, at most [`Shares::MAX`] so a count fits a signed 64-bit
/// integer.
// `SchemaRead` (wincode) is hand-written to enforce the bound.
#[derive(SchemaWrite)] // wincode stuff
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Shares(u64);

/// A share count crosses JSON as a decimal string, like every 64-bit id (see
/// [`crate::id::decimal_string_id`]): a JSON number loses exactness above 2^53, and a count runs
/// to [`Shares::MAX`]. Binary formats carry the raw `u64`.
impl Serialize for Shares {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        decimal_string_id::serialize(self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for Shares {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = decimal_string_id::deserialize(deserializer)?;
        Self::new(raw).ok_or_else(|| serde::de::Error::custom("share count above Shares::MAX"))
    }
}

impl Shares {
    pub const ZERO: Self = Self(0);

    pub const MAX: Self = Self(i64::MAX as u64);

    /// `None` above [`Self::MAX`].
    #[inline(always)]
    pub const fn new(shares: u64) -> Option<Self> {
        if shares <= Self::MAX.0 {
            Some(Self(shares))
        } else {
            None
        }
    }

    /// Wrap a count known to be at most [`Self::MAX`], allowing for const initialization.
    ///
    /// This will panic at runtime (or compile-time in a const context) if it is above.
    #[inline(always)]
    pub const fn new_const(shares: u64) -> Self {
        assert!(shares <= Self::MAX.0, "share count exceeds the maximum");
        Self(shares)
    }

    pub const fn to_u64(self) -> u64 {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// `None` past [`Self::MAX`].
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(sum) => Self::new(sum),
            None => None,
        }
    }

    /// `None` on underflow.
    pub const fn checked_sub(self, other: Self) -> Option<Self> {
        match self.0.checked_sub(other.0) {
            Some(difference) => Some(Self(difference)),
            None => None,
        }
    }
}

// Hand-written to enforce the invariant: the raw count must not exceed `MAX`.
//
// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for Shares
where
    u64: SchemaRead<'de, C, Dst = u64>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let raw = <u64 as SchemaRead<'de, C>>::get(reader)?;
        let Some(shares) = Self::new(raw) else {
            return Err(ReadError::Custom("share count exceeds the maximum"));
        };
        dst.write(shares);
        Ok(())
    }
}
