//! Leverage multiples.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use wincode::{SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::price_and_positions::UnsignedCentiCents;

/// A leverage multiple. Non-zero by construction so margin divisions are always defined;
/// wincode and serde decodes enforce the same (a zero on the wire is a decode error), and
/// zerocopy's `TryFromBytes` rejects a zero on the request wire the same way.
#[derive(SchemaRead, SchemaWrite)] // wincode
#[derive(Serialize, Deserialize)] // serde
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Leverage(NonZeroU32);

impl Leverage {
    pub const fn new(value: u32) -> Option<Self> {
        match NonZeroU32::new(value) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }

    pub const fn non_zero(self) -> NonZeroU32 {
        self.0
    }

    /// The initial margin `notional` takes at this leverage: `notional / leverage`, rounded up.
    #[inline]
    pub fn initial_margin_ceil(self, notional: UnsignedCentiCents) -> UnsignedCentiCents {
        notional.div_ceil(self.0)
    }

    /// The initial margin `notional` takes at this leverage: `notional / leverage`, rounded
    /// down.
    #[inline]
    pub fn initial_margin_floor(self, notional: UnsignedCentiCents) -> UnsignedCentiCents {
        notional.div_floor(self.0)
    }
}
