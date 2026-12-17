//! Value-invariant machinery for wire types: every `#[repr(C)]` wire struct decodes as a
//! layout-identical raw stand-in whose fields are checked before the real type is produced.

use std::fmt::{Debug, Formatter, Result as FmtResult};
use std::mem::MaybeUninit;
use std::ptr::from_ref;

use wincode::config::Config;
use wincode::io::{Reader, Writer};
use wincode::{ReadResult, SchemaRead, SchemaWrite, WriteResult};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

pub use types_derive::Invariant;

use crate::common::{KeyRole, SideFilter};
use crate::ethereum::EthereumAddress;
use crate::id::{AccountId, PortfolioId, PortfolioIndex, RequestId, SubaccountIndex};
use crate::margin::Leverage;
use crate::market::MarketStatus;
use crate::price_and_positions::{CentiCents, MilliBps, QuantityOfAtoms, SignedQuantityOfAtoms};
use crate::slippage::SlippageDeciBps;
use crate::time::{ConditionalOrderExpiryFlag, OrderExpiryFlag, SessionExpiryMillis, TimeStamp};

/// An invariant-carrying type together with its wire form: the layout-identical stand-in that
/// untrusted bytes decode as.
///
/// # Safety
///
/// Implementors must guarantee:
/// - `Self` and `Self::Raw` have identical layouts: the same size, same alignment, and every field
///   at the same offset.
/// - `from_raw` is value-preserving: whenever it returns `Some(x)`, the bytes of `x` are identical
///   to the bytes of the input, so `Some` implies the raw bytes are a valid `Self`.
pub unsafe trait Invariant: Sized {
    /// The wire form: layout-identical to `Self`, decodable from untrusted bytes.
    type Raw: TryFromBytes + KnownLayout + Immutable + Copy;

    /// Checked, field-exhaustive conversion out of the wire form.
    fn from_raw(raw: Self::Raw) -> Option<Self>;
}

/// Marks a type whose only invariants are structural, i.e. fully validated by zerocopy's
/// `TryFromBytes`, giving it the identity [`Invariant`] (`Raw = Self`).
///
/// This is a safe trait: the `TryFromBytes` supertrait is the real gate.
pub trait IdentityInvariant: Sized + TryFromBytes + KnownLayout + Immutable + Copy {}

// SAFETY: `Raw = Self`: layout identity is trivial and `from_raw` is the identity.
unsafe impl<T: IdentityInvariant> Invariant for T {
    type Raw = Self;

    #[inline]
    fn from_raw(raw: Self::Raw) -> Option<Self> {
        Some(raw)
    }
}

/// The wire form of an [`Invariant`] type `T`: layout-identical to `T`, but decodable from
/// untrusted bytes because it stores `T::Raw` and so carries no value invariants. The only way
/// out is the checked [`Self::check`].
#[derive(TryFromBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Clone, Copy, Debug)]
#[repr(transparent)] // Required to ensure bytes are identical to T::Raw.
pub struct Wire<T: Invariant>(T::Raw);

impl<T: Invariant> Wire<T> {
    /// Convert into the checked type, returning `None` if any invariant fails.
    #[inline]
    pub fn check(self) -> Option<T> {
        T::from_raw(self.0)
    }
}

/// Reinterpret a validated raw value as its checked counterpart, in place.
#[inline]
pub fn checked_ref<C: Invariant>(raw: &C::Raw) -> Result<&C, &'static str> {
    if C::from_raw(*raw).is_none() {
        return Err("Invalid request field values");
    }
    // SAFETY: the `Invariant` contract: the layouts are identical and `from_raw` returning
    // `Some` implies the raw bytes are a valid `C`.
    Ok(unsafe { &*from_ref(raw).cast::<C>() })
}

impl IdentityInvariant for bool {}
impl IdentityInvariant for u16 {}
impl IdentityInvariant for AccountId {}
impl IdentityInvariant for CentiCents {}
impl IdentityInvariant for ConditionalOrderExpiryFlag {}
impl IdentityInvariant for EthereumAddress {}
impl IdentityInvariant for KeyRole {}
impl IdentityInvariant for Leverage {}
impl IdentityInvariant for MarketStatus {}
impl IdentityInvariant for MilliBps {}
impl IdentityInvariant for OrderExpiryFlag {}
impl IdentityInvariant for PortfolioId {}
impl IdentityInvariant for PortfolioIndex {}
impl IdentityInvariant for QuantityOfAtoms {}
impl IdentityInvariant for SideFilter {}
impl IdentityInvariant for SignedQuantityOfAtoms {}
impl IdentityInvariant for SlippageDeciBps {}
impl IdentityInvariant for SubaccountIndex {}
impl IdentityInvariant for TimeStamp {}
impl<const N: usize> IdentityInvariant for [u8; N] {}

// SAFETY: `SessionExpiryMillis` is `repr(transparent)` over `u64`, so the layouts are identical,
// and `from_wire` returns the raw value unchanged when it returns `Some`.
unsafe impl Invariant for SessionExpiryMillis {
    type Raw = u64;

    #[inline]
    fn from_raw(raw: u64) -> Option<Self> {
        SessionExpiryMillis::from_wire(raw)
    }
}

// SAFETY: `RequestId` is `repr(transparent)` over sixteen bytes, so the layouts are identical, and
// `from_bytes` wraps the raw bytes unchanged when it returns `Ok`.
unsafe impl Invariant for RequestId {
    type Raw = [u8; 16];

    #[inline]
    fn from_raw(raw: [u8; 16]) -> Option<Self> {
        RequestId::from_bytes(raw).ok()
    }
}

/// A wire byte whose only valid bit pattern is `0x00`.
///
/// A single-variant `#[repr(u8)]` enum rather than a plain `u8`. Zerocopy's derived
/// `TryFromBytes` validates a fieldless enum's discriminant against its declared variants, so
/// with `Zero = 0` as the sole variant, `0x00` is the only byte that decodes.
#[repr(u8)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, SchemaWrite, SchemaRead)]
enum ZeroByte {
    #[default]
    Zero = 0,
}

/// Explicit padding: `N` reserved wire bytes that must be zero.
#[repr(transparent)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pad<const N: usize>([ZeroByte; N]);

impl<const N: usize> Pad<N> {
    /// The only inhabitant: all bytes zero.
    pub const ZERO: Self = Self([ZeroByte::Zero; N]);
}

impl<const N: usize> Default for Pad<N> {
    #[inline(always)]
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> Debug for Pad<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(f, "Pad<{N}>")
    }
}

impl<const N: usize> IdentityInvariant for Pad<N> {}

// The wincode impls below are pure delegation to `[ZeroByte; N]`.
//
// SAFETY: `TYPE_META` is left at its `Dynamic` default; `size_of` matches the delegated write.
unsafe impl<C: Config, const N: usize> SchemaWrite<C> for Pad<N>
where
    [ZeroByte; N]: SchemaWrite<C, Src = [ZeroByte; N]>,
{
    type Src = Self;

    #[inline]
    fn size_of(src: &Self) -> WriteResult<usize> {
        <[ZeroByte; N] as SchemaWrite<C>>::size_of(&src.0)
    }

    #[inline]
    fn write(writer: impl Writer, src: &Self) -> WriteResult<()> {
        <[ZeroByte; N] as SchemaWrite<C>>::write(writer, &src.0)
    }
}

// SAFETY: `TYPE_META` is left at its `Dynamic` default; `dst` is initialized only on the `Ok`
// path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config, const N: usize> SchemaRead<'de, C> for Pad<N>
where
    [ZeroByte; N]: SchemaRead<'de, C, Dst = [ZeroByte; N]>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self>) -> ReadResult<()> {
        dst.write(Self(<[ZeroByte; N] as SchemaRead<'de, C>>::get(reader)?));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use zerocopy::TryFromBytes;

    use super::Pad;
    use crate::test_codec::{decode, encode};

    #[test]
    fn zerocopy_accepts_only_zero_padding() {
        assert!(Pad::<3>::try_read_from_bytes(&[0, 0, 0]).is_ok());
        for i in 0..3 {
            let mut bytes = [0u8; 3];
            bytes[i] = 1;
            assert!(Pad::<3>::try_read_from_bytes(&bytes).is_err());
        }
    }

    #[test]
    fn wincode_format_matches_byte_array() {
        assert_eq!(encode(&Pad::<4>::ZERO), encode(&[0u8; 4]));
    }

    #[test]
    fn wincode_accepts_only_zero_padding() {
        assert!(decode::<Pad<4>>(&[0; 4]).is_ok());
        assert!(decode::<Pad<4>>(&[0, 0, 1, 0]).is_err());
    }
}
