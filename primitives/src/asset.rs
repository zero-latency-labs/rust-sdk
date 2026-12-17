//! Types relating to assets.

use std::fmt;
use std::mem;
use std::mem::MaybeUninit;
use std::num::NonZeroU16;
use std::str::FromStr;

use serde::Deserializer;
use wincode::config::Config;
use wincode::error::ReadError;
use wincode::io::Reader;
use wincode::{ReadResult, SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout};

use crate::invariant::Invariant;
#[cfg(any(test, feature = "test_utils"))]
use crate::price_and_positions::{
    CENTI_CENTS_IN_ATOM_PRICE_SCALE, CentiCents, SignedQuantityOfAtoms,
};
use crate::price_and_positions::{PriceOfAtom, QuantityOfAtoms, UnsignedCentiCents};

// ─── Core types ─────────────────────────────────────────────────────────────

/// A dense map from [`Asset`] to `T`, with a named field per real asset.
///
/// `#[repr(C)]` with all fields sharing one type guarantees a layout
/// identical to `[T; ASSET_COUNT]`.
///
/// Field order is the id order (see [`Asset`]), so a new asset goes at the end.
#[derive(SchemaRead, SchemaWrite, Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct AssetMap<T> {
    pub usdc: T,
    pub eth: T,
    pub btc: T,
    pub sol: T,
    pub xrp: T,
    pub uni: T,
    pub aave: T,
    pub hype: T,
    pub zec: T,
    pub pump: T,
    pub lit: T,
    pub ena: T,
    pub doge: T,
    pub near: T,
    pub link: T,
    pub tao: T,
    pub sui: T,
    pub bnb: T,
    pub xpl: T,
    pub wld: T,
    pub crv: T,
    pub ada: T,
    pub ondo: T,
    pub avax: T,
    pub arb: T,
}

/// The total number of assets.
pub const ASSET_COUNT: usize = mem::size_of::<AssetMap<u8>>();

/// An asset identifier.
///
/// `#[repr(transparent)]` newtype over `NonZeroU16` with the invariant that
/// `1 <= id <= ASSET_COUNT`, so `Option<Asset>` is two bytes. There is no public constructor;
/// obtain values from [`ASSETS`] (e.g. `ASSETS.btc`) or [`Asset::from_repr`].
///
/// On the wire it is a 16-bit little-endian id: Usdc=1, Eth=2, Btc=3, Sol=4, ..., in [`AssetMap`]
/// field order. Ids start at 1 so that a zeroed field never names an asset. USDC, the collateral
/// asset, comes first; ETH, the native asset of the chain we settle on, second.
///
/// Assets should probably never be deleted. Gaps would be problematic (per above), and
/// repurposing old ids could create security concerns.
// Every way in checks the id range, which is what makes `AssetMap`'s unchecked indexing sound:
// `SchemaRead` (wincode) and `Deserialize` (serde) are hand-written, and there is no zerocopy
// decode impl (`TryFromBytes`) as the range cannot be enforced there; wire structs decode it
// through `Invariant` instead.
#[derive(IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(SchemaWrite)] // wincode stuff
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)] // Required to ensure the layout matches its raw form (`u16`).
pub struct Asset {
    id: NonZeroU16,
}

/// Every [`Asset`] value, in declaration order.
pub const ASSETS: AssetMap<Asset> = {
    let mut assets = [Asset {
        id: NonZeroU16::MIN,
    }; ASSET_COUNT];
    let mut i = 0;
    while i < ASSET_COUNT {
        assets[i].id = NonZeroU16::new(i as u16 + 1).unwrap();
        i += 1;
    }
    // SAFETY: AssetMap<Asset> is repr(C) with ASSET_COUNT fields of type Asset, the same layout
    // as [Asset; ASSET_COUNT].
    unsafe { mem::transmute(assets) }
};

// ─── Per-asset data ─────────────────────────────────────────────────────────

/// String name for each asset.
pub const ASSET_NAMES: AssetMap<&'static str> = AssetMap {
    usdc: "USDC",
    eth: "ETH",
    btc: "BTC",
    sol: "SOL",
    xrp: "XRP",
    uni: "UNI",
    aave: "AAVE",
    hype: "HYPE",
    zec: "ZEC",
    pump: "PUMP",
    lit: "LIT",
    ena: "ENA",
    doge: "DOGE",
    near: "NEAR",
    link: "LINK",
    tao: "TAO",
    sui: "SUI",
    bnb: "BNB",
    xpl: "XPL",
    wld: "WLD",
    crv: "CRV",
    ada: "ADA",
    ondo: "ONDO",
    avax: "AVAX",
    arb: "ARB",
};

/// Atoms per whole unit for each asset. Always a power of ten, so a power-of-ten step in atoms is
/// a power-of-ten step in units.
///
/// A listing takes the smallest power of ten with `atoms_per_unit >= 1111 * price`, which
/// keeps a `PriceOfAtom` (`dollars * 1e16 / atoms_per_unit`) a safe 53-bit integer for the
/// frontend with three orders of magnitude of price headroom. BTC, SOL and XRP predate the rule
/// and count in their chain's own unit, ETH in a custom 10^10 atom; each has more atoms per unit
/// than the rule asks for, so their per-atom prices are smaller still.
///
/// The settlement contract registers each asset with the size of its atom in the token's smallest
/// unit, so this table and the contract's registry must agree.
pub const ATOMS_PER_UNIT: AssetMap<u64> = AssetMap {
    // The atom for USDC is the centi-cent, where `1 USDC = 10^4 centi-cents`.
    //
    // As the raw unit is 10^{-6} USDC, the atom is 100 raw units.
    usdc: 10_000,

    // Wei is too granular for our purposes; just ~19 ETH in wei would exceed 64 bits.
    // Thus we introduce a custom atom of 10^8 wei. 1 ETH = 10^18 wei = 10^10 atoms.
    eth: 10_000_000_000,

    // 1 BTC = 1e8 sats, so the total number of sats is 21e6 * 1e8 = 21e14.
    // This easily fits in a u64, so no custom atom is needed.
    btc: 100_000_000,

    // 1 SOL = 10^9 lamports (native Solana precision).
    sol: 1_000_000_000,

    // 1 XRP = 10^6 drops (native XRP Ledger precision).
    xrp: 1_000_000,

    // 1 UNI = 10^18 wei (Ethereum ERC-20); price-derived here.
    uni: 10_000,

    // 1 AAVE = 10^18 wei (Ethereum ERC-20); price-derived here.
    aave: 1_000_000,

    // 1 HYPE = 10^8 base units; price-derived here.
    hype: 100_000,

    // 1 ZEC = 10^8 zatoshi; price-derived here.
    zec: 1_000_000,

    // 1 PUMP = 10^6 units (Solana SPL mint); price-derived here.
    pump: 10,

    // 1 LIT = 10^18 wei (Ethereum ERC-20); price-derived here.
    lit: 10_000,

    // 1 ENA = 10^18 wei (Ethereum ERC-20); price-derived here.
    ena: 1_000,

    // 1 DOGE = 10^8 satoshis; price-derived here.
    doge: 100,

    // 1 NEAR = 10^24 yoctoNEAR; price-derived here.
    near: 10_000,

    // 1 LINK = 10^18 wei (Ethereum ERC-20); price-derived here.
    link: 100_000,

    // 1 TAO = 10^9 RAO; price-derived here.
    tao: 1_000_000,

    // 1 SUI = 10^9 MIST; price-derived here.
    sui: 1_000,

    // 1 BNB = 10^18 wei on BNB Smart Chain (10^8 on old BEP-2); price-derived here.
    bnb: 1_000_000,

    // 1 XPL = 10^18 wei (Plasma's native gas token); price-derived here.
    xpl: 100,

    // 1 WLD = 10^18 wei (Ethereum ERC-20); price-derived here.
    wld: 1_000,

    // 1 CRV = 10^18 wei (Ethereum ERC-20); price-derived here.
    crv: 1_000,

    // 1 ADA = 10^6 lovelace; price-derived here.
    ada: 1_000,

    // 1 ONDO = 10^18 wei (Ethereum ERC-20); price-derived here.
    ondo: 1_000,

    // 1 AVAX = 10^18 wei on the C-Chain (10^9 nAVAX on X and P); price-derived here.
    avax: 10_000,

    // 1 ARB = 10^18 wei (Arbitrum One ERC-20); price-derived here.
    arb: 1_000,
};

/// Per-asset reference price in [`CentiCents`] (`$0.0001`); [`Asset::default_price`],
/// [`Asset::default_price_dollars`] and [`Asset::default_token_price`] derive from it. Round
/// numbers near each asset's listing price; sub-dollar assets need the four decimals.
#[cfg(any(test, feature = "test_utils"))]
const DEFAULT_PRICE_CENTICENTS: AssetMap<i64> = AssetMap {
    usdc: 10_000,
    eth: 30_000_000,
    btc: 500_000_000,
    sol: 1_500_000,
    xrp: 10_000,
    uni: 100_000,
    aave: 3_000_000,
    hype: 800_000,
    zec: 8_000_000,
    pump: 40,
    lit: 36_000,
    ena: 1_600,
    doge: 800,
    near: 19_000,
    link: 110_000,
    tao: 2_200_000,
    sui: 7_200,
    bnb: 6_800_000,
    xpl: 840,
    wld: 3_600,
    crv: 3_700,
    ada: 2_000,
    ondo: 3_400,
    avax: 72_000,
    arb: 1_100,
};

// ─── Named-field map impls ──────────────────────────────────────────────────

/// The impls shared by the named-field dense maps, [`AssetMap`] and
/// [`PerpMarketMap`](crate::market::PerpMarketMap).
///
/// `$map<T>` must be `#[repr(C)]` with `$count` fields, all of type `T`, and every `$key` must
/// have `index() < $count`; the `get_unchecked` in `Index` relies on both. `$keys` is the
/// `$map<$key>` holding every key in its own slot.
#[doc(hidden)]
#[macro_export]
macro_rules! named_map_impls {
    ($map:ident, $key:ident, $keys:ident, $count:ident) => {
        // Compile-time layout verification.
        const _: () = {
            assert!(::std::mem::size_of::<$map<u8>>() == $count);
            assert!(::std::mem::size_of::<$map<u16>>() == $count * 2);
            assert!(::std::mem::size_of::<$map<u64>>() == $count * 8);
            assert!(::std::mem::size_of::<$map<$key>>() == $count * ::std::mem::size_of::<$key>());
            assert!($count <= u16::MAX as usize);
        };

        impl<T> $map<T> {
            #[inline(always)]
            const fn as_slice(&self) -> &[T; $count] {
                // SAFETY: #[repr(C)] with $count same-typed fields = [T; $count].
                unsafe { &*(self as *const Self as *const [T; $count]) }
            }

            #[inline(always)]
            fn as_slice_mut(&mut self) -> &mut [T; $count] {
                unsafe { &mut *(self as *mut Self as *mut [T; $count]) }
            }

            /// Build a map by calling `f` with each index `0..$count`.
            #[inline]
            pub fn from_fn<F: FnMut(usize) -> T>(f: F) -> Self {
                Self::from(::std::array::from_fn::<T, $count, F>(f))
            }

            /// A map holding `value` at `key` and every other slot at its [`Default`].
            #[inline]
            pub fn single(key: $key, value: T) -> Self
            where
                T: Default,
            {
                let mut map = Self::default();
                map[key] = value;
                map
            }

            /// Build a map by running `f` for each key.
            #[inline]
            pub fn from_keys<F: FnMut($key) -> T>(mut f: F) -> Self {
                $keys.map_ref(|key| f(*key))
            }

            /// Build a map by running the fallible `f` for each key; returns the first error.
            #[inline]
            pub fn try_from_keys<E, F: FnMut($key) -> Result<T, E>>(mut f: F) -> Result<Self, E> {
                $keys.try_map_ref(|key| f(*key))
            }

            /// Apply `f` to each element by reference, producing a new map.
            #[inline]
            pub fn map_ref<U, F: FnMut(&T) -> U>(&self, mut f: F) -> $map<U> {
                $map::from_fn(|i| f(&self.as_slice()[i]))
            }

            /// Apply `f` to each key and its value, consuming the map.
            #[inline]
            pub fn map<U, F: FnMut($key, T) -> U>(self, mut f: F) -> $map<U> {
                let mut keys = $keys.as_slice().iter();
                $map::from(
                    <[T; $count]>::from(self)
                        .map(|value| f(*keys.next().expect("one key per slot"), value)),
                )
            }

            /// Like [`Self::map_ref`] but the mapping is fallible; returns the first error.
            #[inline]
            pub fn try_map_ref<U, E, F: FnMut(&T) -> Result<U, E>>(
                &self,
                mut f: F,
            ) -> Result<$map<U>, E> {
                // `[U; N]` can't be built element by element on stable, but `$map<Option<U>>`
                // can: remember the first error and leave the remaining slots `None`.
                let mut first_err = None;
                let mut mapped = $map::<Option<U>>::from_fn(|i| {
                    if first_err.is_some() {
                        return None;
                    }
                    f(&self.as_slice()[i]).map_err(|e| first_err = Some(e)).ok()
                });
                match first_err {
                    Some(e) => Err(e),
                    None => Ok($map::from_fn(|i| {
                        mapped.as_slice_mut()[i]
                            .take()
                            .expect("no error implies every slot mapped")
                    })),
                }
            }

            /// Iterate over `(key, &T)` pairs.
            #[inline]
            pub fn iter(&self) -> impl Iterator<Item = ($key, &T)> {
                $key::iter().zip(self.as_slice())
            }

            /// Iterate over `(key, T)` pairs (values copied).
            #[inline]
            pub fn iter_copies(&self) -> impl Iterator<Item = ($key, T)> + '_
            where
                T: Copy,
            {
                self.iter().map(|(k, v)| (k, *v))
            }

            /// Iterate over values.
            #[inline]
            pub fn values(&self) -> impl Iterator<Item = &T> {
                self.as_slice().iter()
            }

            /// Iterate over values, mutably.
            #[inline]
            pub fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
                self.as_slice_mut().iter_mut()
            }
        }

        impl<T: Default> Default for $map<T> {
            fn default() -> Self {
                Self::from_fn(|_| T::default())
            }
        }

        impl<T> ::std::ops::Index<$key> for $map<T> {
            type Output = T;

            #[inline(always)]
            fn index(&self, key: $key) -> &T {
                // SAFETY: the key's invariant guarantees index() < $count.
                unsafe { self.as_slice().get_unchecked(key.index()) }
            }
        }

        impl<T> ::std::ops::IndexMut<$key> for $map<T> {
            #[inline(always)]
            fn index_mut(&mut self, key: $key) -> &mut T {
                unsafe { self.as_slice_mut().get_unchecked_mut(key.index()) }
            }
        }

        impl<T> AsRef<[T; $count]> for $map<T> {
            #[inline(always)]
            fn as_ref(&self) -> &[T; $count] {
                self.as_slice()
            }
        }

        impl<T> AsMut<[T; $count]> for $map<T> {
            #[inline(always)]
            fn as_mut(&mut self) -> &mut [T; $count] {
                self.as_slice_mut()
            }
        }

        /// Positional: the value at index `i` lands at the key whose `index()` is `i`.
        impl<T> From<[T; $count]> for $map<T> {
            #[inline]
            fn from(array: [T; $count]) -> Self {
                let array = ::std::mem::ManuallyDrop::new(array);
                // SAFETY: #[repr(C)] with $count same-typed fields = [T; $count]. `array` is never
                // dropped, so each value moves exactly once.
                unsafe { ::std::ptr::read(&*array as *const [T; $count] as *const Self) }
            }
        }

        impl<T> From<$map<T>> for [T; $count] {
            #[inline]
            fn from(map: $map<T>) -> Self {
                let map = ::std::mem::ManuallyDrop::new(map);
                // SAFETY: as for the other direction.
                unsafe { ::std::ptr::read(map.as_slice()) }
            }
        }
    };
}

named_map_impls!(AssetMap, Asset, ASSETS, ASSET_COUNT);

// Id 0 is the niche: an absent asset costs nothing.
const _: () = assert!(mem::size_of::<Option<Asset>>() == mem::size_of::<u16>());

// ─── Asset impl ─────────────────────────────────────────────────────────────

impl Asset {
    pub const COUNT: usize = ASSET_COUNT;

    /// The wire id (guaranteed `1..=ASSET_COUNT`).
    #[inline(always)]
    pub const fn id(self) -> u16 {
        self.id.get()
    }

    /// The position in an [`AssetMap`] (guaranteed `< ASSET_COUNT`).
    #[inline(always)]
    pub const fn index(self) -> usize {
        self.id.get() as usize - 1
    }

    /// Construct from a wire id, returning `None` if out of range.
    #[inline]
    pub fn from_repr(id: u16) -> Option<Self> {
        let id = NonZeroU16::new(id)?;
        (usize::from(id.get()) <= ASSET_COUNT).then_some(Asset { id })
    }

    /// Iterate over all assets in declaration order.
    #[inline]
    pub fn iter() -> impl Iterator<Item = Asset> {
        ASSETS.as_ref().iter().copied()
    }

    #[inline]
    pub const fn atoms_per_unit(self) -> u64 {
        ATOMS_PER_UNIT.as_slice()[self.index()]
    }

    /// The price of one whole unit of this asset in centi-cents, given its
    /// per-atom price. `None` if the value would overflow.
    #[inline]
    pub fn unit_price_in_centicents(self, price: PriceOfAtom) -> Option<UnsignedCentiCents> {
        QuantityOfAtoms::new(self.atoms_per_unit()).compute_notional_value_in_centicents(price)
    }
}

// ─── Asset: trait impls ─────────────────────────────────────────────────────

impl fmt::Display for Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(ASSET_NAMES[*self])
    }
}

impl fmt::Debug for Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(ASSET_NAMES[*self])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetParseError;

impl fmt::Display for AssetParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown asset")
    }
}

impl std::error::Error for AssetParseError {}

impl FromStr for Asset {
    type Err = AssetParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ASSET_NAMES
            .iter()
            .find(|(_, name)| s.eq_ignore_ascii_case(name))
            .map(|(asset, _)| asset)
            .ok_or(AssetParseError)
    }
}

impl AsRef<str> for Asset {
    #[inline]
    fn as_ref(&self) -> &str {
        ASSET_NAMES[*self]
    }
}

impl From<Asset> for usize {
    #[inline(always)]
    fn from(value: Asset) -> Self {
        value.index()
    }
}

impl serde::Serialize for Asset {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(ASSET_NAMES[*self])
    }
}

impl<'de> serde::Deserialize<'de> for Asset {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AssetVisitor;

        impl<'de> serde::de::Visitor<'de> for AssetVisitor {
            type Value = Asset;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an asset name like \"BTC\"")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Asset, E> {
                s.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(AssetVisitor)
    }
}

// Hand-written to enforce the invariant: the id must be in `1..=ASSET_COUNT`.
//
// SAFETY: `dst` is initialized only on the `Ok` path, via the single `dst.write(..)`.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for Asset
where
    u16: SchemaRead<'de, C, Dst = u16>,
{
    type Dst = Self;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let id = <u16 as SchemaRead<'de, C>>::get(reader)?;
        let Some(asset) = Self::from_repr(id) else {
            return Err(ReadError::Custom("unknown asset id"));
        };
        dst.write(asset);
        Ok(())
    }
}

// SAFETY: `Asset` is `repr(transparent)` over `NonZeroU16`, which has `u16`'s layout, and
// `from_raw` (= `from_repr`) returns the wrapped input unchanged and refuses 0, so `Some` implies
// the raw bytes are a valid `Asset`.
unsafe impl Invariant for Asset {
    type Raw = u16;

    #[inline]
    fn from_raw(raw: u16) -> Option<Self> {
        Self::from_repr(raw)
    }
}

// ─── test_utils ─────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test_utils"))]
impl Asset {
    /// The reference price as a `Decimal` dollar value, exact to four decimals.
    #[inline]
    pub fn default_price_dollars(self) -> rust_decimal::Decimal {
        rust_decimal::Decimal::new(DEFAULT_PRICE_CENTICENTS[self], 4)
    }

    /// The canonical per-asset price as a [`CentiCents`] token price.
    #[inline]
    pub fn default_token_price(self) -> CentiCents {
        CentiCents::new(DEFAULT_PRICE_CENTICENTS[self])
    }

    /// A reasonable mark price (as a `PriceOfAtom`) for this asset, for tests and
    /// fixtures that need non-zero index prices.
    #[inline]
    pub fn default_price(self) -> PriceOfAtom {
        self.token_price_to_atom_price(self.default_token_price())
    }

    /// Convert a token price (in CentiCents) to an atom price (PriceOfAtom) for this asset.
    ///
    /// This is a convenience method which can panic if the resulting atom price would exceed the
    /// maximum representable PriceOfAtom. This should only be used for testing and similar.
    #[inline]
    pub fn token_price_to_atom_price(self, token_price: CentiCents) -> PriceOfAtom {
        let atoms_per_unit = self.atoms_per_unit();

        let conversion_factor = CENTI_CENTS_IN_ATOM_PRICE_SCALE / atoms_per_unit;

        debug_assert!(conversion_factor > 0);

        let atom_price = token_price.value() as u128 * conversion_factor as u128;

        PriceOfAtom::new_from_u128(atom_price).unwrap()
    }

    /// Convert a token quantity to an atom quantity for this asset.
    ///
    /// This is a convenience method which can panic if the resulting atom quantity would exceed the
    /// maximum representable QuantityOfAtoms. This should only be used for testing and similar.
    #[inline]
    pub fn token_quantity_to_atom_quantity(self, token_quantity: u64) -> QuantityOfAtoms {
        let atoms_per_unit = self.atoms_per_unit();
        let num_tokens = token_quantity
            .checked_mul(atoms_per_unit)
            .expect("Quantity overflow in token to atom conversion");

        QuantityOfAtoms::new(num_tokens)
    }

    /// Convert a token quantity to an atom quantity for this asset.
    ///
    /// This is a convenience method which can panic if the resulting atom quantity would exceed the
    /// maximum representable QuantityOfAtoms. This should only be used for testing and similar.
    #[inline]
    pub fn token_signed_quantity_to_atom_quantity(
        self,
        token_quantity: i64,
    ) -> SignedQuantityOfAtoms {
        let atoms_per_unit = self
            .atoms_per_unit()
            .try_into()
            .expect("Atoms per unit should fit in i64");
        let num_tokens = token_quantity
            .checked_mul(atoms_per_unit)
            .expect("Quantity overflow in token to atom conversion");

        SignedQuantityOfAtoms::new(num_tokens)
    }
}

// ─── Contract asset ids ─────────────────────────────────────────────────────

impl Asset {
    /// The settlement contract's id for this asset's token, or `None` for an asset the contract
    /// holds no token of.
    pub const fn contract_asset_id(self) -> Option<ContractAssetId> {
        if self.id() == ASSETS.usdc.id() {
            Some(ContractAssetId::USDC)
        } else {
            None
        }
    }
}

/// An asset id in the settlement contract's registry, numbered from 1 (distinct from [`Asset`]).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct ContractAssetId(u16);

impl ContractAssetId {
    /// Contract asset id for USDC.
    pub const USDC: Self = Self(1);

    /// The contract's asset id `id`.
    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    /// The id as the `uint16` the contract encodes.
    pub const fn get(self) -> u16 {
        self.0
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_usdc_has_a_contract_asset_id() {
        for asset in Asset::iter() {
            let expected = (asset == ASSETS.usdc).then_some(ContractAssetId::USDC);
            assert_eq!(asset.contract_asset_id(), expected, "{asset}");
        }
    }

    /// The ids are on the wire and in every stored row, so they must never move.
    #[test]
    fn asset_ids_are_pinned() {
        assert_eq!(ASSETS.usdc.id(), 1);
        assert_eq!(ASSETS.eth.id(), 2);
        assert_eq!(ASSETS.btc.id(), 3);
        assert_eq!(ASSETS.sol.id(), 4);
        assert_eq!(ASSETS.arb.id(), 25);
    }

    #[test]
    fn asset_id_conversions() {
        assert_eq!(2, ASSETS.eth.id());
        assert_eq!(1, ASSETS.eth.index());
        assert_eq!(Some(ASSETS.eth), Asset::from_repr(2));
        assert_eq!(None, Asset::from_repr(0));
        assert_eq!(None, Asset::from_repr(12345));
    }

    /// Decoding goes through `from_repr`, so an id outside `1..=ASSET_COUNT` never becomes an
    /// `Asset` to index an `AssetMap` with.
    #[test]
    fn asset_decoding_rejects_unknown_ids() {
        assert_eq!(Some(ASSETS.usdc), Asset::from_raw(1));
        for id in [0, ASSET_COUNT as u16 + 1] {
            assert_eq!(None, Asset::from_raw(id), "{id}");
            let bytes = crate::test_codec::encode(&id);
            assert!(crate::test_codec::decode::<Asset>(&bytes).is_err(), "{id}");
        }
    }

    #[test]
    fn asset_string_conversions() {
        assert_eq!("BTC", ASSETS.btc.as_ref());
        assert_eq!("BTC/ETH", format!("{}/{}", ASSETS.btc, ASSETS.eth));
        assert_eq!(Ok(ASSETS.eth), "ETH".parse());
        assert_eq!(Ok(ASSETS.eth), "eth".parse());
        assert_eq!(Ok(ASSETS.usdc), "USDC".parse());
        assert!("NOTANASSET".parse::<Asset>().is_err());
    }

    #[test]
    fn asset_consecutive_ids() {
        for (i, asset) in Asset::iter().enumerate() {
            assert_eq!(i + 1, asset.id() as usize);
            assert_eq!(i, asset.index());
        }
        assert_eq!(Asset::iter().count(), Asset::COUNT);
    }

    #[test]
    fn asset_map_index() {
        let mut map: AssetMap<u32> = AssetMap::default();
        assert_eq!(map[ASSETS.btc], 0);
        assert_eq!(map[ASSETS.eth], 0);
        map[ASSETS.btc] = 123;
        assert_eq!(map[ASSETS.btc], 123);
        assert_eq!(map[ASSETS.eth], 0);
    }

    #[test]
    fn asset_count_matches_layout() {
        assert_eq!(ASSET_COUNT, std::mem::size_of::<AssetMap<u8>>());
        assert_eq!(
            std::mem::size_of::<AssetMap<Asset>>(),
            ASSET_COUNT * std::mem::size_of::<Asset>()
        );
    }

    #[test]
    fn asset_map_from_fn() {
        let map = AssetMap::from_fn(|i| i as u64 * 10);
        assert_eq!(map[ASSETS.usdc], 0);
        assert_eq!(map[ASSETS.eth], 10);
        assert_eq!(map[ASSETS.btc], 20);
    }

    #[test]
    fn asset_map_round_trips_through_an_array() {
        let array: [String; ASSET_COUNT] = ::std::array::from_fn(|i| i.to_string());
        let map = AssetMap::from(array.clone());
        assert_eq!(map[ASSETS.usdc], "0");
        assert_eq!(map[ASSETS.eth], "1");
        assert_eq!(<[String; ASSET_COUNT]>::from(map), array);
    }

    #[test]
    fn asset_map_iter() {
        let map = AssetMap::from_fn(|i| i);
        let collected: Vec<_> = map.iter().collect();
        assert_eq!(collected.len(), ASSET_COUNT);
        assert_eq!(collected[0], (ASSETS.usdc, &0));
        assert_eq!(collected[1], (ASSETS.eth, &1));
    }

    #[test]
    fn atoms_per_unit_values() {
        assert_eq!(ASSETS.usdc.atoms_per_unit(), 10_000);
        assert_eq!(ASSETS.btc.atoms_per_unit(), 100_000_000);
        assert_eq!(ASSETS.eth.atoms_per_unit(), 10_000_000_000);
        assert_eq!(ASSETS.sol.atoms_per_unit(), 1_000_000_000);
    }
}
