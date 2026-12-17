use serde::{Deserialize, Serialize};
use strum::{EnumIter, FromRepr, IntoStaticStr};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;
use wincode::{SchemaRead, SchemaWrite};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::price_and_positions::{AccountingError, QuantityOfAtoms, SignedQuantityOfAtoms};

#[repr(u8)]
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    TryFromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Serialize,
    Deserialize,
)]
pub enum OrderType {
    Market,
    Limit,
    StopLimit,
    StopMarket,
    Cancel,
}

/// Which end of a transfer a row's portfolio is.
#[derive(EnumIter)] // strum stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, SchemaRead, SchemaWrite)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TransferRole {
    /// The portfolio gave up the cash or the position.
    Source,
    /// The portfolio received the cash or the position.
    Destination,
}

/// Why cash moved between two portfolios: `vault_deposit` for the cash a vault deposit moved into
/// the vault, `vault_withdrawal` for the cash a vault withdrawal paid out of it, and `transfer` for
/// any other.
#[derive(EnumIter, IntoStaticStr)] // strum stuff
#[strum(serialize_all = "snake_case")]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, SchemaRead, SchemaWrite)]
#[serde(rename_all = "snake_case")]
pub enum TransferType {
    Transfer,
    VaultDeposit,
    VaultWithdrawal,
}

/// The side of a match a fill took: the resting order (`maker`) or the aggressing side (`taker`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, SchemaRead, SchemaWrite)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum FillLiquidity {
    Maker,
    Taker,
}

/// The side of an order: buy or sell.
#[repr(u8)]
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, EnumIter)] // strum stuff
pub enum OrderSide {
    Buy,
    Sell,
}

impl OrderSide {
    /// Returns the opposite side (Buy <-> Sell).
    #[inline]
    pub fn opposite(&self) -> Self {
        match self {
            OrderSide::Buy => OrderSide::Sell,
            OrderSide::Sell => OrderSide::Buy,
        }
    }

    /// Derives the order side from a signed quantity.
    ///
    /// Returns Buy for positive quantities, Sell for negative quantities, and None for zero.
    #[inline]
    pub fn from_signed_quantity(quantity: SignedQuantityOfAtoms) -> Option<Self> {
        if quantity > SignedQuantityOfAtoms::ZERO {
            Some(OrderSide::Buy)
        } else if quantity < SignedQuantityOfAtoms::ZERO {
            Some(OrderSide::Sell)
        } else {
            None
        }
    }

    /// Derives the order side from a signed quantity.
    ///
    /// A variant of `from_signed_quantity` that treats zero quantity as Buy by default.
    /// Useful for cases where zero should never show up but we don't want to panic if it does.
    ///
    /// Returns Buy for positive quantities and zero, Sell for negative quantities.
    #[inline]
    pub fn from_signed_quantity_default_buy(quantity: SignedQuantityOfAtoms) -> Self {
        if quantity >= SignedQuantityOfAtoms::ZERO {
            OrderSide::Buy
        } else {
            OrderSide::Sell
        }
    }

    /// Converts an unsigned quantity to a signed quantity based on the order side.
    ///
    /// Returns a positive signed quantity for Buy, a negative signed quantity for Sell,
    /// and an error if the conversion fails.
    #[inline]
    pub fn convert_unsigned_to_signed(
        &self,
        quantity: QuantityOfAtoms,
    ) -> Result<SignedQuantityOfAtoms, AccountingError> {
        let signed_qty = quantity.try_into();
        match *self {
            OrderSide::Buy => signed_qty,
            OrderSide::Sell => signed_qty?.checked_neg(),
        }
    }

    /// Converts an unsigned quantity to a signed quantity based on the order side.
    ///
    /// This returns the negative of [`Self::convert_unsigned_to_signed`].
    ///
    /// Returns a negative signed quantity for Buy, a positive signed quantity for Sell,
    /// and an error if the conversion fails.
    #[inline]
    pub fn convert_unsigned_to_signed_neg(
        &self,
        quantity: QuantityOfAtoms,
    ) -> Result<SignedQuantityOfAtoms, AccountingError> {
        let signed_qty = quantity.try_into();
        match *self {
            OrderSide::Sell => signed_qty,
            OrderSide::Buy => signed_qty?.checked_neg(),
        }
    }
}

/// A selection of order-book sides: one side, or both.
#[repr(u8)]
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, EnumIter)] // strum stuff
pub enum SideFilter {
    /// The buy side only.
    Buy = 1,
    /// The sell side only.
    Sell = 2,
    /// Both sides of the book.
    Both = 3,
}

impl SideFilter {
    /// Whether `side` is selected by this filter.
    #[inline]
    pub fn includes(self, side: OrderSide) -> bool {
        match self {
            Self::Both => true,
            Self::Buy => side == OrderSide::Buy,
            Self::Sell => side == OrderSide::Sell,
        }
    }

    /// The selected sides, in `[Buy, Sell]` order.
    #[inline]
    pub fn sides(self) -> &'static [OrderSide] {
        match self {
            Self::Both => &[OrderSide::Buy, OrderSide::Sell],
            Self::Buy => &[OrderSide::Buy],
            Self::Sell => &[OrderSide::Sell],
        }
    }

    /// The filter selecting `side` in addition to everything `self` selects.
    #[inline]
    pub fn union(self, side: OrderSide) -> Self {
        if self.includes(side) {
            self
        } else {
            Self::Both
        }
    }
}

impl From<OrderSide> for SideFilter {
    #[inline]
    fn from(side: OrderSide) -> Self {
        match side {
            OrderSide::Buy => Self::Buy,
            OrderSide::Sell => Self::Sell,
        }
    }
}

#[repr(u8)]
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MarginType {
    Isolated,
    Cross,
}

#[repr(u8)]
#[derive(SchemaRead, SchemaWrite)] // wincode stuff
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, FromRepr, EnumIter)]
pub enum KeyRole {
    FullAccess = 0,
    TradingOnly = 1,
}

impl KeyRole {
    pub fn literal(&self) -> &str {
        match self {
            KeyRole::FullAccess => "FULL_ACCESS",
            KeyRole::TradingOnly => "TRADING_ONLY",
        }
    }

    /// The narrower of two roles.
    pub fn narrower(self, other: Self) -> Self {
        match self {
            KeyRole::FullAccess => other,
            KeyRole::TradingOnly => KeyRole::TradingOnly,
        }
    }
}

impl TryFrom<u8> for KeyRole {
    type Error = ();

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_repr(value).ok_or(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_role_try_from() {
        assert_eq!(KeyRole::try_from(0), Ok(KeyRole::FullAccess));
        assert_eq!(KeyRole::try_from(1), Ok(KeyRole::TradingOnly));
        assert!(KeyRole::try_from(2).is_err());
        assert!(KeyRole::try_from(255).is_err());
    }

    #[test]
    fn narrower_picks_the_more_restricted_role() {
        use KeyRole::{FullAccess, TradingOnly};
        assert_eq!(FullAccess.narrower(FullAccess), FullAccess);
        assert_eq!(FullAccess.narrower(TradingOnly), TradingOnly);
        assert_eq!(TradingOnly.narrower(FullAccess), TradingOnly);
        assert_eq!(TradingOnly.narrower(TradingOnly), TradingOnly);
    }
}

/// A portfolio's role in a fill: its order took a resting order (`taker`), its resting order was
/// filled (`maker`), or it was on either side of an off-book ADL crossing, where no order rests
/// and neither trade role applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, EnumIter)] // strum stuff
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Taker,
    Maker,
    Adl,
}

/// ADL fills are broadcast as taker.
impl From<Role> for FillLiquidity {
    fn from(role: Role) -> Self {
        match role {
            Role::Maker => Self::Maker,
            Role::Taker | Role::Adl => Self::Taker,
        }
    }
}
