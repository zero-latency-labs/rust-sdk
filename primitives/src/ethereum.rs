//! Ethereum vocabulary shared by client requests and settlement plumbing.

use std::fmt::{Debug, Display, Formatter, Result as FmtResult};

use serde::{Deserialize, Serialize};
use wincode::{SchemaRead, SchemaWrite};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// A 20-byte Ethereum address.
#[derive(SchemaRead, SchemaWrite)] // wincode
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)] // zerocopy (for #[repr(C)] request embedding)
#[derive(Serialize, Deserialize)] // serde
#[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[repr(transparent)]
pub struct EthereumAddress([u8; 20]);

impl EthereumAddress {
    pub const ZERO: Self = Self([0; 20]);

    pub const TEST_ADDRESS: Self = Self([0x11; 20]);

    #[inline]
    pub const fn new(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 20]
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

impl From<[u8; 20]> for EthereumAddress {
    #[inline]
    fn from(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for EthereumAddress {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Display for EthereumAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(f, "0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Debug for EthereumAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_detection_and_display() {
        assert!(EthereumAddress::ZERO.is_zero());

        let mut bytes = [0u8; 20];
        bytes[19] = 1;
        let address = EthereumAddress(bytes);
        assert!(!address.is_zero());
        assert_eq!(
            address.to_string(),
            "0x0000000000000000000000000000000000000001"
        );
    }
}
