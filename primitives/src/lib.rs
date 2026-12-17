//! The exchange's domain vocabulary: identifier, price, quantity, time, asset, and market
//! types, plus the value-invariant machinery wire structs decode through.

pub mod asset;
pub mod common;
pub mod conversions;
#[cfg(feature = "decimal")]
pub mod decimal;
pub mod ethereum;
#[cfg(feature = "decimal")]
pub mod format;
pub mod frame;
pub mod id;
pub mod invariant;
pub mod margin;
pub mod market;
pub mod nonzero;
pub(crate) mod optimized_arithmetic;
pub mod price_and_positions;
pub mod private_feed_limits;
#[cfg(any(test, feature = "test_utils"))]
pub mod serde_checks;
pub mod slippage;
#[cfg(test)]
mod test_codec;
pub mod time;
pub mod vault;
