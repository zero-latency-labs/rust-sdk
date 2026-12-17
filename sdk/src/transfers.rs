//! Human-unit position-transfer builder. Sizes are base-asset units; `build` converts to the
//! wire's atom representation.

use requests::PositionTransfer;
use rust_decimal::Decimal;

use crate::conversions::signed_size_to_atoms;
use crate::error::{Result, SdkError};
use crate::types::{NonZeroSignedQuantity, PerpMarket, PortfolioId};

/// A position transfer in human units: `size` base-asset units of the `market` perp position move
/// from one portfolio to another of the same account. Positive `size` moves part of a long,
/// negative part of a short.
///
/// The position moves at its entry price. With [`equity_neutral`](Self::equity_neutral) the
/// destination pays the source its unrealised PnL. A size beyond what the source holds is clipped
/// to it and, with [`reduce_only`](Self::reduce_only), the `size` is also clipped to the
/// destination's position. A size off the market's step grid is rejected.
///
/// # Examples
///
/// ```no_run
/// use rust_decimal::Decimal;
/// use sdk::{PERP_MARKETS, RequestId, TransferPosition};
///
/// # async fn run(client: sdk::RestClient, src: sdk::PortfolioId, dest: sdk::PortfolioId) -> sdk::Result<()> {
/// let transfer = TransferPosition::new(PERP_MARKETS.btc, Decimal::new(-15, 1)) // 1.5 BTC of a short
///     .equity_neutral()
///     .build(src, dest)?;
/// let ack = client.transfer_position(RequestId::now(), transfer).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct TransferPosition {
    pub market: PerpMarket,
    pub size: Decimal,
    pub reduce_only: bool,
    pub equity_neutral: bool,
}

impl TransferPosition {
    pub fn new(market: PerpMarket, size: Decimal) -> Self {
        Self {
            market,
            size,
            reduce_only: false,
            equity_neutral: false,
        }
    }

    /// Only reduce the destination's position, never opening, increasing or flipping it.
    pub fn reduce_only(mut self) -> Self {
        self.reduce_only = true;
        self
    }

    /// Have the destination pay the source the moved position's unrealised PnL.
    pub fn equity_neutral(mut self) -> Self {
        self.equity_neutral = true;
        self
    }

    /// # Errors
    ///
    /// Fails if `src` and `dest` belong to different accounts (the wire carries a single account
    /// id), or if the size is zero or too large for the wire representation.
    pub fn build(&self, src: PortfolioId, dest: PortfolioId) -> Result<PositionTransfer> {
        if !src.same_account(&dest) {
            return Err(SdkError::Config(format!(
                "position transfer across accounts: {} -> {}",
                src.account_id(),
                dest.account_id(),
            )));
        }
        if self.size.is_zero() {
            return Err(SdkError::Conversion(format!(
                "position transfer of zero {}",
                self.market
            )));
        }
        let atoms =
            signed_size_to_atoms(self.market, self.size.abs(), self.size.is_sign_negative())?;
        let size = NonZeroSignedQuantity::new(atoms).ok_or_else(|| {
            SdkError::Conversion(format!(
                "position transfer of {} {} is under one atom",
                self.size, self.market
            ))
        })?;
        Ok(PositionTransfer::new(
            src,
            dest,
            self.market,
            size,
            self.reduce_only,
            self.equity_neutral,
        ))
    }
}

#[cfg(test)]
mod tests {
    use primitives::id::pid;
    use primitives::market::PERP_MARKETS;

    use super::*;

    #[test]
    fn maps_fields_and_sign() {
        let (src, dest) = (pid(7, 0, 1), pid(7, 2, 3));
        let short = Decimal::new(-15, 1); // -1.5 BTC: part of a short
        let transfer = TransferPosition::new(PERP_MARKETS.btc, short)
            .reduce_only()
            .build(src, dest)
            .unwrap();
        assert_eq!(transfer.src_portfolio_id(), src);
        assert_eq!(transfer.dest_portfolio_id(), dest);
        assert_eq!(transfer.market, PERP_MARKETS.btc);
        assert_eq!(
            transfer.size.get(),
            signed_size_to_atoms(PERP_MARKETS.btc, short.abs(), true).unwrap()
        );
        assert!(transfer.reduce_only);
        assert!(!transfer.equity_neutral);

        let long = TransferPosition::new(PERP_MARKETS.btc, Decimal::ONE)
            .equity_neutral()
            .build(src, dest)
            .unwrap();
        assert!(long.size.get().to_i64() > 0);
        assert!(!long.reduce_only);
        assert!(long.equity_neutral);
    }

    #[test]
    fn rejects_cross_account_and_zero() {
        let one = TransferPosition::new(PERP_MARKETS.btc, Decimal::ONE);
        assert!(one.build(pid(7, 0, 0), pid(8, 0, 0)).is_err());

        let zero = TransferPosition::new(PERP_MARKETS.btc, Decimal::ZERO);
        let err = zero.build(pid(7, 0, 0), pid(7, 0, 1)).unwrap_err();
        assert!(err.to_string().contains("of zero"), "{err}");

        let dust = TransferPosition::new(PERP_MARKETS.btc, Decimal::new(-1, 20));
        let err = dust.build(pid(7, 0, 0), pid(7, 0, 1)).unwrap_err();
        assert!(err.to_string().contains("under one atom"), "{err}");
    }
}
