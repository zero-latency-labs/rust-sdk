use primitives::{
    asset::Asset,
    ethereum::EthereumAddress,
    id::{AccountId, PortfolioId, PortfolioIndex, SubaccountIndex},
    invariant::{Invariant, Pad, Wire},
    market::PerpMarket,
    nonzero::{NonZeroShares, NonZeroSignedQuantity, PositiveCentiCents},
    price_and_positions::QuantityOfAtoms,
    slippage::SlippageDeciBps,
};
use zerocopy::{Immutable, IntoBytes, KnownLayout};

use super::framing::{
    ClientRequest, MAX_CLIENT_REQUEST_BODY_SIZE, Payload, Request, RequestBody, RequestType,
    impl_client_request_from_portfolio_id, impl_request_body,
};
use crate::responses::ExchangeAck;

/// Request body for withdrawing spot.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
pub struct WithdrawSpot {
    pub portfolio_id: PortfolioId,
    pub size: QuantityOfAtoms,
    pub asset: Asset,
    /// Ethereum address receiving the withdrawn asset.
    pub recipient: EthereumAddress,
    pub _pad: Pad<2>,
}
impl RequestBody for WithdrawSpot {
    const REQUEST_TYPE: RequestType = RequestType::WithdrawSpot;
    type Ack = ExchangeAck;
}
impl_client_request_from_portfolio_id!(WithdrawSpot);

/// Request body for withdrawing cash.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WithdrawCash {
    /// Portfolio the cash is withdrawn from.
    pub portfolio_id: PortfolioId,
    /// Amount to withdraw in centi-cents (1 = 0.0001 USDC).
    #[cfg_attr(feature = "openapi", schema(value_type = i64, minimum = 1))]
    pub size: PositiveCentiCents,
    /// Ethereum address receiving the withdrawn USDC.
    pub recipient: EthereumAddress,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<4>,
}
impl_request_body!(WithdrawCash, own_invariant);
impl_client_request_from_portfolio_id!(WithdrawCash);

/// Request body for a cash transfer between two portfolios owned by the same account.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct IntraAccountCashTransfer {
    /// Account owning both portfolios.
    pub account_id: AccountId,
    /// Source subaccount index.
    pub src_subaccount_index: SubaccountIndex,
    /// Source portfolio index within the source subaccount.
    pub src_portfolio_index: PortfolioIndex,
    /// Destination subaccount index.
    pub dest_subaccount_index: SubaccountIndex,
    /// Destination portfolio index within the destination subaccount.
    pub dest_portfolio_index: PortfolioIndex,
    /// Amount to transfer in centi-cents (1 = 0.0001 USDC).
    #[cfg_attr(feature = "openapi", schema(value_type = i64, minimum = 1))]
    pub size: PositiveCentiCents,
}

impl IntraAccountCashTransfer {
    #[inline(always)]
    pub fn src(&self) -> PortfolioId {
        PortfolioId::new(
            self.account_id,
            self.src_subaccount_index,
            self.src_portfolio_index,
        )
    }

    #[inline(always)]
    pub fn dest(&self) -> PortfolioId {
        PortfolioId::new(
            self.account_id,
            self.dest_subaccount_index,
            self.dest_portfolio_index,
        )
    }
}

impl_request_body!(IntraAccountCashTransfer, own_invariant);
impl ClientRequest for IntraAccountCashTransfer {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Request body for a cash transfer between two portfolios that may belong to different
/// accounts. Requires a full-access admin session on the sending account.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InterAccountCashTransfer {
    /// Source portfolio.
    pub src: PortfolioId,
    /// Destination portfolio.
    pub dest: PortfolioId,
    /// Amount to transfer in centi-cents (1 = 0.0001 USDC).
    #[cfg_attr(feature = "openapi", schema(value_type = i64, minimum = 1))]
    pub size: PositiveCentiCents,
}

impl_request_body!(InterAccountCashTransfer, own_invariant);
impl ClientRequest for InterAccountCashTransfer {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.src.account_id()
    }
}

/// Request body for moving part or all of one perp position between two portfolios
/// owned by the same account.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PositionTransfer {
    /// Account owning both portfolios.
    pub account_id: AccountId,
    /// Source subaccount index.
    pub src_subaccount_index: SubaccountIndex,
    /// Source portfolio index within the source subaccount.
    pub src_portfolio_index: PortfolioIndex,
    /// Destination subaccount index.
    pub dest_subaccount_index: SubaccountIndex,
    /// Destination portfolio index within the destination subaccount.
    pub dest_portfolio_index: PortfolioIndex,
    /// Size to move in atoms; non-zero. A positive size moves part of a long, negative part of a
    /// short. A size larger than the source's position moves the whole position. The size must
    /// be a multiple of the market's `step_size`.
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub size: NonZeroSignedQuantity,
    /// The id of the perp market whose position is moved.
    #[cfg_attr(
        feature = "openapi",
        doc = "",
        doc = " See the [perp market table](/api-reference/perp-markets), which lists every id."
    )]
    #[cfg_attr(
        not(feature = "openapi"),
        doc = "",
        doc = " See [`primitives::market::PERP_MARKETS`] for the listed ids."
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub market: PerpMarket,
    /// When set, the transfer can only reduce the destination's position. If `size` is larger than
    /// the position, the position is closed.
    #[cfg_attr(feature = "openapi", schema(value_type = bool, example = false))]
    pub reduce_only: bool,
    /// When set, the destination pays the source the moved position's unrealised PnL, meaning
    /// neither side's equity changes.
    #[cfg_attr(feature = "openapi", schema(value_type = bool, example = false))]
    pub equity_neutral: bool,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<4>,
}

impl PositionTransfer {
    /// Builds the body. Panics on portfolios of different accounts.
    #[inline]
    pub fn new(
        src: PortfolioId,
        dest: PortfolioId,
        market: PerpMarket,
        size: NonZeroSignedQuantity,
        reduce_only: bool,
        equity_neutral: bool,
    ) -> Self {
        assert!(
            src.same_account(&dest),
            "a position transfer stays within one account"
        );
        Self {
            account_id: src.account_id(),
            src_subaccount_index: src.subaccount_index(),
            src_portfolio_index: src.portfolio_index(),
            dest_subaccount_index: dest.subaccount_index(),
            dest_portfolio_index: dest.portfolio_index(),
            size,
            market,
            reduce_only,
            equity_neutral,
            _pad: Pad::ZERO,
        }
    }

    #[inline(always)]
    pub fn src_portfolio_id(&self) -> PortfolioId {
        PortfolioId::new(
            self.account_id,
            self.src_subaccount_index,
            self.src_portfolio_index,
        )
    }

    #[inline(always)]
    pub fn dest_portfolio_id(&self) -> PortfolioId {
        PortfolioId::new(
            self.account_id,
            self.dest_subaccount_index,
            self.dest_portfolio_index,
        )
    }
}

impl_request_body!(PositionTransfer, own_invariant);
impl ClientRequest for PositionTransfer {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Request body for depositing into the vault.
///
/// This transfers cash into the vault and mints shares to the depositor's account.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DepositToVault {
    /// Portfolio that pays for the shares. They are minted to its account.
    pub portfolio_id: PortfolioId,
    /// Shares to mint. The cost in USDC is their portion of the vault's net asset value.
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = i64, minimum = 100_000, maximum = 1_000_000_000_000_i64)
    )]
    pub shares: NonZeroShares,
}
impl_request_body!(DepositToVault, own_invariant);
impl_client_request_from_portfolio_id!(DepositToVault);

/// Request body for withdrawing from the vault.
///
/// This burns vault shares held by the receiving portfolio's account and pays their value in cash
/// into that portfolio.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WithdrawFromVault {
    /// Portfolio that receives the cash. The shares are burned from its account.
    pub portfolio_id: PortfolioId,
    /// Shares to burn.
    #[cfg_attr(feature = "openapi", schema(value_type = i64, minimum = 1))]
    pub shares: NonZeroShares,
    /// Maximum slippage accepted, in deci-basis-points (1 = 0.001%). A value of 0 is allowed and
    /// withdraws only if there is no slippage.
    ///
    /// All bits set means use the exchange default (1%).
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub max_slippage_deci_bps: SlippageDeciBps,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<6>,
}
impl_request_body!(WithdrawFromVault, own_invariant);
impl_client_request_from_portfolio_id!(WithdrawFromVault);

const _: () = assert!(size_of::<Request<WithdrawSpot>>() == 64);
const _: () = assert!(size_of::<Request<WithdrawCash>>() == 64);
const _: () = assert!(size_of::<Request<IntraAccountCashTransfer>>() == 48);
const _: () = assert!(size_of::<Request<InterAccountCashTransfer>>() == 56);
const _: () = assert!(size_of::<Request<PositionTransfer>>() == 56);
const _: () = assert!(size_of::<Request<DepositToVault>>() == 40);
const _: () = assert!(size_of::<Request<WithdrawFromVault>>() == 48);

const _: () = assert!(size_of::<Request<WithdrawSpot>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<WithdrawCash>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<IntraAccountCashTransfer>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<InterAccountCashTransfer>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<PositionTransfer>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<DepositToVault>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<WithdrawFromVault>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);

const _: () = assert!(align_of::<Payload<WithdrawSpot>>() <= 8);
const _: () = assert!(align_of::<Payload<WithdrawCash>>() <= 8);
const _: () = assert!(align_of::<Payload<IntraAccountCashTransfer>>() <= 8);
const _: () = assert!(align_of::<Payload<InterAccountCashTransfer>>() <= 8);
const _: () = assert!(align_of::<Payload<PositionTransfer>>() <= 8);
const _: () = assert!(align_of::<Payload<DepositToVault>>() <= 8);
const _: () = assert!(align_of::<Payload<WithdrawFromVault>>() <= 8);

#[cfg(test)]
mod tests {
    use primitives::ethereum::EthereumAddress;
    use primitives::id::{RequestId, pid};

    use super::super::framing::{HEADER_SIZE, SignatureType};
    use super::*;

    /// A positive size is a decode-time invariant: a frame carrying a zero or negative size fails
    /// to decode rather than reaching the engine.
    #[test]
    fn extract_request_rejects_a_non_positive_cash_size() {
        const MARKER: i64 = 0x1122_3344_5566_7788;
        let body = WithdrawCash {
            portfolio_id: pid(1, 0, 0),
            size: PositiveCentiCents::new_panicking(MARKER),
            recipient: EthereumAddress::new([9; 20]),
            _pad: Pad::ZERO,
        };
        let bytes = Payload::<_>::new(RequestId::now(), body, SignatureType::Ed25519).encode();
        assert!(Payload::<WithdrawCash>::extract_request(&bytes).is_ok());

        let at = (HEADER_SIZE..=bytes.len() - 8)
            .find(|&at| bytes[at..at + 8] == MARKER.to_le_bytes())
            .expect("marker size bytes present");
        for size in [0i64, -1, i64::MIN] {
            let mut tampered = bytes.clone();
            tampered[at..at + 8].copy_from_slice(&size.to_le_bytes());
            assert_eq!(
                Payload::<WithdrawCash>::extract_request(&tampered).err(),
                Some("Invalid request field values"),
                "size {size}"
            );
        }
    }
}
