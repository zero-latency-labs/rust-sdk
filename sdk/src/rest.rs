//! HTTP client for the exchange's REST API.
//!
//! Each endpoint requires one of four authentication schemes, and the client
//! picks the right one per call:
//! - session-key-signed payloads (trading and cash movement), which also require the `X-API-KEY`
//!   header,
//! - a session-key-signed payload alone, for the logout that revokes the signing key,
//! - master-key-signed payloads (account, session, and master-key management),
//! - header signatures over ad-hoc messages (API-key management).
//!
//! Account reads authenticate with the `X-API-KEY` header alone; public market metadata is
//! unauthenticated.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use reqwest::{Client as HttpClient, RequestBuilder, StatusCode};
use rust_decimal::Decimal;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

use primitives::{invariant::Pad, market::Market, time::TimeStampMillis};
use requests::master_key::Secp256k1Auth;
use requests::{
    AddAdminSecp256k1MasterKey, Base64SignedPayload, CancelAll, CancelConditionalOrder,
    CancelOrder, CreatePortfolio, CreateSecp256k1Account, CreateSession, CreateSubaccount,
    DepositToVault, DisableAdminSecp256k1MasterKey, InterAccountCashTransfer,
    IntraAccountCashTransfer, ListSessions, OrderReduction, OrderReplacement, Payload,
    PlaceConditionalLimitOrder, PlaceConditionalMarketOrder,
    PlaceConditionalTrailingDeltaLimitOrder, PlaceConditionalTrailingDeltaMarketOrder,
    PlaceConditionalTrailingPercentLimitOrder, PlaceConditionalTrailingPercentMarketOrder,
    PlaceLimitOrder, PlaceMarketOrder, PositionTransfer, RequestBody, RevokeSession,
    ScheduleCancelAll, SignatureType, SignedPayload, WithdrawCash, WithdrawFromVault,
};

use crate::conditional_orders::ConditionalPlacement;
use crate::conversions::positive_cash_to_centi_cents;
use crate::error::{Result, SdkError};
use crate::keys::{MasterKey, SessionKey};
use crate::types::*;

pub const HEALTH_PATH: &str = "/health";
pub const EXCHANGE_INFO_PATH: &str = "/api/v0/exchange-info";
pub const PLACE_ORDER_PATH: &str = "/api/v1/trading/order/place";
pub const UPDATE_ORDER_PATH: &str = "/api/v1/trading/order/update";
pub const CANCEL_ORDER_PATH: &str = "/api/v1/trading/order/cancel";
pub const CANCEL_ALL_PATH: &str = "/api/v1/trading/order/cancel-all";
pub const SCHEDULE_CANCEL_ALL_PATH: &str = "/api/v1/trading/order/schedule-cancel-all";
pub const PLACE_CONDITIONAL_ORDER_PATH: &str = "/api/v1/trading/conditional-order/place";
pub const CANCEL_CONDITIONAL_ORDER_PATH: &str = "/api/v1/trading/conditional-order/cancel";
pub const WITHDRAW_PATH: &str = "/api/v1/trading/withdraw";
pub const TRANSFER_PATH: &str = "/api/v1/trading/transfer";
pub const POSITION_TRANSFER_PATH: &str = "/api/v1/trading/position-transfer";
pub const GET_VAULT_DEPOSITS_PATH: &str = "/api/v1/vault/deposits";
pub const GET_VAULT_WITHDRAWALS_PATH: &str = "/api/v1/vault/withdrawals";
pub const VAULT_DEPOSIT_PATH: &str = "/api/v1/trading/vault/deposit";
pub const VAULT_WITHDRAW_PATH: &str = "/api/v1/trading/vault/withdraw";
pub const GET_VAULT_LOCKUP_PATH: &str = "/api/v1/vault/lockup";
pub const GET_VAULT_SHARES_PATH: &str = "/api/v1/vault/shares";
pub const GET_VAULT_STATUS_PATH: &str = "/api/v1/vault/status";
pub const CREATE_ACCOUNT_PATH: &str = "/api/v1/auth/accounts";
pub const CREATE_SESSION_PATH: &str = "/api/v1/auth/sessions";
pub const ACCOUNT_REGISTRATION_PATH: &str = "/api/v1/auth/accounts/registration";
pub const REVOKE_SESSION_PATH: &str = "/api/v1/auth/sessions/revoke";
pub const LIST_SESSIONS_PATH: &str = "/api/v1/auth/sessions/list";
pub const LOGOUT_PATH: &str = "/api/v1/logout";
pub const ADD_ADMIN_KEY_PATH: &str = "/api/v1/auth/admin-keys/add";
pub const DISABLE_ADMIN_KEY_PATH: &str = "/api/v1/auth/admin-keys/disable";
pub const API_KEYS_PATH: &str = "/api/v1/api-keys";
pub const GET_ACCOUNT_PATH: &str = "/api/v1/account";
pub const GET_SUBACCOUNTS_PATH: &str = "/api/v1/subaccounts";
pub const GET_ORDERS_PATH: &str = "/api/v1/orders";
pub const GET_CONDITIONAL_ORDERS_PATH: &str = "/api/v1/conditional-orders";
pub const GET_FILLS_PATH: &str = "/api/v1/fills";
pub const GET_POSITIONS_PATH: &str = "/api/v1/positions";
pub const GET_FUNDING_PAYMENTS_PATH: &str = "/api/v1/funding-payments";
pub const GET_DEPOSITS_PATH: &str = "/api/v1/deposits";
pub const GET_DEPOSIT_ADDRESS_PATH: &str = "/api/v1/deposits/address";
pub const GET_PENDING_DEPOSITS_PATH: &str = "/api/v1/deposits/pending";
pub const GET_WITHDRAWALS_PATH: &str = "/api/v1/withdrawals";
pub const GET_TRANSFERS_PATH: &str = "/api/v1/transfers";
pub const GET_RISK_TRANSFERS_PATH: &str = "/api/v1/risk-transfers";
pub const GET_POSITION_TRANSFERS_PATH: &str = "/api/v1/position-transfers";
pub const GET_PNL_HISTORY_PATH: &str = "/api/v1/pnl-history";
pub const GET_PORTFOLIO_BALANCE_PATH: &str = "/api/v1/portfolio/balance";
pub const GET_CASH_BALANCES_PATH: &str = "/api/v1/portfolio/cash-balances";
pub const GET_PORTFOLIO_RISK_PATH: &str = "/api/v1/portfolio/risk";
pub const FEE_SCHEDULE_PATH: &str = "/api/v1/fees/schedule";
pub const LEVERAGE_PATH: &str = "/api/v1/leverage";

/// Builder for [`RestClient`].
pub struct RestClientBuilder {
    base_url: String,
    session_key: Option<SessionKey>,
    api_key: Option<String>,
    timeout: Duration,
}

impl RestClientBuilder {
    pub fn session_key(mut self, key: SessionKey) -> Self {
        self.session_key = Some(key);
        self
    }

    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn build(self) -> Result<RestClient> {
        let http = HttpClient::builder()
            .timeout(self.timeout)
            .build()
            .map_err(|e| SdkError::Config(e.to_string()))?;
        Ok(RestClient {
            http,
            base_url: self.base_url,
            session_key: self.session_key,
            api_key: self.api_key,
        })
    }
}

/// The ack shape a session-signed POST answers with. Every endpoint carries an
/// [`Acknowledgment`], which [`RestClient::post_session_signed`] reads to route business
/// rejections; endpoints that widen the ack with request-specific detail deserialize into
/// their own type rather than losing it to [`RequestAck`].
pub(crate) trait SessionAck: DeserializeOwned {
    fn status(&self) -> Acknowledgment;
}

impl SessionAck for RequestAck {
    fn status(&self) -> Acknowledgment {
        self.status
    }
}

impl SessionAck for ScheduleCancelAllAck {
    fn status(&self) -> Acknowledgment {
        self.status
    }
}

/// The exchange's answer to a logout.
#[derive(Deserialize)]
struct LogoutResponse {
    session_revoked: bool,
}

/// HTTP client for the exchange's REST API. Cheap to clone.
///
/// Methods return [`SdkError::Api`] when the server answers with an error
/// status, [`SdkError::Rejected`] when a trading request is accepted over
/// HTTP but rejected by the exchange, and [`SdkError::Transport`] for
/// connection failures.
///
/// # Examples
///
/// ```no_run
/// use sdk::{RestClient, SessionKey};
///
/// # fn run() -> sdk::Result<()> {
/// let session = SessionKey::from_base64("<printed by bootstrap>")?;
/// let client = RestClient::builder("http://localhost:8000")
///     .session_key(session)
///     .api_key("<your API key>")
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RestClient {
    http: HttpClient,
    base_url: String,
    session_key: Option<SessionKey>,
    api_key: Option<String>,
}

impl RestClient {
    /// `base_url` is the API origin, e.g. `http://localhost:8000`.
    pub fn builder(base_url: impl Into<String>) -> RestClientBuilder {
        let mut base_url = base_url.into();
        while base_url.ends_with('/') {
            base_url.pop();
        }
        RestClientBuilder {
            base_url,
            session_key: None,
            api_key: None,
            timeout: Duration::from_secs(10),
        }
    }

    pub fn session_key(&self) -> Result<&SessionKey> {
        self.session_key
            .as_ref()
            .ok_or_else(|| SdkError::Config("a session key is required for this call".into()))
    }

    fn api_key(&self) -> Result<&str> {
        self.api_key
            .as_deref()
            .ok_or_else(|| SdkError::Config("an API key is required for this call".into()))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    // --- Trading (session-key-signed) ---

    /// `true` when the exchange is reachable and accepting requests.
    pub async fn health(&self) -> Result<bool> {
        let resp = self.http.get(self.url(HEALTH_PATH)).send().await?;
        Ok(resp.status() == StatusCode::OK)
    }

    /// Live market settings. Use the market-data HTTP origin as this client's base URL,
    /// which may differ from the exchange's. No credentials are required or sent.
    pub async fn exchange_info(&self) -> Result<ExchangeInfoResponse> {
        let response = self.http.get(self.url(EXCHANGE_INFO_PATH)).send().await?;
        Self::parse_json(Self::check_status(response).await?).await
    }

    pub async fn place_limit_order(
        &self,
        request_id: RequestId,
        order: PlaceLimitOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(PLACE_ORDER_PATH, request_id, order)
            .await
    }

    pub async fn place_market_order(
        &self,
        request_id: RequestId,
        order: PlaceMarketOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(PLACE_ORDER_PATH, request_id, order)
            .await
    }

    /// Cancel-and-replace. `request_id` becomes the new order's id.
    pub async fn replace_order(
        &self,
        request_id: RequestId,
        replacement: OrderReplacement,
    ) -> Result<RequestAck> {
        self.post_session_signed(UPDATE_ORDER_PATH, request_id, replacement)
            .await
    }

    pub async fn reduce_order(
        &self,
        request_id: RequestId,
        reduction: OrderReduction,
    ) -> Result<RequestAck> {
        self.post_session_signed(UPDATE_ORDER_PATH, request_id, reduction)
            .await
    }

    pub async fn cancel_order(
        &self,
        request_id: RequestId,
        cancel: CancelOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(CANCEL_ORDER_PATH, request_id, cancel)
            .await
    }

    pub async fn cancel_all(&self, request_id: RequestId, cancel: CancelAll) -> Result<RequestAck> {
        self.post_session_signed(CANCEL_ALL_PATH, request_id, cancel)
            .await
    }

    /// Arms, refreshes, or disarms the portfolio's dead-man's-switch
    /// (`ttl_seconds` = `u32::MAX` disarms).
    ///
    /// The ack's `was_armed` reports whether a switch was still live when the request
    /// applied; on a refresh cadence a `false` means the previous switch had already fired.
    pub async fn schedule_cancel_all(
        &self,
        request_id: RequestId,
        schedule: ScheduleCancelAll,
    ) -> Result<ScheduleCancelAllAck> {
        self.post_session_signed(SCHEDULE_CANCEL_ALL_PATH, request_id, schedule)
            .await
    }

    pub async fn place_conditional_limit_order(
        &self,
        request_id: RequestId,
        order: PlaceConditionalLimitOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(PLACE_CONDITIONAL_ORDER_PATH, request_id, order)
            .await
    }

    pub async fn place_conditional_market_order(
        &self,
        request_id: RequestId,
        order: PlaceConditionalMarketOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(PLACE_CONDITIONAL_ORDER_PATH, request_id, order)
            .await
    }

    pub async fn place_conditional_trailing_delta_market_order(
        &self,
        request_id: RequestId,
        order: PlaceConditionalTrailingDeltaMarketOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(PLACE_CONDITIONAL_ORDER_PATH, request_id, order)
            .await
    }

    pub async fn place_conditional_trailing_delta_limit_order(
        &self,
        request_id: RequestId,
        order: PlaceConditionalTrailingDeltaLimitOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(PLACE_CONDITIONAL_ORDER_PATH, request_id, order)
            .await
    }

    pub async fn place_conditional_trailing_percent_market_order(
        &self,
        request_id: RequestId,
        order: PlaceConditionalTrailingPercentMarketOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(PLACE_CONDITIONAL_ORDER_PATH, request_id, order)
            .await
    }

    pub async fn place_conditional_trailing_percent_limit_order(
        &self,
        request_id: RequestId,
        order: PlaceConditionalTrailingPercentLimitOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(PLACE_CONDITIONAL_ORDER_PATH, request_id, order)
            .await
    }

    pub async fn cancel_conditional_order(
        &self,
        request_id: RequestId,
        cancel: CancelConditionalOrder,
    ) -> Result<RequestAck> {
        self.post_session_signed(CANCEL_CONDITIONAL_ORDER_PATH, request_id, cancel)
            .await
    }

    /// Submits a built [`ConditionalPlacement`] (from the
    /// [`conditional_orders`](crate::conditional_orders) builders).
    pub async fn place_conditional(
        &self,
        request_id: RequestId,
        placement: ConditionalPlacement,
    ) -> Result<RequestAck> {
        match placement {
            ConditionalPlacement::Limit(order) => {
                self.place_conditional_limit_order(request_id, order).await
            }
            ConditionalPlacement::Market(order) => {
                self.place_conditional_market_order(request_id, order).await
            }
            ConditionalPlacement::TrailingDeltaLimit(order) => {
                self.place_conditional_trailing_delta_limit_order(request_id, order)
                    .await
            }
            ConditionalPlacement::TrailingDeltaMarket(order) => {
                self.place_conditional_trailing_delta_market_order(request_id, order)
                    .await
            }
            ConditionalPlacement::TrailingPercentLimit(order) => {
                self.place_conditional_trailing_percent_limit_order(request_id, order)
                    .await
            }
            ConditionalPlacement::TrailingPercentMarket(order) => {
                self.place_conditional_trailing_percent_market_order(request_id, order)
                    .await
            }
        }
    }

    pub async fn withdraw_cash(
        &self,
        request_id: RequestId,
        withdrawal: WithdrawCash,
    ) -> Result<RequestAck> {
        self.post_session_signed(WITHDRAW_PATH, request_id, withdrawal)
            .await
    }

    pub async fn transfer_intra_account(
        &self,
        request_id: RequestId,
        transfer: IntraAccountCashTransfer,
    ) -> Result<RequestAck> {
        self.post_session_signed(TRANSFER_PATH, request_id, transfer)
            .await
    }

    pub async fn transfer_inter_account(
        &self,
        request_id: RequestId,
        transfer: InterAccountCashTransfer,
    ) -> Result<RequestAck> {
        self.post_session_signed(TRANSFER_PATH, request_id, transfer)
            .await
    }

    /// Buys `deposit.shares` of the vault at its net asset value, paid for by
    /// `deposit.portfolio_id`. The cost is the shares' portion of the vault's net asset value. The
    /// shares belong to that portfolio's account, and the deposit locks every share the account
    /// holds in the vault for the vault's lockup period.
    pub async fn deposit_to_vault(
        &self,
        request_id: RequestId,
        deposit: DepositToVault,
    ) -> Result<RequestAck> {
        self.post_session_signed(VAULT_DEPOSIT_PATH, request_id, deposit)
            .await
    }

    /// Burns `withdrawal.shares` of the vault that the account holds and pays their value, less
    /// slippage, into `withdrawal.portfolio_id`. Slippage above `withdrawal.max_slippage_deci_bps`
    /// is rejected.
    pub async fn withdraw_from_vault(
        &self,
        request_id: RequestId,
        withdrawal: WithdrawFromVault,
    ) -> Result<RequestAck> {
        self.post_session_signed(VAULT_WITHDRAW_PATH, request_id, withdrawal)
            .await
    }

    // --- Cash movement in USDC ---

    /// Withdraws `amount` USDC from `portfolio_id` to the `recipient` Ethereum address.
    /// The recipient is part of the signed payload.
    pub async fn withdraw_usdc(
        &self,
        request_id: RequestId,
        portfolio_id: PortfolioId,
        amount: Decimal,
        recipient: [u8; 20],
    ) -> Result<RequestAck> {
        let withdrawal = WithdrawCash {
            portfolio_id,
            size: positive_cash_to_centi_cents(amount)?,
            recipient: recipient.into(),
            _pad: Pad::ZERO,
        };
        self.withdraw_cash(request_id, withdrawal).await
    }

    /// Moves USDC between two portfolios of the same account.
    ///
    /// # Errors
    ///
    /// Fails before sending if `src` and `dest` belong to different accounts
    /// (use [`transfer_usdc_inter`](Self::transfer_usdc_inter)) or if
    /// `amount` does not fit the wire's cash range.
    pub async fn transfer_usdc_intra(
        &self,
        request_id: RequestId,
        src: PortfolioId,
        dest: PortfolioId,
        amount: Decimal,
    ) -> Result<RequestAck> {
        self.transfer_intra_account(request_id, intra_transfer(src, dest, amount)?)
            .await
    }

    /// Moves USDC between portfolios of different accounts. Requires admin
    /// auth on the originating account.
    pub async fn transfer_usdc_inter(
        &self,
        request_id: RequestId,
        src: PortfolioId,
        dest: PortfolioId,
        amount: Decimal,
    ) -> Result<RequestAck> {
        let transfer = InterAccountCashTransfer {
            src,
            dest,
            size: positive_cash_to_centi_cents(amount)?,
        };
        self.transfer_inter_account(request_id, transfer).await
    }

    /// Moves part or all of one perp position between two portfolios of the same account.
    ///
    /// [`TransferPosition`](crate::TransferPosition) builds the body from a size in base-asset
    /// units. The ack carries no size or cash: both legs of the transfer arrive on the private
    /// feed's `position_transfers` channel and
    /// [`get_position_transfers`](Self::get_position_transfers).
    pub async fn transfer_position(
        &self,
        request_id: RequestId,
        transfer: PositionTransfer,
    ) -> Result<RequestAck> {
        self.post_session_signed(POSITION_TRANSFER_PATH, request_id, transfer)
            .await
    }

    pub async fn create_portfolio(
        &self,
        request_id: RequestId,
        create: CreatePortfolio,
    ) -> Result<PortfolioCreationResponse> {
        let path = format!("/api/v1/accounts/{}/portfolio", create.account_id);
        self.post_session_signed_json(&path, request_id, create)
            .await
    }

    /// Requires an admin-rooted (unpinned) session.
    pub async fn create_subaccount(
        &self,
        request_id: RequestId,
        create: CreateSubaccount,
    ) -> Result<SubaccountCreationResponse> {
        let path = format!("/api/v1/accounts/{}/subaccount/create", create.account_id);
        self.post_session_signed_json(&path, request_id, create)
            .await
    }

    // --- Account bootstrap and key management (master-key-signed) ---

    /// Registers an account for `master` with `session` as its first session key. A new master
    /// key gets `awaiting_deposit`, and the account is created when the first deposit routed to
    /// the key arrives. Poll [`registration`](Self::registration) for the account id. A key that
    /// already owns an account is logged in and gets its id. Pass your invite code if you have one.
    pub async fn create_account(
        &self,
        master: &MasterKey,
        request_id: RequestId,
        create: CreateSecp256k1Account,
        invite_code: Option<&str>,
    ) -> Result<CreateAccountResponse> {
        let auth = master.sign_request(request_id, &create)?;
        let mut req = self.master_signed_request(CREATE_ACCOUNT_PATH, request_id, create, auth);
        if let Some(code) = invite_code {
            req = req.header("X-INVITE-CODE", code);
        }
        let resp = req.send().await?;
        Self::parse_json(Self::check_status(resp).await?).await
    }

    /// The registration of `master_public_key`'s latest account creation
    /// request. Poll it after [`create_account`](Self::create_account) returned
    /// `awaiting_deposit`; it is signed by this client's session key, so it
    /// needs no master-key signature. The session key must be the one that
    /// creation request bundled, or the poll is rejected with 401.
    pub async fn registration(&self, master_public_key: &[u8]) -> Result<RegistrationResponse> {
        let request_id = RequestId::now();
        let public_key = BASE64.encode(master_public_key);
        let resp = self
            .header_signed(
                self.http
                    .get(self.url(ACCOUNT_REGISTRATION_PATH))
                    .query(&[("public_key", public_key)]),
                request_id,
                &registration_message(request_id),
            )?
            .send()
            .await?;
        Self::parse_json(Self::check_status(resp).await?).await
    }

    pub async fn create_session(
        &self,
        master: &MasterKey,
        request_id: RequestId,
        create: CreateSession,
    ) -> Result<RequestAck> {
        let auth = master.sign_request(request_id, &create)?;
        self.create_session_signed(request_id, create, auth).await
    }

    /// [`Self::create_session`] with `auth` signed outside the client over
    /// [`crate::keys::request_digest`].
    pub async fn create_session_signed(
        &self,
        request_id: RequestId,
        create: CreateSession,
        auth: Secp256k1Auth,
    ) -> Result<RequestAck> {
        let resp = self
            .post_master_signed(CREATE_SESSION_PATH, request_id, create, auth)
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn revoke_session(
        &self,
        master: &MasterKey,
        request_id: RequestId,
        revoke: RevokeSession,
    ) -> Result<RequestAck> {
        let auth = master.sign_request(request_id, &revoke)?;
        self.revoke_session_signed(request_id, revoke, auth).await
    }

    /// [`revoke_session`](Self::revoke_session) with a signature made outside the client, as
    /// [`create_session_signed`](Self::create_session_signed) is for `create_session`.
    pub async fn revoke_session_signed(
        &self,
        request_id: RequestId,
        revoke: RevokeSession,
        auth: Secp256k1Auth,
    ) -> Result<RequestAck> {
        let resp = self
            .post_master_signed(REVOKE_SESSION_PATH, request_id, revoke, auth)
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn list_sessions(
        &self,
        master: &MasterKey,
        request_id: RequestId,
        account_id: AccountId,
    ) -> Result<Vec<SessionKeyResponse>> {
        let list = ListSessions { account_id };
        let auth = master.sign_request(request_id, &list)?;
        let resp = self
            .post_master_signed(LIST_SESSIONS_PATH, request_id, list, auth)
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn add_admin_key(
        &self,
        master: &MasterKey,
        request_id: RequestId,
        add: AddAdminSecp256k1MasterKey,
    ) -> Result<RequestAck> {
        let auth = master.sign_request(request_id, &add)?;
        let resp = self
            .post_master_signed(ADD_ADMIN_KEY_PATH, request_id, add, auth)
            .await?;
        Self::parse_json(resp).await
    }

    /// Disables an admin key.
    pub async fn disable_admin_key(
        &self,
        master: &MasterKey,
        request_id: RequestId,
        disable: DisableAdminSecp256k1MasterKey,
    ) -> Result<RequestAck> {
        let auth = master.sign_request(request_id, &disable)?;
        let resp = self
            .post_master_signed(DISABLE_ADMIN_KEY_PATH, request_id, disable, auth)
            .await?;
        Self::parse_json(resp).await
    }

    // --- API keys (header-signature auth with the session key) ---

    /// Mints an API key. Pass `None` for an account-wide key or a subaccount
    /// index to pin it. The raw key in the response is shown exactly once.
    pub async fn create_api_key(
        &self,
        account_id: AccountId,
        subaccount_index: Option<SubaccountIndex>,
        key_name: &str,
    ) -> Result<CreateApiKeyResponse> {
        let request_id = RequestId::now();
        let message = create_api_key_message(request_id, account_id, subaccount_index, key_name);
        let body = create_api_key_body(account_id, subaccount_index, key_name);

        let req = self.header_signed(
            self.http.post(self.url(API_KEYS_PATH)),
            request_id,
            &message,
        )?;
        Self::parse_json(Self::send_json(req, &body).await?).await
    }

    pub async fn list_api_keys(&self, account_id: AccountId) -> Result<Vec<ApiKeyResponse>> {
        let request_id = RequestId::now();
        let mut message = Vec::with_capacity(16 + 8);
        message.extend_from_slice(&request_id.bytes());
        message.extend_from_slice(&account_id.to_le_bytes());

        let resp = self
            .header_signed(self.http.get(self.url(API_KEYS_PATH)), request_id, &message)?
            .query(&[("account_id", account_id.to_string())])
            .send()
            .await?;
        Self::parse_json(Self::check_status(resp).await?).await
    }

    pub async fn delete_api_key(
        &self,
        account_id: AccountId,
        api_key_id: Uuid,
    ) -> Result<DeleteApiKeyResponse> {
        let request_id = RequestId::now();
        let mut message = Vec::with_capacity(16 + 8 + 16);
        message.extend_from_slice(&request_id.bytes());
        message.extend_from_slice(&account_id.to_le_bytes());
        message.extend_from_slice(api_key_id.as_bytes());

        let path = format!("{API_KEYS_PATH}/{api_key_id}/delete");
        let body = serde_json::json!({ "account_id": account_id });
        let req = self.header_signed(self.http.post(self.url(&path)), request_id, &message)?;
        Self::parse_json(Self::send_json(req, &body).await?).await
    }

    // --- Logout (session-key-signed) ---

    /// Revokes this client's session key: a `RevokeSession` of the key's own public key, signed
    /// by that key. The route takes the session signature alone, so it needs no master key and
    /// no API key, and it draws no rate-limit budget, so a rate-limited client can always log
    /// out. Once this returns `Ok`, the client's own signed requests fail.
    ///
    /// # Errors
    ///
    /// Fails with [`SdkError::Config`] without a session key, with [`SdkError::Api`] when the
    /// exchange refuses the request, and with [`SdkError::Rejected`] when the exchange does not
    /// revoke the key because it is not a session of `account_id`, as on a second logout. The
    /// endpoint answers only whether it revoked the key, so that rejection is always
    /// [`Acknowledgment::SessionRejected`].
    pub async fn logout(&self, request_id: RequestId, account_id: AccountId) -> Result<()> {
        let revoke = RevokeSession {
            account_id,
            public_key: self.session_key()?.public_key(),
        };
        let envelope = self.session_envelope(request_id, revoke)?;
        let resp = Self::send_json(self.http.post(self.url(LOGOUT_PATH)), &envelope).await?;
        let logout: LogoutResponse = Self::parse_json(resp).await?;
        if logout.session_revoked {
            Ok(())
        } else {
            Err(SdkError::Rejected(Acknowledgment::SessionRejected))
        }
    }

    // --- Reads (API-key auth) ---

    pub async fn get_account(&self) -> Result<AccountResponse> {
        self.get_json(GET_ACCOUNT_PATH, &[]).await
    }

    /// The account's completed deposits into the vault, newest first. Each record's `transfer_id`
    /// is the request id the deposit was signed with, so a deposit that timed out can be looked up
    /// here. A deposit can take a moment to appear after it is accepted.
    pub async fn get_vault_deposits(
        &self,
        query: &MovementQuery,
    ) -> Result<Vec<VaultDepositResponse>> {
        self.get_json_query(GET_VAULT_DEPOSITS_PATH, query).await
    }

    /// The account's completed withdrawals from the vault, newest first, each with the slippage
    /// it paid. Each record's `transfer_id` is the request id the withdrawal was signed with. A
    /// withdrawal can take a moment to appear after it is accepted.
    pub async fn get_vault_withdrawals(
        &self,
        query: &MovementQuery,
    ) -> Result<Vec<VaultWithdrawalResponse>> {
        self.get_json_query(GET_VAULT_WITHDRAWALS_PATH, query).await
    }

    /// When the account's shares in the vault unlock. A key pinned to a subaccount is refused.
    pub async fn get_vault_lockup(&self) -> Result<VaultLockupResponse> {
        self.get_json(GET_VAULT_LOCKUP_PATH, &[]).await
    }

    /// The shares the account holds in the vault, with its deposit and withdrawal totals. A key
    /// pinned to a subaccount is refused.
    pub async fn get_vault_shares(&self) -> Result<VaultSharesResponse> {
        self.get_json(GET_VAULT_SHARES_PATH, &[]).await
    }

    /// Whether the vault is taking deposits. Needs no authentication.
    pub async fn get_vault_status(&self) -> Result<VaultStatusResponse> {
        let resp = self
            .http
            .get(self.url(GET_VAULT_STATUS_PATH))
            .send()
            .await?;
        Self::parse_json(Self::check_status(resp).await?).await
    }

    pub async fn get_subaccounts(&self) -> Result<Vec<SubaccountSummaryResponse>> {
        self.get_json(GET_SUBACCOUNTS_PATH, &[]).await
    }

    pub async fn get_orders(&self, query: &OrderQuery) -> Result<Vec<OrderResponse>> {
        self.get_json_query(GET_ORDERS_PATH, query).await
    }

    pub async fn get_order(&self, id: RequestId) -> Result<OrderResponse> {
        self.get_json(&format!("{GET_ORDERS_PATH}/{id}"), &[]).await
    }

    pub async fn get_conditional_orders(
        &self,
        query: &ConditionalOrderQuery,
    ) -> Result<Vec<ConditionalOrderResponse>> {
        self.get_json_query(GET_CONDITIONAL_ORDERS_PATH, query)
            .await
    }

    pub async fn get_conditional_order(&self, id: RequestId) -> Result<ConditionalOrderResponse> {
        self.get_json(&format!("{GET_CONDITIONAL_ORDERS_PATH}/{id}"), &[])
            .await
    }

    pub async fn get_fills(&self, query: &FillQuery) -> Result<Vec<FillResponse>> {
        self.get_json_query(GET_FILLS_PATH, query).await
    }

    pub async fn get_fill(&self, id: Uuid) -> Result<FillResponse> {
        self.get_json(&format!("{GET_FILLS_PATH}/{id}"), &[]).await
    }

    pub async fn get_positions(&self, query: &PositionQuery) -> Result<Vec<PositionResponse>> {
        self.get_json_query(GET_POSITIONS_PATH, query).await
    }

    pub async fn get_funding_payments(
        &self,
        query: &FundingPaymentQuery,
    ) -> Result<Vec<FundingPaymentResponse>> {
        self.get_json_query(GET_FUNDING_PAYMENTS_PATH, query).await
    }

    pub async fn get_deposits(&self, query: &MovementQuery) -> Result<Vec<DepositResponse>> {
        self.get_json_query(GET_DEPOSITS_PATH, query).await
    }

    /// The account's deposit address: USDC sent to it is credited to subaccount 0, portfolio 0.
    pub async fn get_deposit_address(&self) -> Result<DepositAddressResponse> {
        self.get_json(GET_DEPOSIT_ADDRESS_PATH, &[]).await
    }

    /// The account's deposits that Ethereum holds and the exchange has not credited yet.
    pub async fn get_pending_deposits(&self) -> Result<PendingDepositsResponse> {
        self.get_json(GET_PENDING_DEPOSITS_PATH, &[]).await
    }

    pub async fn get_withdrawals(&self, query: &MovementQuery) -> Result<Vec<WithdrawalResponse>> {
        self.get_json_query(GET_WITHDRAWALS_PATH, query).await
    }

    pub async fn get_transfers(&self, query: &MovementQuery) -> Result<Vec<TransferResponse>> {
        self.get_json_query(GET_TRANSFERS_PATH, query).await
    }

    /// Backstop risk transfers out of the scope's portfolios, one summary per transfer, newest
    /// first.
    pub async fn get_risk_transfers(
        &self,
        query: &RiskTransferQuery,
    ) -> Result<Vec<RiskTransferResponse>> {
        self.get_json_query(GET_RISK_TRANSFERS_PATH, query).await
    }

    /// Position transfers between the scope's portfolios, one record per leg, newest first.
    pub async fn get_position_transfers(
        &self,
        query: &PositionTransferQuery,
    ) -> Result<Vec<PositionTransferResponse>> {
        self.get_json_query(GET_POSITION_TRANSFERS_PATH, query)
            .await
    }

    pub async fn get_pnl_history(&self, query: &PnlHistoryQuery) -> Result<PnlHistoryResponse> {
        self.get_json_query(GET_PNL_HISTORY_PATH, query).await
    }

    pub async fn get_portfolio_balance(
        &self,
        subaccount_index: SubaccountIndex,
        portfolio_index: PortfolioIndex,
    ) -> Result<PortfolioBalanceResponse> {
        self.get_json(
            GET_PORTFOLIO_BALANCE_PATH,
            &[
                ("subaccount_index", u32::from(subaccount_index).to_string()),
                ("portfolio_index", u32::from(portfolio_index).to_string()),
            ],
        )
        .await
    }

    pub async fn get_cash_balances(&self) -> Result<Vec<PortfolioBalanceResponse>> {
        self.get_json(GET_CASH_BALANCES_PATH, &[]).await
    }

    /// Risk summaries for every portfolio the credential can see, narrowed by `query`.
    pub async fn get_portfolio_risk(
        &self,
        query: &PortfolioRiskQuery,
    ) -> Result<Vec<PortfolioRiskSummaryResponse>> {
        self.get_json_query(GET_PORTFOLIO_RISK_PATH, query).await
    }

    /// Public; no authentication.
    pub async fn get_fee_schedule(&self) -> Result<Vec<FeeTierResponse>> {
        let resp = self.http.get(self.url(FEE_SCHEDULE_PATH)).send().await?;
        Self::parse_json(Self::check_status(resp).await?).await
    }

    pub async fn get_leverage(
        &self,
        subaccount_index: SubaccountIndex,
        portfolio_index: PortfolioIndex,
    ) -> Result<Vec<LeverageSettingResponse>> {
        self.get_json(
            LEVERAGE_PATH,
            &[
                ("subaccount_index", u32::from(subaccount_index).to_string()),
                ("portfolio_index", u32::from(portfolio_index).to_string()),
            ],
        )
        .await
    }

    pub async fn set_leverage(
        &self,
        subaccount_index: SubaccountIndex,
        portfolio_index: PortfolioIndex,
        market: &str,
        leverage: i32,
    ) -> Result<LeverageSettingResponse> {
        let body = serde_json::json!({
            "subaccount_index": u32::from(subaccount_index),
            "portfolio_index": u32::from(portfolio_index),
            "market": market,
            "leverage": leverage,
        });
        let resp = self
            .with_api_key(self.http.put(self.url(LEVERAGE_PATH)))?
            .json(&body)
            .send()
            .await?;
        Self::parse_json(Self::check_status(resp).await?).await
    }

    // --- Plumbing ---

    /// Builds the signed JSON envelope for a session-key request.
    fn session_envelope<T: RequestBody>(
        &self,
        request_id: RequestId,
        body: T,
    ) -> Result<Base64SignedPayload> {
        let session = self.session_key()?;
        let payload: Payload<T> = Payload::new(request_id, body, SignatureType::Ed25519);
        let payload = payload.encode();
        let signature = session.sign(&payload);
        Ok(Base64SignedPayload {
            payload: BASE64.encode(&payload),
            signature: BASE64.encode(signature),
            public_key: BASE64.encode(session.public_key()),
        })
    }

    /// Session-key-signed POST returning the endpoint's decoded body. Endpoints whose
    /// rejection is an in-band value rather than an error (the `*CreationResponse` enums,
    /// which carry their own `rejected` arm) use this directly.
    async fn post_session_signed_json<T: RequestBody, R: DeserializeOwned>(
        &self,
        path: &str,
        request_id: RequestId,
        body: T,
    ) -> Result<R> {
        let envelope = self.session_envelope(request_id, body)?;
        let resp = self.post_admitted_json(path, &envelope).await?;
        Self::parse_json(resp).await
    }

    /// Session-key-signed POST returning the endpoint's [`SessionAck`]. Business
    /// rejections surface as [`SdkError::Rejected`].
    async fn post_session_signed<T: RequestBody, A: SessionAck>(
        &self,
        path: &str,
        request_id: RequestId,
        body: T,
    ) -> Result<A> {
        let ack: A = self
            .post_session_signed_json(path, request_id, body)
            .await?;
        match ack.status() {
            Acknowledgment::RequestCompleted => Ok(ack),
            rejected => Err(SdkError::Rejected(rejected)),
        }
    }

    /// POSTs a JSON body with the `X-API-KEY` header attached,
    /// returning the checked response.
    async fn post_admitted_json<B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<reqwest::Response> {
        Self::send_json(self.with_api_key(self.http.post(self.url(path)))?, body).await
    }

    /// Sends `body` as the JSON body of `req`, which carries whatever credentials its route
    /// takes, returning the checked response.
    async fn send_json<B: Serialize>(req: RequestBuilder, body: &B) -> Result<reqwest::Response> {
        Self::check_status(req.json(body).send().await?).await
    }

    /// The binary `application/octet-stream` frame of a master-key-signed request: the
    /// payload followed by the secp256k1 public key and signature in `auth`.
    fn master_signed_request<T: RequestBody>(
        &self,
        path: &str,
        request_id: RequestId,
        body: T,
        auth: Secp256k1Auth,
    ) -> RequestBuilder {
        let payload: Payload<T> = Payload::new(request_id, body, SignatureType::Secp256k1);
        let bytes = SignedPayload { payload, auth }.encode();
        self.http
            .post(self.url(path))
            .header("Content-Type", "application/octet-stream")
            .body(bytes)
    }

    /// Posts `body`, signed with `auth`, to `path` and checks the status.
    async fn post_master_signed<T: RequestBody>(
        &self,
        path: &str,
        request_id: RequestId,
        body: T,
        auth: Secp256k1Auth,
    ) -> Result<reqwest::Response> {
        let req = self.master_signed_request(path, request_id, body, auth);
        Self::check_status(req.send().await?).await
    }

    /// Attaches the `X-PUBLIC-KEY`/`X-SIGNATURE`/`X-REQUEST-ID` header triple
    /// over `message`, signed with the session key.
    fn header_signed(
        &self,
        req: RequestBuilder,
        request_id: RequestId,
        message: &[u8],
    ) -> Result<RequestBuilder> {
        let session = self.session_key()?;
        Ok(req
            .header("X-PUBLIC-KEY", session.public_key_base64())
            .header("X-SIGNATURE", BASE64.encode(session.sign(message)))
            .header("X-REQUEST-ID", request_id.to_string()))
    }

    fn with_api_key(&self, req: RequestBuilder) -> Result<RequestBuilder> {
        Ok(req.header("X-API-KEY", self.api_key()?))
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T> {
        let req = self
            .with_api_key(self.http.get(self.url(path)))?
            .query(query);
        Self::parse_json(Self::check_status(req.send().await?).await?).await
    }

    async fn get_json_query<T: DeserializeOwned, Q: Serialize>(
        &self,
        path: &str,
        query: &Q,
    ) -> Result<T> {
        let req = self
            .with_api_key(self.http.get(self.url(path)))?
            .query(query);
        Self::parse_json(Self::check_status(req.send().await?).await?).await
    }

    /// Maps a non-200 response to [`SdkError::Api`], extracting the
    /// problem-details code and `Retry-After` when present.
    async fn check_status(resp: reqwest::Response) -> Result<reqwest::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let body = resp.text().await.unwrap_or_default();
        let (code, detail) = match serde_json::from_str::<ProblemDetails>(&body) {
            Ok(problem) => (Some(problem.code), problem.detail),
            Err(_) => (None, body),
        };
        Err(SdkError::Api {
            status,
            code,
            detail,
            retry_after,
        })
    }

    async fn parse_json<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
        Ok(resp.json().await?)
    }
}

/// Builds the message a registration poll is signed over:
/// `request_id (16) || "registration"`.
fn registration_message(request_id: RequestId) -> Vec<u8> {
    let mut message = Vec::with_capacity(16 + 12);
    message.extend_from_slice(&request_id.bytes());
    message.extend_from_slice(b"registration");
    message
}

/// Builds the message an API-key request is signed over. An unpinned
/// (account-wide) key signs the `u32::MAX` sentinel in place of an index.
fn create_api_key_message(
    request_id: RequestId,
    account_id: AccountId,
    subaccount_index: Option<SubaccountIndex>,
    key_name: &str,
) -> Vec<u8> {
    let sub_idx = subaccount_index.map_or(u32::MAX, u32::from);
    let mut message = Vec::with_capacity(16 + 8 + 4 + key_name.len());
    message.extend_from_slice(&request_id.bytes());
    message.extend_from_slice(&account_id.to_le_bytes());
    message.extend_from_slice(&sub_idx.to_le_bytes());
    message.extend_from_slice(key_name.as_bytes());
    message
}

/// Builds the JSON body of an API-key request. Unlike the signed message,
/// the body carries an unpinned scope as `null`; the sentinel would read as
/// a request to pin the key to a subaccount that cannot exist.
fn create_api_key_body(
    account_id: AccountId,
    subaccount_index: Option<SubaccountIndex>,
    key_name: &str,
) -> serde_json::Value {
    serde_json::json!({
        "account_id": account_id,
        "subaccount_index": subaccount_index.map(u32::from),
        "key_name": key_name,
    })
}

/// Builds the intra-account transfer payload. The wire format carries a
/// single account id, so both portfolios must belong to the same account.
fn intra_transfer(
    src: PortfolioId,
    dest: PortfolioId,
    amount: Decimal,
) -> Result<IntraAccountCashTransfer> {
    if !src.same_account(&dest) {
        return Err(SdkError::Config(format!(
            "intra-account transfer across accounts: {} -> {}; use transfer_usdc_inter",
            src.account_id(),
            dest.account_id(),
        )));
    }
    Ok(IntraAccountCashTransfer {
        account_id: src.account_id(),
        src_subaccount_index: src.subaccount_index(),
        src_portfolio_index: src.portfolio_index(),
        dest_subaccount_index: dest.subaccount_index(),
        dest_portfolio_index: dest.portfolio_index(),
        size: positive_cash_to_centi_cents(amount)?,
    })
}

/// Serializes a market as its wire symbol (e.g. `BTC-PERP`). `Market`'s derived form is the
/// variant name, which the API's `?market=` parameter does not accept.
fn serialize_market<S: serde::Serializer>(
    market: &Option<Market>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match market {
        Some(market) => serializer.serialize_str(market.as_str()),
        None => serializer.serialize_none(),
    }
}

/// Query for `GET /api/v1/orders`. `limit` defaults to 100 and is capped at
/// 1000, so page through older records with `before_id`. `offset` is capped at 10000.
#[derive(Debug, Clone, Default, Serialize)]
pub struct OrderQuery {
    /// Restrict to one subaccount; omit to span every subaccount in scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<SubaccountIndex>,
    /// Restrict to one portfolio; requires `subaccount_index`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<PortfolioIndex>,
    /// Market symbol, e.g. `BTC-PERP`.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_market"
    )]
    pub market: Option<Market>,
    /// Comma-separated order statuses, e.g. `open,partially_filled`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// One order type: `market` or `limit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    /// Range start, Unix milliseconds, inclusive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<TimeStampMillis>,
    /// Range end, Unix milliseconds, inclusive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<TimeStampMillis>,
    /// Keyset page boundary: the previous page's last `order_id`; only orders strictly before
    /// it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
}

/// Query for `GET /api/v1/conditional-orders`. `limit` defaults to 100 and is
/// capped at 1000, so page through older records with `offset`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ConditionalOrderQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
}

/// Query for `GET /api/v1/fills`. `limit` defaults to 100 and is capped at
/// 1000, so page through older records with `before_id` or `offset`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FillQuery {
    /// Restrict to one subaccount; omit to span every subaccount in scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<SubaccountIndex>,
    /// Restrict to one portfolio; requires `subaccount_index`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<PortfolioIndex>,
    /// Market symbol, e.g. `BTC-PERP`.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_market"
    )]
    pub market: Option<Market>,
    /// Returns only the fills of this order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order_id: Option<Uuid>,
    /// Comma-separated executions, e.g. `liquidation,adl` for every fill forced on the account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<String>,
    /// Range start, Unix milliseconds, inclusive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<TimeStampMillis>,
    /// Range end, Unix milliseconds, inclusive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<TimeStampMillis>,
    /// Keyset page boundary: only fills strictly before this fill id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
}

/// Query for `GET /api/v1/positions`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PositionQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub market: Option<String>,
}

/// Query for `GET /api/v1/portfolio/risk`. An unset field leaves that dimension unnarrowed.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PortfolioRiskQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<u32>,
    /// Rejected by the exchange unless `subaccount_index` is set alongside it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<u32>,
}

/// Query for `GET /api/v1/funding-payments`.
#[derive(Debug, Clone, Serialize)]
pub struct FundingPaymentQuery {
    pub subaccount_index: u32,
    pub portfolio_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub market: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
}

/// Query for the deposit (`GET /api/v1/deposits`), withdrawal (`/withdrawals`), and transfer
/// (`/transfers`) history endpoints, which share one shape.
#[derive(Debug, Clone, Serialize)]
pub struct MovementQuery {
    /// Restrict to one subaccount; omit to span the whole account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<u32>,
    /// Narrows to one portfolio; requires `subaccount_index`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<u32>,
    /// Inclusive lower bound, Unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<i64>,
    /// Inclusive upper bound, Unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
}

/// Query for `GET /api/v1/risk-transfers`. `limit` defaults to 100 and is capped at 1000, so
/// page through older records with `before_id`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RiskTransferQuery {
    /// Restrict to one subaccount; omit to span the whole account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<u32>,
    /// Narrows to one portfolio; requires `subaccount_index`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<u32>,
    /// Inclusive lower bound, Unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<i64>,
    /// Inclusive upper bound, Unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<i64>,
    /// Keyset page boundary: only transfers strictly before the transfer with this id, the
    /// `transfer_id` of the last record of the previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
}

/// Query for `GET /api/v1/position-transfers`. `limit` defaults to 100 and is capped at 1000, so
/// page through older records with `before_id` and `before_role`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PositionTransferQuery {
    /// Restrict to one subaccount; omit to span the whole account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<u32>,
    /// Narrows to one portfolio; requires `subaccount_index`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<u32>,
    /// Market symbol, e.g. `BTC-PERP`.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_market"
    )]
    pub market: Option<Market>,
    /// Inclusive lower bound, Unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<i64>,
    /// Inclusive upper bound, Unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<i64>,
    /// Keyset page boundary, with `before_role`: only records strictly before the leg of the
    /// transfer with this id, the `transfer_id` of the last record of the previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_id: Option<Uuid>,
    /// The `role` of the last record of the previous page; set with `before_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_role: Option<TransferRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
}

/// Query for `GET /api/v1/pnl-history`.
#[derive(Debug, Clone, Serialize)]
pub struct PnlHistoryQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subaccount_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portfolio_index: Option<u32>,
    /// Range start, Unix milliseconds.
    pub start_time: i64,
    /// Range end, Unix milliseconds; defaults to now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<i64>,
    /// Downsampling cadence in seconds; must be a positive multiple of 900.
    pub granularity_seconds: i64,
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::thread::JoinHandle;

    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use primitives::{nonzero::NonZeroShares, slippage::SlippageDeciBps, vault::Shares};
    use requests::{HeaderVersion, RequestType};

    use super::*;

    const API_KEY: &str = "test-api-key";
    const COMPLETED_ACK: &str = r#"{"status":"request_completed","request_id":"0190b6c2-7e4a-7c3b-9f21-2b6a1c4e5d8f","processed_at":1789234567123}"#;
    /// Answers one request on a local port with `status` and the JSON `answer`. The handle
    /// yields the request's head, without the blank line, and its body. Check the client's
    /// result before joining: a request that never goes out leaves the join waiting.
    fn serve_once(
        status: u16,
        answer: &'static str,
    ) -> (SocketAddr, JoinHandle<(String, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&socket);
            let mut head = String::new();
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(length) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = length.trim().parse().unwrap();
                }
                head.push_str(&line);
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).unwrap();
            write!(socket, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).unwrap();
            (head, body)
        });
        (address, server)
    }

    /// The payload in the JSON envelope `body`, once the envelope checks out as signed by
    /// `session`.
    fn verified_session_payload(body: &[u8], session: &SessionKey) -> Vec<u8> {
        let envelope: Base64SignedPayload = serde_json::from_slice(body).unwrap();
        assert_eq!(envelope.public_key, session.public_key_base64());
        let payload = BASE64.decode(&envelope.payload).unwrap();
        let signature: [u8; 64] = BASE64
            .decode(&envelope.signature)
            .unwrap()
            .try_into()
            .unwrap();
        VerifyingKey::from_bytes(&session.public_key())
            .unwrap()
            .verify(&payload, &Signature::from_bytes(&signature))
            .unwrap();
        payload
    }

    #[tokio::test]
    async fn exchange_info_is_public_and_checks_http_errors() {
        for status in [200, 503] {
            let (address, server) = serve_once(status, r#"{"server_time":123,"symbols":[]}"#);
            let client = RestClient::builder(format!("http://{address}/"))
                .api_key("must-not-be-sent")
                .build()
                .unwrap();
            let response = client.exchange_info().await;
            if status == 200 {
                let info = response.unwrap();
                assert_eq!(info.server_time, TimeStampMillis::from_millis(123));
                assert!(info.symbols.is_empty());
            } else {
                assert!(matches!(
                    response,
                    Err(SdkError::Api {
                        status: StatusCode::SERVICE_UNAVAILABLE,
                        ..
                    })
                ));
            }
            let (head, _) = server.join().unwrap();
            assert!(head.starts_with("GET /api/v0/exchange-info HTTP/1.1\r\n"));
            assert!(!head.to_ascii_lowercase().contains("x-api-key"));
        }
    }

    #[tokio::test]
    async fn vault_status_is_public() {
        let (address, server) = serve_once(200, r#"{"status":"withdraw_only"}"#);
        let client = RestClient::builder(format!("http://{address}/"))
            .api_key("must-not-be-sent")
            .build()
            .unwrap();
        let response = client.get_vault_status().await.unwrap();
        assert_eq!(response.status, VaultStatus::WithdrawOnly);
        let (head, _) = server.join().unwrap();
        assert!(head.starts_with("GET /api/v1/vault/status HTTP/1.1\r\n"));
        assert!(!head.to_ascii_lowercase().contains("x-api-key"));
    }

    /// The logout is the session key's own `RevokeSession`, signed by that key and posted as JSON
    /// without the API key: the route takes the session signature alone.
    #[tokio::test]
    async fn logout_posts_the_session_self_revoke_without_the_api_key() {
        let (address, server) = serve_once(200, r#"{"session_revoked":true}"#);
        let session = SessionKey::generate();
        let client = RestClient::builder(format!("http://{address}/"))
            .session_key(session.clone())
            .api_key("must-not-be-sent")
            .build()
            .unwrap();
        let request_id = RequestId::now();
        let account = AccountId::new(7);
        client.logout(request_id, account).await.unwrap();
        let (head, body) = server.join().unwrap();

        assert!(head.starts_with("POST /api/v1/logout HTTP/1.1\r\n"));
        let head = head.to_ascii_lowercase();
        assert!(head.contains("content-type: application/json"));
        assert!(!head.contains("x-api-key"));

        let payload = verified_session_payload(&body, &session);
        let decoded: Payload<RevokeSession> = Payload::decode(&payload).unwrap();
        assert_eq!(decoded.header.version, HeaderVersion::V2);
        assert_eq!(decoded.header.request_type, RequestType::RevokeSession);
        assert_eq!(decoded.header.signature_type, SignatureType::Ed25519);
        assert_eq!(decoded.request.request_id, request_id);
        assert_eq!(decoded.request.body.account_id, account);
        assert_eq!(decoded.request.body.public_key, session.public_key());
    }

    /// A logout the exchange does not take is an error: a 200 whose session was not revoked is
    /// a rejection, and an error status is an API error.
    #[tokio::test]
    async fn logout_fails_unless_the_session_is_revoked() {
        let not_revoked = r#"{"session_revoked":false}"#;
        let unauthorized = r#"{"title":"Unauthorized","status":401,"detail":"a session key may only revoke itself","code":"unauthorized"}"#;
        for (status, answer) in [(200, not_revoked), (401, unauthorized)] {
            let (address, server) = serve_once(status, answer);
            let client = RestClient::builder(format!("http://{address}/"))
                .session_key(SessionKey::generate())
                .build()
                .unwrap();
            let response = client.logout(RequestId::now(), AccountId::new(7)).await;
            if status == 200 {
                assert!(matches!(
                    response,
                    Err(SdkError::Rejected(Acknowledgment::SessionRejected))
                ));
            } else {
                assert!(matches!(
                    response,
                    Err(SdkError::Api {
                        status: StatusCode::UNAUTHORIZED,
                        ..
                    })
                ));
            }
            server.join().unwrap();
        }
    }

    /// Without a session key there is nothing to sign with, so no request goes out.
    #[tokio::test]
    async fn logout_without_a_session_key_is_a_config_error() {
        let client = RestClient::builder("http://127.0.0.1:9/").build().unwrap();
        let response = client.logout(RequestId::now(), AccountId::new(7)).await;
        assert!(matches!(response, Err(SdkError::Config(_))));
    }

    fn deposit() -> DepositToVault {
        DepositToVault {
            portfolio_id: portfolio(7, 0, 1),
            shares: NonZeroShares::new(Shares::new_const(250)).unwrap(),
        }
    }

    fn withdrawal() -> WithdrawFromVault {
        WithdrawFromVault {
            portfolio_id: portfolio(7, 0, 1),
            shares: NonZeroShares::new(Shares::new_const(250)).unwrap(),
            max_slippage_deci_bps: SlippageDeciBps(500),
            _pad: Pad::ZERO,
        }
    }

    /// Asserts `send`, on a client with a session key and the API key, posts `body` as JSON to
    /// `path` with the API key, signed by the session key under the request id it was given.
    async fn assert_posts_session_signed<T: RequestBody + Copy>(
        path: &str,
        body: T,
        send: impl AsyncFnOnce(&RestClient, RequestId, T) -> Result<RequestAck>,
    ) {
        let (address, server) = serve_once(200, COMPLETED_ACK);
        let session = SessionKey::generate();
        let client = RestClient::builder(format!("http://{address}/"))
            .session_key(session.clone())
            .api_key(API_KEY)
            .build()
            .unwrap();
        let request_id = RequestId::now();
        send(&client, request_id, body).await.unwrap();
        let (head, sent) = server.join().unwrap();

        assert!(
            head.starts_with(&format!("POST {path} HTTP/1.1\r\n")),
            "{head}"
        );
        let head = head.to_ascii_lowercase();
        assert!(head.contains("content-type: application/json"));
        assert!(head.contains(&format!("x-api-key: {API_KEY}")));
        let expected: Payload<T> = Payload::new(request_id, body, SignatureType::Ed25519);
        assert_eq!(verified_session_payload(&sent, &session), expected.encode());
    }

    #[tokio::test]
    async fn vault_deposit_is_session_signed_and_posted_to_the_deposit_path() {
        assert_posts_session_signed(VAULT_DEPOSIT_PATH, deposit(), RestClient::deposit_to_vault)
            .await;
    }

    #[tokio::test]
    async fn vault_withdrawal_is_session_signed_and_posted_to_the_withdraw_path() {
        assert_posts_session_signed(
            VAULT_WITHDRAW_PATH,
            withdrawal(),
            RestClient::withdraw_from_vault,
        )
        .await;
    }

    fn portfolio(account: u64, sub: u32, index: u32) -> PortfolioId {
        PortfolioId::new(
            AccountId::new(account),
            SubaccountIndex::new(sub),
            PortfolioIndex::new(index),
        )
    }

    #[test]
    fn intra_transfer_maps_fields() {
        let transfer = intra_transfer(
            portfolio(7, 0, 1),
            portfolio(7, 2, 3),
            Decimal::new(1_234_567, 4), // 123.4567 USDC
        )
        .unwrap();
        assert_eq!(transfer.account_id, AccountId::new(7));
        assert_eq!(u32::from(transfer.src_subaccount_index), 0);
        assert_eq!(u32::from(transfer.src_portfolio_index), 1);
        assert_eq!(u32::from(transfer.dest_subaccount_index), 2);
        assert_eq!(u32::from(transfer.dest_portfolio_index), 3);
        assert_eq!(transfer.size.value(), 1_234_567);
    }

    #[test]
    fn intra_transfer_rejects_cross_account() {
        let result = intra_transfer(portfolio(7, 0, 0), portfolio(8, 0, 0), Decimal::ONE);
        assert!(result.is_err());
    }

    /// An unset filter must stay off the wire, because the API reads `?market=` as an unknown
    /// market and rejects the request. Set filters must carry the API's own param names.
    ///
    /// Asserted against the URL encoding rather than JSON, since that is what `reqwest::query`
    /// puts on the wire.
    #[test]
    fn order_query_omits_unset_filters() {
        assert_eq!(
            serde_urlencoded::to_string(OrderQuery::default()).unwrap(),
            ""
        );
        let query = OrderQuery {
            market: Some(Market::BTC_PERP),
            status: Some("open,partially_filled".to_string()),
            start_time: Some(TimeStampMillis::from_millis(1_700_000_000_000)),
            ..Default::default()
        };
        assert_eq!(
            serde_urlencoded::to_string(query).unwrap(),
            "market=BTC-PERP&status=open%2Cpartially_filled&start_time=1700000000000"
        );
    }

    /// A default `FillQuery` sends no params at all: an omitted `subaccount_index` reads
    /// account-wide, and unset filters must stay off the wire.
    #[test]
    fn fill_query_defaults_to_account_wide_and_omits_unset_filters() {
        assert_eq!(
            serde_urlencoded::to_string(FillQuery::default()).unwrap(),
            ""
        );
        let order_id = Uuid::from_u128(42);
        let query = FillQuery {
            order_id: Some(order_id),
            end_time: Some(TimeStampMillis::from_millis(1_700_000_000_000)),
            ..Default::default()
        };
        assert_eq!(
            serde_urlencoded::to_string(query).unwrap(),
            format!("order_id={order_id}&end_time=1700000000000")
        );
    }

    /// The scope newtypes must reach the wire as their inner integers. A newtype that serialized
    /// as a map or a struct would send a parameter the API cannot read.
    #[test]
    fn query_scope_newtypes_encode_as_plain_integers() {
        let query = FillQuery {
            subaccount_index: Some(SubaccountIndex::new(3)),
            portfolio_index: Some(PortfolioIndex::new(1)),
            ..Default::default()
        };
        assert_eq!(
            serde_urlencoded::to_string(query).unwrap(),
            "subaccount_index=3&portfolio_index=1"
        );
    }

    /// An account-wide key signs the sentinel but must send `null`: the
    /// API reads the body field as a real index and rejects the sentinel.
    #[test]
    fn unpinned_api_key_sends_null_and_signs_the_sentinel() {
        let account = AccountId::new(7);
        let body = create_api_key_body(account, None, "bot");
        assert_eq!(body["subaccount_index"], serde_json::Value::Null);

        let request_id = RequestId::now();
        let message = create_api_key_message(request_id, account, None, "bot");
        assert_eq!(&message[24..28], &u32::MAX.to_le_bytes());
        assert_eq!(&message[..16], &request_id.bytes());
        assert_eq!(&message[16..24], &account.to_le_bytes());
        assert_eq!(&message[28..], b"bot");
    }

    #[test]
    fn pinned_api_key_sends_its_index() {
        let account = AccountId::new(7);
        let scope = Some(SubaccountIndex::new(3));
        assert_eq!(
            create_api_key_body(account, scope, "bot")["subaccount_index"],
            3
        );

        let message = create_api_key_message(RequestId::now(), account, scope, "bot");
        assert_eq!(&message[24..28], &3u32.to_le_bytes());
    }
}
