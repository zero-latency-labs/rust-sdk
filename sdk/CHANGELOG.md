# Changelog

All notable changes to the SDK are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate adheres to [Semantic Versioning](https://semver.org).

## [Unreleased]

## [0.6.0] - 2026-12-19

### Changed

- `Ack` has an associated type `Status`: the statuses the ack can have. It is `requests::responses::Status` for clients, so code that reads those acks is unaffected. `Status::from_code` now returns `None` for all codes, 2000 and up.
- `EXCHANGE_INFO_PATH` is `/api/v1/exchange-info`: the market data REST routes are served under `/api/v1`, and the feeds under `/ws/v1/stream` and `/ws/v1/api`.
- Minimum supported Rust version (`rust-version`) is raised from `1.90` to `1.95`.
- Raised minimum `tokio` version to `1.54.2` and `serde_json` to `1.0.157`, and updated `Cargo.lock` for dependency security fixes (`openssl`, `rustls`, `rustls-webpki`, `tokio`, `rand`, `h2`, `rustix`, `serde_json`, `url`).

## [0.5.0] - 2026-12-16

Includes the changes prepared for the unpublished 0.4.0 release.

### Changed

- `RequestBody::ResponseBody` is now `RequestBody::Ack`: the ack the request can return, which pairs each status the request has with the data its response carries on that status. `GenericResponse::ack_for` reads a response as the ack of a given request type, and returns `None` on a nack or on a status that request cannot return. The response frame layout stays the same.
- `GenericResponse::engine_time` is now `GenericResponse::processed_at()`, which returns a `TimeStamp`, or `None` on a nack. `GenericResponse::new` takes `Option<TimeStamp>` and `GenericResponse::acking` takes `TimeStamp`.
- `processed_at` on a `RequestAck` is set on every ack. It was zero unless the request succeeded.
- Status codes are renumbered so that each family of statuses has a range of its own: see `requests::responses::Status`.
- A status that only said its request succeeded is now `request_completed`: `master_key_added`, `master_key_disabled`, `session_created` and `session_revoked` are gone. `master_key_reenabled` stays, so adding a key can still tell you the key was already on the account.
- `master_key_rejected_unauthorized` is now `rejected_unauthorized`, the status every other request returns for a key that may not sign it.
- `sdk::ws_client` is now crate-private (`WsError` is re-exported at the crate root and `sdk::error::WsError`).
- `CreateApiKeyResponse`'s `Debug` implementation redacts `api_key`.
- `NonZeroShares` and `SessionExpiryMillis` no longer derive `zerocopy::TryFromBytes`; untrusted decoding goes through `Invariant`.
- `Asset::atoms_per_unit` and `primitives::asset::ATOMS_PER_UNIT` drop the company prefix their 0.3.0 names carried.
- `DepositAddressResponse::token` and `DepositAddressResponse::min_deposit` are always set. Until the exchange knows them, `get_deposit_address` fails with a 503 and the `deposit_address` of an account response is `None`.
- `SignedQuantityOfAtoms::compute_notional_value` now returns `Notional` instead of a raw `u128`, `primitives::format::quote_volume` takes `Notional`, and `CentiCents::abs_notional` replaces `CentiCents::to_raw_price_quantity_product`.

### Added

- `RestClient::get_vault_status`, `GET_VAULT_STATUS_PATH`, `VaultStatus` and `VaultStatusResponse`, for checking whether the vault is accepting deposits.
- `VAULT_MIN_REQUEST_SHARES` and `VAULT_MAX_DEPOSIT_SHARES`, the share limits the exchange enforces on a vault deposit or withdrawal.
- `Status`, the status of an ack (including `Reject`, `Denied`, `MasterKeyStatus`, `SessionStatus`, `AccountStatus`, `InternalReject` and `VaultOperatorStatus`), and the `Ack` trait with the ack types that implement it: `ExchangeAck`, `AccountCreationAck`, `CreationAck`, `SessionCreationAck`, `SessionRevocationAck`, `KeyAdditionAck`, `AdminKeyDisableAck` and `ScopedKeyRevocationAck`.
- `primitives::price_and_positions::Notional`, along with `QuantityOfAtoms::compute_notional_value`, `average_price`, `average_price_half_up`, `PositionSide::increasing_order_side`, `PositionSide::reducing_order_side`, `SignedQuantityOfAtoms::is_neg`, `Leverage::initial_margin_ceil`, `Leverage::initial_margin_floor`, `CentiCents::div_towards_zero` and `UnsignedCentiCents::div_floor`.
- `requests::crypto::eip712::forced_signing_digest`, `requests::forced::MAX_FORCED_FILING_LEN`, `InternalReject::ForcedRequestAlreadyConsumed` and `InternalReject::ForcedRequestOutOfOrder`.

### Removed

- `GenericResponse::body_for` and `HasResponseBody`. `GenericResponse::ack_for` replaces them.
- `Acknowledgment::OrderRejectedInvalid` and `Acknowledgment::OrderRejectedInternal`. The exchange no longer returns `order_rejected_invalid` or `order_rejected_internal`.
- `Acknowledgment::AccountCreationAwaitingDeposit`. The exchange no longer returns `account_creation_awaiting_deposit`. `RestClient::create_account` answers a key awaiting its first deposit with `CreateAccountResponse::AwaitingDeposit`.
- `Acknowledgment::MasterKeyAdded`, `MasterKeyDisabled`, `SessionCreated`, `SessionRevoked` and `MasterKeyRejectedUnauthorized`, with the statuses they named.
- `Acknowledgment::RejectedInvalidMarketStatusTransition`, `RejectedUnknownDepositRecipient` and `RejectedDepositAlreadyCredited`. No client request returns them.
- `Acknowledgment::RejectedMarketUnstable` and `Acknowledgment::RejectedMarketActive`. The exchange never returned `rejected_market_unstable` or `rejected_market_active`.

## [0.3.0] - 2026-12-14

### Changed

- `RestClient::get_transfers` no longer lists the transfer a vault deposit or withdrawal made between the portfolio and the vault. `RestClient::get_vault_deposits` and `RestClient::get_vault_withdrawals` list them.
- `PrivateFeed::connect` fails with `SdkError::Auth` only when the server refused the API key (close code 4001). Every other failure during auth is now `SdkError::Protocol`.
- `RequestBody::Response` is now `RequestBody::ResponseBody`: the typed data a request's response carries besides its status. The two account requests carry a `CreatedAccount`, `CreateSubaccount` a `CreatedSubaccount`, `CreatePortfolio` a `CreatedPortfolio`, `ScheduleCancelAll` a `ScheduledCancelAll`, and every other request `()`. The response bytes on the wire stay the same.
- `GenericResponse` no longer exposes `result` and `_pad`. `GenericResponse::new` builds one, and `GenericResponse::body_for` reads its body as the response to a given request type.
- `AckRateLimitInfo::has_standing` is renamed `has_quota`.
- `WsReply::Error` gains `error_code`: the stable machine-readable code a REST error carries as its problem `code`, such as `cancels_only`.

### Added

- Vault deposits and withdrawals are labelled on the private `cash_movements` channel. `PrivateCashMovementType` gains `VaultDeposit` and `VaultWithdrawal`: the transfer a vault deposit or withdrawal made between the portfolio and the vault, which arrived as `Transfer` before. The row's `transfer_id` is the request id the deposit or withdrawal was signed with, the same id `RestClient::get_vault_deposits` and `RestClient::get_vault_withdrawals` list it under. An SDK from before this release parses the two new types as `Unknown`.
- `PublicFeed::reconnect` and `PrivateFeed::reconnect` replace a closed connection. Each feed keeps the subscriptions you made and sends them again on the new connection. `PrivateFeed` authenticates again and sends `order_updates` first, with the subscriptions after the first 32 paced to stay within the server's command limit.
- `ClientCommand` implements `Clone`, `PartialEq` and `Eq`, and `PrivateArgs` implements `PartialEq` and `Eq`.
- `primitives::private_feed_limits` holds the command limits of a private feed connection: `COMMAND_BURST`, `COMMANDS_PER_SECOND` and `MAX_SUBSCRIPTIONS`.
- `PriceOfAtom::checked_next` and `PriceOfAtom::checked_prev`, which step to the adjacent representable price.
- `primitives::common::TransferType`, which tells a plain transfer apart from the cash a vault deposit or withdrawal moved.

### Removed

- `Acknowledgment::DuplicateRequestId`, `RejectedRateLimited`, `RejectedInvalidUuid`, `RequestDropped`, `RetryRequired` and `CancelsOnly`. The exchange answers these cases with an HTTP error, which `RestClient` returns as `SdkError::Api` with `code` set to `duplicate_request_id`, `rate_limited`, `invalid_request_id`, `request_dropped`, `retry_required` or `cancels_only`. `TradingSocket` returns the same code in `WsReply::Error::error_code`.
- The `requests::Response` trait. Read a `GenericResponse`'s `status`, `engine_time` and `rate_limit` fields directly.
- `pack_create_subaccount_result`, `unpack_create_subaccount_result`, `pack_schedule_cancel_all_result` and `unpack_schedule_cancel_all_result`. `CreatedSubaccount` and `ScheduledCancelAll` replace them.

## [0.2.0] - 2026-12-09

The signed format of account and session requests changed, so 0.1.0 cannot create accounts or sessions on the current exchange.

### Changed

- The crates are published as `sdk`, `requests`, `primitives` and `types_derive`. Depend on `sdk = { git = "https://github.com/zero-latency-labs/rust-sdk" }` and import from `sdk::`.
- `CreateSecp256k1Account`, `CreatePasskeyAccount` and `CreateSession` carry a `role: KeyRole`, the most a session created with them may do. Their EIP-712 type strings end in `uint8 role`, and the two account requests grow from 56 to 64 bytes. Build the account requests with `CreateSecp256k1Account::new` and `CreatePasskeyAccount::new`. `KeyRole` is re-exported at the crate root.
- `RestClient::get_fill` takes only the fill id.
- `Acknowledgment::CancelsOnly` uses the wire code `cancels_only`.
- `VaultWithdrawalResponse::charge` is renamed `slippage`.
- The private feed's feed-failure error code is `feed_failed`.

### Added

- `Acknowledgment::RejectedVaultNavUncertain`.
- `KeyRole::narrower`, which returns the more restricted of two roles.
- `PerpMarket::quote_asset`, `PerpMarket::with_quote_asset`, `Market::quote_asset` and the `QUOTE_ASSET` table. Every market is quoted in USDC.
- `forced::content_id`, `forced::verify_content_id` and `ForcedPayload::with_content_id`, which bind a forced request's id to a hash of its content.
- `TimeStamp::floor_to_millis`, and subtracting a `Duration` from a `TimeStampMillis`.

### Removed

- `Acknowledgment` variants the exchange never sends: `OrderRejectedExpired`, `OrderRejectedInvalidMarket`, `RejectedMarketNotFound`, `MarketClosed`, `RejectedAccountSuspended`, `RejectedMaxOpenOrdersExceeded`, `SelfTradePrevention`, `ConditionalOrderNotFound`, `RejectedStaleMarkPrice` and `RejectedInvalidSubaccount`.

## [0.1.0] - 2026-12-07

Initial testnet release of the Rust client for the ZeroLatency exchange.

- `RestClient`: trading, cash movement, vaults, account and key management, and account reads over HTTP.
- `TradingSocket`: order entry over WebSocket.
- `PublicFeed`: market data streams, including tickers, order books, trades, candles, liquidations and vault channels.
- `PrivateFeed`: per-account streams of orders, positions, portfolios and cash movements.
- Order builders in human units: prices, sizes and cash amounts are `Decimal` dollars and units.
- Local signing with ed25519 session keys and secp256k1 master keys (EIP-712).
- Examples for account setup, order placement and every stream.
