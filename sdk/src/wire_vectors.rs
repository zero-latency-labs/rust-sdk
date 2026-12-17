//! Writes the golden signing vectors through the SDK's own keys and checks them against the
//! checked-in copy that `requests::crypto::wire_vectors` loads. With `UPDATE_WIRE_VECTORS=1` it
//! rewrites that copy instead, for a deliberate change to the wire format. A unit test, not an
//! integration test, so that CI runs it on pull requests.

use std::{env, fs};

use primitives::common::{KeyRole, MarginType, SideFilter};
use primitives::ethereum::EthereumAddress;
use primitives::id::{AccountId, PortfolioId, PortfolioIndex, RequestId, SubaccountIndex};
use primitives::invariant::Pad;
use primitives::margin::Leverage;
use primitives::nonzero::{NonZeroShares, NonZeroSignedQuantity, PositiveCentiCents};
use primitives::price_and_positions::{PriceOfAtom, QuantityOfAtoms, SignedQuantityOfAtoms};
use primitives::slippage::SlippageDeciBps;
use primitives::time::{SessionExpiryMillis, TimeStamp, TimeStampMillis};
use primitives::vault::Shares;
use requests::crypto::eip712::{DOMAIN_SEPARATOR, Eip712Struct, signing_digest};
use requests::crypto::webauthn::build_test_assertion;
use requests::crypto::wire_vectors::{self, MasterSigned, SessionSigned, WireVectors};
use requests::master_key::{
    PASSKEY_AUTHENTICATOR_DATA_MAX, PASSKEY_CLIENT_DATA_JSON_MAX, PasskeyMasterKey,
    PasskeyPossessionProof, Secp256k1MasterKey,
};
use requests::session_key::Ed25519Auth;
use requests::*;
use serde::Serialize;

use crate::{MasterKey, SessionKey};
use primitives::asset::ASSETS;
use primitives::market::PERP_MARKETS;

const ACCOUNT: AccountId = AccountId::new(1024);
const SUBACCOUNT: SubaccountIndex = SubaccountIndex::new(3);
// UUIDv7s, and below an address, whose bytes differ from their reversal, so a client that writes
// them in the wrong order fails.
const RAW_REQUEST_ID: [u8; 16] = [
    0x01, 0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0x7e, 0x8f, 0x9a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71,
];
const REQUEST_ID: RequestId = RequestId::from_u128_panicking(u128::from_be_bytes(RAW_REQUEST_ID));
const TARGET: [u8; 16] = [
    0x01, 0x92, 0xa3, 0xb4, 0xc5, 0xd5, 0x70, 0x01, 0x80, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
];
const RECIPIENT: [u8; 20] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3,
];
const RP_ID: &str = "zerolatency.exchange";
const HINT: &str = "the SDK's signing bytes differ from requests/testdata/wire.json; if the wire \
                    format changed on purpose, rerun with UPDATE_WIRE_VECTORS=1";

#[test]
fn wire_vectors_match() {
    let vectors = vectors();
    if env::var("UPDATE_WIRE_VECTORS").as_deref() == Ok("1") {
        fs::write(wire_vectors::PATH, json(&vectors) + "\n").expect("the vectors are written");
        return;
    }
    let checked_in = wire_vectors::load();
    // Vector by vector first, matched by name, so a failure names the one that drifted.
    each_matches(&vectors.session_signed, &checked_in.session_signed, |v| {
        &v.name
    });
    each_matches(&vectors.master_signed, &checked_in.master_signed, |v| {
        &v.name
    });
    assert_eq!(json(&vectors), json(&checked_in), "{HINT}");
}

/// Asserts each new vector matches the checked-in one of its name.
fn each_matches<V: Serialize>(new: &[V], checked_in: &[V], name: impl Fn(&V) -> &String) {
    for vector in new {
        let old = checked_in
            .iter()
            .find(|old| name(old) == name(vector))
            .unwrap_or_else(|| panic!("{}: no checked-in vector; {HINT}", name(vector)));
        assert_eq!(json(vector), json(old), "{}: {HINT}", name(vector));
    }
}

fn positive(value: i64) -> PositiveCentiCents {
    PositiveCentiCents::from_i64(value).expect("a positive amount")
}

fn nonzero_shares(value: u64) -> NonZeroShares {
    NonZeroShares::new(Shares::new_const(value)).expect("a nonzero share count")
}

fn json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).expect("the vectors serialize")
}

fn vectors() -> WireVectors {
    let session = SessionKey::from_bytes(&[0x11; 32]);
    let master = MasterKey::from_bytes(&[0x22; 32]).expect("a valid secret");
    // The key the add-key requests add, which proves it is held.
    let added = MasterKey::from_bytes(&[0x55; 32]).expect("a valid secret");
    let added_key = Secp256k1MasterKey::new(added.public_key(), KeyRole::TradingOnly);
    let proof = added
        .prove_possession(REQUEST_ID, ACCOUNT)
        .expect("proving possession succeeds");
    let added_passkey_secret = [0x77; 32];
    let added_passkey =
        p256::ecdsa::SigningKey::from_slice(&added_passkey_secret).expect("a valid secret");
    let added_passkey_public_key: [u8; 33] = added_passkey
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("a compressed key is 33 bytes");
    let added_passkey_key = PasskeyMasterKey::new(added_passkey_public_key, KeyRole::FullAccess);
    let add_passkey = proven(
        AddAdminPasskeyMasterKey {
            account_id: ACCOUNT,
            master_key: added_passkey_key,
            proof: PasskeyPossessionProof {
                signature: [0; 64],
                authenticator_data: [0; PASSKEY_AUTHENTICATOR_DATA_MAX],
                authenticator_data_len: 0,
                client_data_json: [0; PASSKEY_CLIENT_DATA_JSON_MAX],
                client_data_json_len: [0; 2],
                _pad: Pad::ZERO,
            },
        },
        &added_passkey,
    );

    let portfolio = PortfolioId::new(ACCOUNT, SUBACCOUNT, PortfolioIndex::new(5));
    let gtt = TimeStamp::from_seconds(1_700_000_000);
    let target = RequestId::from_u128_panicking(u128::from_be_bytes(TARGET));
    let price = |atoms| PriceOfAtom::new(atoms).expect("a valid price");
    let quantity = SignedQuantityOfAtoms::new;

    let session_signed = vec![
        session_signed(
            &session,
            "place_limit_order",
            PlaceLimitOrder {
                portfolio_id: portfolio,
                price: price(6_500_000_000_000),
                quantity: quantity(-25_000_000),
                flags: OrderFlags::IOC.set_po(true).set_stp(Stp::CancelMaker),
                market: PERP_MARKETS.eth,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "place_limit_order_gtt",
            PlaceLimitOrder {
                portfolio_id: portfolio,
                price: price(11),
                quantity: quantity(22),
                flags: OrderFlags::gtt(gtt).set_ro(true),
                market: PERP_MARKETS.btc,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "place_market_order",
            PlaceMarketOrder {
                portfolio_id: portfolio,
                quantity: quantity(33),
                market: PERP_MARKETS.sol,
                max_slippage_deci_bps: SlippageDeciBps(444),
                flags: {
                    let mut flags = MarketOrderFlags::FOK;
                    flags.reduce_only = true;
                    flags.stp = Stp::CancelBoth;
                    flags
                },
            },
        ),
        session_signed(
            &session,
            "place_market_order_default_slippage",
            PlaceMarketOrder {
                portfolio_id: portfolio,
                quantity: quantity(-1),
                market: PERP_MARKETS.aave,
                max_slippage_deci_bps: SlippageDeciBps::USE_DEFAULT,
                flags: MarketOrderFlags::NO_FLAGS,
            },
        ),
        session_signed(
            &session,
            "cancel_order",
            CancelOrder {
                portfolio_id: portfolio,
                target_request_id: target,
                market: PERP_MARKETS.xrp,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "cancel_all",
            CancelAll {
                portfolio_id: portfolio,
                exclude_conditionals: true,
                single_market: true,
                market: PERP_MARKETS.btc,
                side: SideFilter::Sell,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "schedule_cancel_all",
            ScheduleCancelAll {
                portfolio_id: portfolio,
                ttl_seconds: 60,
                exclude_conditionals: false,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "order_reduction",
            OrderReduction {
                portfolio_id: portfolio,
                target_request_id: target,
                size_change: QuantityOfAtoms::new(55),
                market: PERP_MARKETS.btc,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "order_replacement",
            OrderReplacement {
                portfolio_id: portfolio,
                old_request_id: target,
                cancel_size: quantity(-66),
                new_size: quantity(77),
                new_price: price(88),
                flags: OrderReplacementFlags::new(
                    OrderFlags::gtt(gtt).set_ro(true),
                    SizeMismatchPolicy::ReduceByShortfall,
                    RejectPolicy::KeepOldOrder,
                ),
                market: PERP_MARKETS.eth,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "place_conditional_limit_order",
            PlaceConditionalLimitOrder {
                portfolio_id: portfolio,
                trigger_price: price(101),
                limit_price: price(102),
                quantity: quantity(-103),
                valid_until: ConditionalValidity::gtt(gtt),
                triggered_expiry_flag: TriggeredExpiry::IOC,
                trigger_direction: TriggerDirection::Below,
                reduce_only: true,
                market: PERP_MARKETS.btc,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "place_conditional_market_order",
            PlaceConditionalMarketOrder {
                portfolio_id: portfolio,
                trigger_price: price(201),
                quantity: quantity(202),
                valid_until: ConditionalValidity::GTC,
                trigger_direction: TriggerDirection::Above,
                reduce_only: false,
                market: PERP_MARKETS.eth,
                max_slippage_deci_bps: SlippageDeciBps(250),
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "place_conditional_trailing_delta_market_order",
            PlaceConditionalTrailingDeltaMarketOrder {
                portfolio_id: portfolio,
                trailing_delta: price(301),
                quantity: quantity(-302),
                valid_until: ConditionalValidity::gtt(gtt),
                trigger_direction: TriggerDirection::Below,
                reduce_only: true,
                market: PERP_MARKETS.sol,
                max_slippage_deci_bps: SlippageDeciBps::USE_DEFAULT,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "place_conditional_trailing_delta_limit_order",
            PlaceConditionalTrailingDeltaLimitOrder {
                portfolio_id: portfolio,
                trailing_delta: price(401),
                quantity: quantity(402),
                valid_until: ConditionalValidity::gtt(gtt),
                triggered_expiry_flag: TriggeredExpiry::GTC,
                trigger_direction: TriggerDirection::Above,
                reduce_only: false,
                limit_offset_deci_bps: LimitOffsetDeciBps(-403),
                market: PERP_MARKETS.xrp,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "place_conditional_trailing_percent_market_order",
            PlaceConditionalTrailingPercentMarketOrder {
                portfolio_id: portfolio,
                quantity: quantity(-501),
                valid_until: ConditionalValidity::gtt(gtt),
                trigger_direction: TriggerDirection::Below,
                reduce_only: true,
                trailing_percent: TrailingPercentBps(200),
                max_slippage_deci_bps: SlippageDeciBps(502),
                market: PERP_MARKETS.uni,
            },
        ),
        session_signed(
            &session,
            "place_conditional_trailing_percent_limit_order",
            PlaceConditionalTrailingPercentLimitOrder {
                portfolio_id: portfolio,
                quantity: quantity(601),
                valid_until: ConditionalValidity::GTC,
                triggered_expiry_flag: TriggeredExpiry::gtt(gtt),
                trigger_direction: TriggerDirection::Above,
                reduce_only: false,
                trailing_percent: TrailingPercentBps(10_000),
                limit_offset_deci_bps: LimitOffsetDeciBps::USE_DEFAULT,
                market: PERP_MARKETS.aave,
            },
        ),
        session_signed(
            &session,
            "cancel_conditional_order",
            CancelConditionalOrder {
                portfolio_id: portfolio,
                target_order_id: target,
                market: PERP_MARKETS.uni,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "withdraw_spot",
            WithdrawSpot {
                portfolio_id: portfolio,
                size: QuantityOfAtoms::new(700),
                asset: ASSETS.eth,
                recipient: EthereumAddress::new(RECIPIENT),
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "withdraw_cash",
            WithdrawCash {
                portfolio_id: portfolio,
                size: positive(7_654_321),
                recipient: EthereumAddress::new(RECIPIENT),
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "intra_account_cash_transfer",
            IntraAccountCashTransfer {
                account_id: ACCOUNT,
                src_subaccount_index: SUBACCOUNT,
                src_portfolio_index: PortfolioIndex::new(5),
                dest_subaccount_index: SubaccountIndex::new(7),
                dest_portfolio_index: PortfolioIndex::new(9),
                size: positive(4_242),
            },
        ),
        session_signed(
            &session,
            "position_transfer",
            PositionTransfer {
                account_id: ACCOUNT,
                src_subaccount_index: SUBACCOUNT,
                src_portfolio_index: PortfolioIndex::new(6),
                dest_subaccount_index: SubaccountIndex::new(8),
                dest_portfolio_index: PortfolioIndex::new(10),
                size: NonZeroSignedQuantity::new_panicking(quantity(-1_234_567)),
                market: PERP_MARKETS.xrp,
                reduce_only: true,
                equity_neutral: false,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "inter_account_cash_transfer",
            InterAccountCashTransfer {
                src: portfolio,
                dest: PortfolioId::new(
                    AccountId::new(2048),
                    SubaccountIndex::new(1),
                    PortfolioIndex::new(2),
                ),
                size: positive(999),
            },
        ),
        session_signed(
            &session,
            "deposit_to_vault",
            DepositToVault {
                portfolio_id: portfolio,
                shares: nonzero_shares(1_234_567),
            },
        ),
        session_signed(
            &session,
            "withdraw_from_vault",
            WithdrawFromVault {
                portfolio_id: portfolio,
                shares: nonzero_shares(7_654_321),
                max_slippage_deci_bps: SlippageDeciBps(25),
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "create_portfolio",
            CreatePortfolio {
                account_id: ACCOUNT,
                subaccount_index: SUBACCOUNT,
                margin_type: MarginType::Cross,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "create_subaccount",
            CreateSubaccount {
                account_id: ACCOUNT,
            },
        ),
        session_signed(
            &session,
            "update_leverage",
            UpdateLeverage {
                portfolio_id: portfolio,
                leverage: Leverage::new(20).expect("a valid leverage"),
                market: PERP_MARKETS.btc,
                _pad: Pad::ZERO,
            },
        ),
        session_signed(
            &session,
            "revoke_own_session",
            RevokeSession {
                account_id: ACCOUNT,
                public_key: session.public_key(),
            },
        ),
    ];

    let master_signed = vec![
        master_signed(
            &master,
            "create_secp256k1_account",
            CreateSecp256k1Account::new(
                session.public_key(),
                SessionExpiryMillis::GTC,
                KeyRole::TradingOnly,
            ),
        ),
        master_signed(
            &master,
            "create_session_scoped",
            CreateSession {
                account_id: ACCOUNT,
                valid_until: SessionExpiryMillis::gtt(TimeStampMillis::from_millis(
                    1_700_000_000_000,
                )),
                public_key: session.public_key(),
                scope: SUBACCOUNT,
                role: KeyRole::TradingOnly,
                _pad: Pad::ZERO,
            },
        ),
        master_signed(
            &master,
            "create_session_unpinned",
            CreateSession {
                account_id: ACCOUNT,
                valid_until: SessionExpiryMillis::GTC,
                public_key: session.public_key(),
                scope: SubaccountIndex::MAX,
                role: KeyRole::FullAccess,
                _pad: Pad::ZERO,
            },
        ),
        master_signed(
            &master,
            "revoke_session",
            RevokeSession {
                account_id: ACCOUNT,
                public_key: session.public_key(),
            },
        ),
        master_signed(
            &master,
            "list_sessions",
            ListSessions {
                account_id: ACCOUNT,
            },
        ),
        master_signed(
            &master,
            "add_admin_secp256k1_master_key",
            AddAdminSecp256k1MasterKey {
                account_id: ACCOUNT,
                master_key: added_key,
                proof,
            },
        ),
        master_signed(
            &master,
            "disable_admin_secp256k1_master_key",
            DisableAdminSecp256k1MasterKey {
                account_id: ACCOUNT,
                master_key: added_key,
            },
        ),
        master_signed(&master, "add_admin_passkey_master_key", add_passkey),
        master_signed(
            &master,
            "disable_admin_passkey_master_key",
            DisableAdminPasskeyMasterKey {
                account_id: ACCOUNT,
                master_key: added_passkey_key,
            },
        ),
        master_signed(
            &master,
            "add_scoped_secp256k1_master_key",
            AddScopedSecp256k1MasterKey {
                account_id: ACCOUNT,
                subaccount_index: SUBACCOUNT,
                master_key: added_key,
                _pad: Pad::ZERO,
                proof,
            },
        ),
        master_signed(
            &master,
            "revoke_scoped_secp256k1_master_key",
            RevokeScopedSecp256k1MasterKey {
                account_id: ACCOUNT,
                subaccount_index: SUBACCOUNT,
                master_key: added_key,
                _pad: Pad::ZERO,
            },
        ),
    ];

    WireVectors {
        domain_separator: DOMAIN_SEPARATOR,
        request_id: RAW_REQUEST_ID,
        session_secret: session.to_bytes(),
        session_public_key: session.public_key(),
        master_secret: master.to_bytes(),
        master_public_key: master.public_key(),
        added_master_secret: added.to_bytes(),
        added_master_public_key: added.public_key(),
        added_passkey_secret,
        added_passkey_public_key,
        rp_id: RP_ID.to_string(),
        session_signed,
        master_signed,
    }
}

/// `body` with a WebAuthn proof, by `passkey`, that the passkey it adds is held.
fn proven(
    mut body: AddAdminPasskeyMasterKey,
    passkey: &p256::ecdsa::SigningKey,
) -> AddAdminPasskeyMasterKey {
    let (authenticator_data, client_data_json, signature) =
        build_test_assertion(passkey, RP_ID, &body.possession(REQUEST_ID).to_bytes());
    let proof = &mut body.proof;
    proof.signature = signature.try_into().expect("a P-256 signature is 64 bytes");
    proof.authenticator_data[..authenticator_data.len()].copy_from_slice(&authenticator_data);
    proof.authenticator_data_len = authenticator_data.len() as u8;
    proof.client_data_json[..client_data_json.len()].copy_from_slice(&client_data_json);
    proof.client_data_json_len = (client_data_json.len() as u16).to_le_bytes();
    body
}

fn session_signed<T: RequestBody>(session: &SessionKey, name: &str, body: T) -> SessionSigned {
    let payload: Payload<T> = Payload::new(REQUEST_ID, body, SignatureType::Ed25519);
    let signature = session.sign(&payload.encode());
    let auth = Ed25519Auth {
        public_key: session.public_key(),
        signature,
    };
    SessionSigned {
        name: name.to_string(),
        request_type: T::REQUEST_TYPE as u16,
        payload: payload.encode(),
        signature,
        frame: SignedPayload { payload, auth }.encode(),
    }
}

fn master_signed<T>(master: &MasterKey, name: &str, body: T) -> MasterSigned
where
    T: RequestBody,
    Request<T>: Eip712Struct,
{
    let payload: Payload<T> = Payload::new(REQUEST_ID, body, SignatureType::Secp256k1);
    let struct_hash = payload.request.struct_hash();
    let auth = master
        .sign_request(REQUEST_ID, &body)
        .expect("signing succeeds");
    MasterSigned {
        name: name.to_string(),
        request_type: T::REQUEST_TYPE as u16,
        payload: payload.encode(),
        struct_hash,
        digest: signing_digest(&DOMAIN_SEPARATOR, &struct_hash),
        signature: auth.signature,
        frame: SignedPayload { payload, auth }.encode(),
    }
}
