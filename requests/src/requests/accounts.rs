use primitives::{
    common::{KeyRole, MarginType},
    id::{AccountId, PortfolioId, RequestId, SubaccountIndex},
    invariant::{Invariant, Pad, Wire},
    margin::Leverage,
    market::PerpMarket,
    time::SessionExpiryMillis,
};
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::master_key::{
    MasterKeyPossession, MasterPublicKey, PasskeyMasterKey, PasskeyPossessionProof,
    PossessionProof, Secp256k1MasterKey, Secp256k1PossessionProof,
};
use crate::responses::{
    AccountCreationAck, AdminKeyDisableAck, KeyAdditionAck, PortfolioCreationAck,
    ScopedKeyRevocationAck, SessionCreationAck, SessionRevocationAck, SubaccountCreationAck,
};

use super::framing::{
    ClientRequest, MAX_CLIENT_REQUEST_BODY_SIZE, Payload, Request, RequestBody, RequestType,
    impl_request_body,
};

/// A request adding a master key to an account: carries the key being added and that key's
/// proof that it is held.
pub trait AddKeyRequest: ClientRequest {
    type Proof: PossessionProof;

    fn public_key(&self) -> MasterPublicKey;

    fn proof(&self) -> &Self::Proof;

    /// What the added key signs to prove it is held.
    #[inline]
    fn possession(&self, request_id: RequestId) -> MasterKeyPossession {
        MasterKeyPossession {
            request_id,
            account_id: self.account_id(),
            public_key: self.public_key(),
        }
    }

    /// Checks the added key's proof that it is held.
    #[inline]
    #[cfg(feature = "crypto")]
    fn verify_possession(
        &self,
        request_id: RequestId,
        rp_id_hash: &crate::master_key::RpIdHash,
    ) -> Result<(), String> {
        self.proof()
            .verify(&self.possession(request_id), rp_id_hash)
    }
}

impl<T: AddKeyRequest> Request<T> {
    /// Checks the added key's proof that it is held, under this request's id.
    #[inline]
    #[cfg(feature = "crypto")]
    pub fn verify_possession(
        &self,
        rp_id_hash: &crate::master_key::RpIdHash,
    ) -> Result<(), String> {
        self.body.verify_possession(self.request_id, rp_id_hash)
    }
}

/// Request body for creating a portfolio.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, KnownLayout, Immutable, TryFromBytes, IntoBytes)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreatePortfolio {
    /// Account the portfolio is created under.
    pub account_id: AccountId,
    /// Subaccount the portfolio is created in.
    pub subaccount_index: SubaccountIndex,
    /// Reserved for future margin modes; send `1`. Positions are isolated by splitting them
    /// across portfolios, not by a per-portfolio mode.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub margin_type: MarginType,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<3>,
}
impl_request_body!(CreatePortfolio, PortfolioCreationAck);
impl ClientRequest for CreatePortfolio {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Request body for creating a subaccount.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, KnownLayout, Immutable, TryFromBytes, IntoBytes)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateSubaccount {
    /// Account the subaccount is created under.
    pub account_id: AccountId,
}

impl_request_body!(CreateSubaccount, SubaccountCreationAck);

impl ClientRequest for CreateSubaccount {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Create-or-login request for a secp256k1 master key, which also registers a session key.
///
/// The signing master key decides what happens. A key that already belongs to an account logs
/// in, and the session key in the request is registered. A new key waits for its first deposit
/// (`awaiting_deposit`), which creates the account and registers the session.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateSecp256k1Account {
    /// The new session's Ed25519 public key (32 bytes); base64-encoded in the JSON request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub public_key: [u8; 32], // Ed25519 session key
    /// Session expiry (64-bit unsigned): a Unix-epoch timestamp in milliseconds, or all bits set
    /// for a session that never expires. For a new key, the deposit that creates the account
    /// registers the session, unless the session has already expired.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub valid_until: SessionExpiryMillis,
    /// Role asked for the session (0 = FullAccess, 1 = TradingOnly). The session gets the
    /// narrower of this and the signing master key's role.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub role: KeyRole,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<7>,
}
impl CreateSecp256k1Account {
    /// `public_key` is the bundled session's Ed25519 key, `valid_until` its expiry and `role`
    /// the most it may do.
    #[inline]
    pub fn new(public_key: [u8; 32], valid_until: SessionExpiryMillis, role: KeyRole) -> Self {
        Self {
            public_key,
            valid_until,
            role,
            _pad: Pad::ZERO,
        }
    }
}

impl RequestBody for CreateSecp256k1Account {
    const REQUEST_TYPE: RequestType = RequestType::CreateSecp256k1Account;
    type Ack = AccountCreationAck;
}

/// Payload for adding a master key.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AddAdminSecp256k1MasterKey {
    /// Account the master key is added to.
    pub account_id: AccountId,
    /// The secp256k1 master key to add.
    pub master_key: Secp256k1MasterKey,
    /// A proof of possession; a signature by the new key over the request id, account, and key.
    pub proof: Secp256k1PossessionProof,
}
impl_request_body!(AddAdminSecp256k1MasterKey, KeyAdditionAck);
impl AddKeyRequest for AddAdminSecp256k1MasterKey {
    type Proof = Secp256k1PossessionProof;

    #[inline(always)]
    fn public_key(&self) -> MasterPublicKey {
        MasterPublicKey(self.master_key.public_key)
    }

    #[inline(always)]
    fn proof(&self) -> &Secp256k1PossessionProof {
        &self.proof
    }
}
impl ClientRequest for AddAdminSecp256k1MasterKey {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Payload for disabling an admin master key.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DisableAdminSecp256k1MasterKey {
    /// Account the master key is disabled on.
    pub account_id: AccountId,
    /// The secp256k1 master key to disable.
    pub master_key: Secp256k1MasterKey,
}
impl_request_body!(DisableAdminSecp256k1MasterKey, AdminKeyDisableAck);
impl ClientRequest for DisableAdminSecp256k1MasterKey {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Create-or-login request for a passkey master key, which also registers a session key. It
/// behaves like the Secp256k1 account creation request: a key that already belongs to an account
/// logs in, and the session key in the request is registered. A new key waits for its first
/// deposit (`awaiting_deposit`), which creates the account and registers the session.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreatePasskeyAccount {
    /// The new session's Ed25519 public key (32 bytes); base64-encoded in the JSON request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub public_key: [u8; 32], // Ed25519 session key
    /// Session expiry (64-bit unsigned): a Unix-epoch timestamp in milliseconds, or all bits set
    /// for a session that never expires. For a new key, the deposit that creates the account
    /// registers the session, unless the session has already expired.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub valid_until: SessionExpiryMillis,
    /// Role asked for the session (0 = FullAccess, 1 = TradingOnly). The session gets the
    /// narrower of this and the signing master key's role.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub role: KeyRole,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<7>,
}
impl CreatePasskeyAccount {
    /// `public_key` is the bundled session's Ed25519 key, `valid_until` its expiry and `role`
    /// the most it may do.
    #[inline]
    pub fn new(public_key: [u8; 32], valid_until: SessionExpiryMillis, role: KeyRole) -> Self {
        Self {
            public_key,
            valid_until,
            role,
            _pad: Pad::ZERO,
        }
    }
}

impl RequestBody for CreatePasskeyAccount {
    const REQUEST_TYPE: RequestType = RequestType::CreatePasskeyAccount;
    type Ack = AccountCreationAck;
}

/// Payload for adding a passkey master key.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AddAdminPasskeyMasterKey {
    /// Account the master key is added to.
    pub account_id: AccountId,
    /// The passkey master key to add.
    pub master_key: PasskeyMasterKey,
    /// A proof of possession; an assertion by the new key over the request id, account, and key.
    pub proof: PasskeyPossessionProof,
}
impl_request_body!(AddAdminPasskeyMasterKey, KeyAdditionAck);
impl AddKeyRequest for AddAdminPasskeyMasterKey {
    type Proof = PasskeyPossessionProof;

    #[inline(always)]
    fn public_key(&self) -> MasterPublicKey {
        MasterPublicKey(self.master_key.public_key)
    }

    #[inline(always)]
    fn proof(&self) -> &PasskeyPossessionProof {
        &self.proof
    }
}
impl ClientRequest for AddAdminPasskeyMasterKey {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Payload for disabling a passkey admin master key.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DisableAdminPasskeyMasterKey {
    /// Account the master key is disabled on.
    pub account_id: AccountId,
    /// The passkey master key to disable.
    pub master_key: PasskeyMasterKey,
}
impl_request_body!(DisableAdminPasskeyMasterKey, AdminKeyDisableAck);
impl ClientRequest for DisableAdminPasskeyMasterKey {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Payload for creating a session under any master key registered on the account.
///
/// The signing master key can be an admin key or a scoped key. `scope` optionally pins the
/// session to one subaccount.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable, Invariant)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateSession {
    /// Account the session is created under.
    pub account_id: AccountId,
    /// Session expiry (64-bit unsigned): a Unix-epoch timestamp in milliseconds, or all bits set
    /// for a session that never expires.
    #[cfg_attr(feature = "openapi", schema(value_type = u64))]
    pub valid_until: SessionExpiryMillis,
    /// The new session's Ed25519 public key (32 bytes); base64-encoded in the JSON request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub public_key: [u8; 32],
    /// Subaccount the session is pinned to; all bits set means unpinned.
    pub scope: SubaccountIndex,
    /// Role asked for the session (0 = FullAccess, 1 = TradingOnly). The session gets the
    /// narrower of this and the signing master key's role.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub role: KeyRole,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<3>,
}

impl CreateSession {
    /// `scope` pins the session to one subaccount; `None` leaves it unpinned (root). `role` is
    /// the most the session may do.
    #[inline]
    pub fn new(
        account_id: AccountId,
        valid_until: SessionExpiryMillis,
        public_key: [u8; 32],
        scope: Option<SubaccountIndex>,
        role: KeyRole,
    ) -> Self {
        Self {
            account_id,
            valid_until,
            public_key,
            scope: scope.unwrap_or(SubaccountIndex::MAX),
            role,
            _pad: Pad::ZERO,
        }
    }

    /// Returns the parsed scope: `None` if root, `Some(idx)` if pinned to a specific
    /// subaccount.
    #[inline]
    pub fn parsed_scope(&self) -> Option<SubaccountIndex> {
        if self.scope == SubaccountIndex::MAX {
            None
        } else {
            Some(self.scope)
        }
    }
}

impl RequestBody for CreateSession {
    const REQUEST_TYPE: RequestType = RequestType::CreateSession;
    type Ack = SessionCreationAck;
}

impl ClientRequest for CreateSession {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

// Payload for revoking a session
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RevokeSession {
    /// Account the session belongs to.
    pub account_id: AccountId,
    /// Ed25519 public key (32 bytes) of the session to revoke; base64-encoded in the JSON
    /// request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub public_key: [u8; 32],
}
impl_request_body!(RevokeSession, SessionRevocationAck);

impl ClientRequest for RevokeSession {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

// Read-only request to list an account's session keys.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListSessions {
    /// Account whose sessions are listed.
    pub account_id: AccountId,
}
impl_request_body!(ListSessions);

impl ClientRequest for ListSessions {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Sets a portfolio's leverage cap for a single market. The leverage used for initial margin is
/// the lower of the cap you set and the market's maximum for your position size.
#[repr(C)]
#[derive(Copy, Clone, Debug, Invariant, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpdateLeverage {
    /// The portfolio whose leverage is being set.
    pub portfolio_id: PortfolioId,
    /// The requested leverage multiple; 32-bit unsigned, non-zero. A value above
    /// the market's maximum leverage is clamped to that maximum.
    #[cfg_attr(feature = "openapi", schema(value_type = u32))]
    pub leverage: Leverage,
    /// The id of the perp market.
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
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<2>,
}
impl_request_body!(UpdateLeverage, own_invariant);
impl ClientRequest for UpdateLeverage {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.portfolio_id.account_id()
    }
}

// ---------------------------------------------------------------------------
// Subaccount Master Key Management
// ---------------------------------------------------------------------------

/// Payload for adding a secp256k1 master key to a specific subaccount.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AddScopedSecp256k1MasterKey {
    /// Account the master key is added to.
    pub account_id: AccountId,
    /// Subaccount the master key is scoped to.
    pub subaccount_index: SubaccountIndex,
    /// The secp256k1 master key to add.
    pub master_key: Secp256k1MasterKey,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<4>,
    /// A proof of possession; a signature by the new key over the request id, account, and key.
    pub proof: Secp256k1PossessionProof,
}
impl_request_body!(AddScopedSecp256k1MasterKey, KeyAdditionAck);
impl AddKeyRequest for AddScopedSecp256k1MasterKey {
    type Proof = Secp256k1PossessionProof;

    #[inline(always)]
    fn public_key(&self) -> MasterPublicKey {
        MasterPublicKey(self.master_key.public_key)
    }

    #[inline(always)]
    fn proof(&self) -> &Secp256k1PossessionProof {
        &self.proof
    }
}
impl ClientRequest for AddScopedSecp256k1MasterKey {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Payload for revoking a secp256k1 scoped key's access to a specific subaccount. When the key
/// has no access left, it is disabled.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RevokeScopedSecp256k1MasterKey {
    /// Account the scoped key belongs to.
    pub account_id: AccountId,
    /// Subaccount the master key is scoped to.
    pub subaccount_index: SubaccountIndex,
    /// The secp256k1 master key whose access to the subaccount is revoked.
    pub master_key: Secp256k1MasterKey,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<4>,
}
impl_request_body!(RevokeScopedSecp256k1MasterKey, ScopedKeyRevocationAck);
impl ClientRequest for RevokeScopedSecp256k1MasterKey {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Payload for adding a passkey master key to a specific subaccount.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AddScopedPasskeyMasterKey {
    /// Account the master key is added to.
    pub account_id: AccountId,
    /// Subaccount the master key is scoped to.
    pub subaccount_index: SubaccountIndex,
    /// The passkey master key to add.
    pub master_key: PasskeyMasterKey,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<4>,
    /// A proof of possession; an assertion by the new passkey over the request id, account, and
    /// key.
    pub proof: PasskeyPossessionProof,
}
impl_request_body!(AddScopedPasskeyMasterKey, KeyAdditionAck);
impl AddKeyRequest for AddScopedPasskeyMasterKey {
    type Proof = PasskeyPossessionProof;

    #[inline(always)]
    fn public_key(&self) -> MasterPublicKey {
        MasterPublicKey(self.master_key.public_key)
    }

    #[inline(always)]
    fn proof(&self) -> &PasskeyPossessionProof {
        &self.proof
    }
}
impl ClientRequest for AddScopedPasskeyMasterKey {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

/// Payload for revoking a passkey scoped key's access to a specific subaccount. When the key
/// has no access left, it is disabled.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RevokeScopedPasskeyMasterKey {
    /// Account the scoped key belongs to.
    pub account_id: AccountId,
    /// Subaccount the master key is scoped to.
    pub subaccount_index: SubaccountIndex,
    /// The passkey master key whose access to the subaccount is revoked.
    pub master_key: PasskeyMasterKey,
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<4>,
}
impl_request_body!(RevokeScopedPasskeyMasterKey, ScopedKeyRevocationAck);
impl ClientRequest for RevokeScopedPasskeyMasterKey {
    #[inline(always)]
    fn account_id(&self) -> AccountId {
        self.account_id
    }
}

const _: () = assert!(size_of::<Request<CreatePortfolio>>() == 32);
const _: () = assert!(size_of::<Request<CreateSubaccount>>() == 24);
const _: () = assert!(size_of::<Request<CreateSession>>() == 72);
const _: () = assert!(size_of::<Request<RevokeSession>>() == 56);
const _: () = assert!(size_of::<Request<ListSessions>>() == 24);
const _: () = assert!(size_of::<Request<CreateSecp256k1Account>>() == 64);
const _: () = assert!(size_of::<Request<AddAdminSecp256k1MasterKey>>() == 128);
const _: () = assert!(size_of::<Request<DisableAdminSecp256k1MasterKey>>() == 64);
const _: () = assert!(size_of::<Request<CreatePasskeyAccount>>() == 64);
const _: () = assert!(size_of::<Request<AddAdminPasskeyMasterKey>>() == 456);
const _: () = assert!(size_of::<Request<DisableAdminPasskeyMasterKey>>() == 64);
const _: () = assert!(size_of::<Request<AddScopedSecp256k1MasterKey>>() == 136);
const _: () = assert!(size_of::<Request<RevokeScopedSecp256k1MasterKey>>() == 72);
const _: () = assert!(size_of::<Request<AddScopedPasskeyMasterKey>>() == 464);
const _: () = assert!(size_of::<Request<RevokeScopedPasskeyMasterKey>>() == 72);

const _: () = assert!(size_of::<Request<CreatePortfolio>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<CreateSubaccount>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<CreateSession>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<RevokeSession>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () = assert!(size_of::<Request<ListSessions>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<AddAdminSecp256k1MasterKey>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<DisableAdminSecp256k1MasterKey>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<AddAdminPasskeyMasterKey>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<DisableAdminPasskeyMasterKey>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<AddScopedSecp256k1MasterKey>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<RevokeScopedSecp256k1MasterKey>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<AddScopedPasskeyMasterKey>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);
const _: () =
    assert!(size_of::<Request<RevokeScopedPasskeyMasterKey>>() <= MAX_CLIENT_REQUEST_BODY_SIZE);

const _: () = assert!(align_of::<Payload<CreatePortfolio>>() <= 8);
const _: () = assert!(align_of::<Payload<CreateSubaccount>>() <= 8);
const _: () = assert!(align_of::<Payload<CreateSession>>() <= 8);
const _: () = assert!(align_of::<Payload<RevokeSession>>() <= 8);
const _: () = assert!(align_of::<Payload<ListSessions>>() <= 8);
const _: () = assert!(align_of::<Payload<CreateSecp256k1Account>>() <= 8);
const _: () = assert!(align_of::<Payload<AddAdminSecp256k1MasterKey>>() <= 8);
const _: () = assert!(align_of::<Payload<DisableAdminSecp256k1MasterKey>>() <= 8);
const _: () = assert!(align_of::<Payload<CreatePasskeyAccount>>() <= 8);
const _: () = assert!(align_of::<Payload<AddAdminPasskeyMasterKey>>() <= 8);
const _: () = assert!(align_of::<Payload<DisableAdminPasskeyMasterKey>>() <= 8);
const _: () = assert!(align_of::<Payload<AddScopedSecp256k1MasterKey>>() <= 8);
const _: () = assert!(align_of::<Payload<RevokeScopedSecp256k1MasterKey>>() <= 8);
const _: () = assert!(align_of::<Payload<AddScopedPasskeyMasterKey>>() <= 8);
const _: () = assert!(align_of::<Payload<RevokeScopedPasskeyMasterKey>>() <= 8);

#[cfg(test)]
mod tests {
    use super::*;

    /// An unrepresentable finite session expiry fails the body's invariant check at decode
    /// time, so no boundary ever converts it into the engine's flag.
    #[test]
    fn extract_request_rejects_an_unrepresentable_session_expiry() {
        use std::mem::offset_of;

        use super::super::framing::{HEADER_SIZE, SignatureType};
        use primitives::time::TimeStampMillis;

        let body = CreateSession::new(
            AccountId::new(1),
            SessionExpiryMillis::gtt(TimeStampMillis::from_millis(1_700_000_000_000)),
            [0x11; 32],
            None,
            KeyRole::FullAccess,
        );
        let payload = Payload::<_>::new(RequestId::from_int(7), body, SignatureType::Ed25519);
        let bytes = payload.encode();
        assert!(Payload::<CreateSession>::extract_request(&bytes).is_ok());

        let at = HEADER_SIZE + size_of::<RequestId>() + offset_of!(CreateSession, valid_until);
        let mut tampered = bytes.clone();
        tampered[at..at + 8].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        assert!(matches!(
            Payload::<CreateSession>::extract_request(&tampered),
            Err("Invalid request field values"),
        ));

        let mut gtc = bytes;
        gtc[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            Payload::<CreateSession>::extract_request(&gtc)
                .unwrap()
                .body
                .valid_until,
            SessionExpiryMillis::GTC
        );
    }
}
