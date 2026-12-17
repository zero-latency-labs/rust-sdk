use crate::forced::{ForcedHeader, ForcedPayload, ForcedRequestType};
use crate::master_key::{MasterKeyPossession, PasskeyMasterKey, Secp256k1MasterKey};
use crate::requests::{
    AddAdminPasskeyMasterKey, AddAdminSecp256k1MasterKey, AddScopedSecp256k1MasterKey, CancelOrder,
    CreateSecp256k1Account, CreateSession, DisableAdminPasskeyMasterKey,
    DisableAdminSecp256k1MasterKey, ListSessions, PlaceLimitOrder, Request,
    RevokeScopedSecp256k1MasterKey, RevokeSession, WithdrawCash,
};
use primitives::ethereum::EthereumAddress;
use primitives::id::{AccountId, RequestId, SubaccountIndex};
use zerocopy::IntoBytes;

use super::{Digest, Keccak256};

/// The EIP-712 Domain Separator.
///
/// Compliant with EIP-712:
/// `keccak256("EIP712Domain(string name,string version,uint256 chainId)")`
/// name: "ZeroLatency"
/// version: "1"
/// chainId: 1
pub const DOMAIN_SEPARATOR: [u8; 32] = [
    // This precomputed hash corresponds to:
    // Domain: { name: "ZeroLatency", version: "1", chainId: 1 }
    //
    // TypeHash: keccak256("EIP712Domain(string name,string version,uint256 chainId)")
    // = c2f8787176b8ac6bf7215b4adcc1e069bf4ab82d9ab1df05a57a91d425935b6e
    //
    // NameHash: keccak256("ZeroLatency")
    // = 03b7dbfe63af5a0262ac6f9507f459a8b5e920f593c5b1bf4051fe7dac493cf4
    //
    // VersionHash: keccak256("1")
    // = c89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6
    //
    // ChainId: 1
    //
    // Result: keccak256(typeHash || nameHash || versionHash || uint256(1))
    0xeb, 0xfb, 0xee, 0x19, 0x7b, 0x5a, 0x92, 0x25, 0x10, 0x49, 0x61, 0x24, 0x40, 0xc9, 0x66, 0xaa,
    0x5c, 0xed, 0x18, 0x4d, 0xcb, 0x34, 0x23, 0x92, 0x13, 0x92, 0xad, 0x35, 0xd9, 0x76, 0x5e, 0xbe,
];

/// The EIP-712 domain separator for forced requests.
///
/// Unlike [`DOMAIN_SEPARATOR`], the domain includes the settlement contract as
/// `verifyingContract`, so a forced signature is bound to one settlement contract address and
/// cannot be replayed against a contract at another address holding the same account state.
pub fn forced_domain_separator(verifying_contract: EthereumAddress) -> [u8; 32] {
    let type_hash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let mut chain_id = [0u8; 32];
    chain_id[31] = 1;
    let mut contract = [0u8; 32];
    contract[12..].copy_from_slice(verifying_contract.as_bytes());

    let mut hasher = Keccak256::new();
    hasher.update(type_hash);
    hasher.update(keccak256(b"ZeroLatency"));
    hasher.update(keccak256(b"1"));
    hasher.update(chain_id);
    hasher.update(contract);
    hasher.finalize().into()
}

/// The digest an EIP-712 signature signs: `keccak256(0x19 0x01 || domainSeparator || structHash)`.
pub fn signing_digest(domain_separator: &[u8; 32], struct_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19\x01");
    hasher.update(domain_separator);
    hasher.update(struct_hash);
    hasher.finalize().into()
}

/// Precomputed EIP-712 Type Hashes.
///
/// These hashes correspond to the `keccak256` of the type string for each request.
/// They are computed once at runtime to avoid recomputing them for every request.
struct TypeHashes {
    /// Type hash for `CreateSecp256k1Account` request.
    create_secp256k1_account: [u8; 32],
    /// Type hash for `AddAdminSecp256k1MasterKey` request.
    add_admin_secp256k1_master_key: [u8; 32],
    /// Type hash for `DisableAdminSecp256k1MasterKey` request.
    disable_admin_secp256k1_master_key: [u8; 32],
    /// Type hash for `AddAdminPasskeyMasterKey` request.
    add_admin_passkey_master_key: [u8; 32],
    /// Type hash for `DisableAdminPasskeyMasterKey` request.
    disable_admin_passkey_master_key: [u8; 32],
    /// Type hash for `AddScopedSecp256k1MasterKey` request.
    add_scoped_secp256k1_master_key: [u8; 32],
    /// Type hash for `RevokeScopedSecp256k1MasterKey` request.
    revoke_scoped_secp256k1_master_key: [u8; 32],
    /// Type hash for the message a key being added signs to prove it is held.
    master_key_possession: [u8; 32],
    /// Type hash for `CreateSession` request.
    create_session: [u8; 32],
    /// Type hash for `RevokeSession` request.
    revoke_session: [u8; 32],
    /// Type hash for `ListSessions` request.
    list_sessions: [u8; 32],
    /// Type hash for the forced `WithdrawCash` request.
    forced_withdraw_cash: [u8; 32],
    /// Type hash for the forced `CancelOrder` request.
    forced_cancel_order: [u8; 32],
    /// Type hash for the forced `PlaceLimitOrder` request.
    forced_place_limit_order: [u8; 32],
    /// Type hash for the forced `RevokeSession` request.
    forced_revoke_session: [u8; 32],
}

fn type_hashes() -> &'static TypeHashes {
    static HASHES: std::sync::OnceLock<TypeHashes> = std::sync::OnceLock::new();
    HASHES.get_or_init(|| TypeHashes {
        create_secp256k1_account: keccak256(b"CreateSecp256k1Account(bytes16 requestId,bytes32 sessionPublicKey,uint64 validUntilMillis,uint8 role)"),
        add_admin_secp256k1_master_key: keccak256(b"AddAdminSecp256k1MasterKey(bytes16 requestId,uint64 accountId,bytes publicKey,uint8 role,bytes proof)"),
        disable_admin_secp256k1_master_key: keccak256(b"DisableAdminSecp256k1MasterKey(bytes16 requestId,uint64 accountId,bytes publicKey,uint8 role)"),
        add_admin_passkey_master_key: keccak256(b"AddAdminPasskeyMasterKey(bytes16 requestId,uint64 accountId,bytes publicKey,uint8 role,bytes proof)"),
        disable_admin_passkey_master_key: keccak256(b"DisableAdminPasskeyMasterKey(bytes16 requestId,uint64 accountId,bytes publicKey,uint8 role)"),
        add_scoped_secp256k1_master_key: keccak256(b"AddScopedSecp256k1MasterKey(bytes16 requestId,uint64 accountId,uint32 subaccountIndex,bytes publicKey,uint8 role,bytes proof)"),
        revoke_scoped_secp256k1_master_key: keccak256(b"RevokeScopedSecp256k1MasterKey(bytes16 requestId,uint64 accountId,uint32 subaccountIndex,bytes publicKey,uint8 role)"),
        master_key_possession: keccak256(b"MasterKeyPossession(bytes16 requestId,uint64 accountId,bytes publicKey)"),
        create_session: keccak256(b"CreateSession(bytes16 requestId,uint64 accountId,uint32 scope,bytes32 sessionPublicKey,uint64 validUntilMillis,uint8 role)"),
        revoke_session: keccak256(b"RevokeSession(bytes16 requestId,uint64 accountId,bytes32 sessionPublicKey)"),
        list_sessions: keccak256(b"ListSessions(bytes16 requestId,uint64 accountId)"),
        forced_withdraw_cash: keccak256(b"ForcedWithdrawCash(bytes16 requestId,uint64 accountId,uint32 subaccountIndex,uint32 portfolioIndex,int64 size,address recipient)"),
        // Field names are part of the type hash, `forced_order_struct_hashes_are_pinned` fails if any forced-order string changes.
        forced_cancel_order: keccak256(b"ForcedCancelOrder(bytes16 requestId,uint64 accountId,uint32 subaccountIndex,uint32 portfolioIndex,bytes16 targetRequestId,uint16 market)"),
        forced_place_limit_order: keccak256(b"ForcedPlaceLimitOrder(bytes16 requestId,uint64 accountId,uint32 subaccountIndex,uint32 portfolioIndex,uint64 price,int64 quantity,uint8 tif,uint32 time,bool postOnly,bool reduceOnly,uint8 stp,uint16 market)"),
        forced_revoke_session: keccak256(b"ForcedRevokeSession(bytes16 requestId,uint64 accountId,bytes32 sessionPublicKey)"),
    })
}

/// Trait for types that can be hashed according to EIP-712.
pub trait Eip712Struct {
    /// Returns the EIP-712 `structHash`.
    ///
    /// `structHash = keccak256(typeHash || encodeData(self))`
    fn struct_hash(&self) -> [u8; 32];
}

/// Computes the EIP-712 struct hash for a request payload based on its type.
#[inline]
pub fn compute_struct_hash(
    request_type: crate::requests::RequestType,
    payload: &[u8],
) -> Result<[u8; 32], anyhow::Error> {
    use crate::requests::{
        AddAdminPasskeyMasterKey, AddAdminSecp256k1MasterKey, AddScopedSecp256k1MasterKey,
        CreateSecp256k1Account, CreateSession, DisableAdminPasskeyMasterKey,
        DisableAdminSecp256k1MasterKey, ListSessions, Payload, RequestType,
        RevokeScopedSecp256k1MasterKey, RevokeSession,
    };

    match request_type {
        RequestType::CreateSecp256k1Account => {
            let req = Payload::<CreateSecp256k1Account>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode CreateSecp256k1Account: {}", e))?;
            Ok(req.request.struct_hash())
        }
        RequestType::AddAdminSecp256k1MasterKey => {
            let req = Payload::<AddAdminSecp256k1MasterKey>::decode(payload).map_err(|e| {
                anyhow::anyhow!("Failed to decode AddAdminSecp256k1MasterKey: {}", e)
            })?;
            Ok(req.request.struct_hash())
        }
        RequestType::DisableAdminSecp256k1MasterKey => {
            let req = Payload::<DisableAdminSecp256k1MasterKey>::decode(payload).map_err(|e| {
                anyhow::anyhow!("Failed to decode DisableAdminSecp256k1MasterKey: {}", e)
            })?;
            Ok(req.request.struct_hash())
        }
        RequestType::AddAdminPasskeyMasterKey => {
            let req = Payload::<AddAdminPasskeyMasterKey>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode AddAdminPasskeyMasterKey: {}", e))?;
            Ok(req.request.struct_hash())
        }
        RequestType::DisableAdminPasskeyMasterKey => {
            let req = Payload::<DisableAdminPasskeyMasterKey>::decode(payload).map_err(|e| {
                anyhow::anyhow!("Failed to decode DisableAdminPasskeyMasterKey: {}", e)
            })?;
            Ok(req.request.struct_hash())
        }
        RequestType::AddScopedSecp256k1MasterKey => {
            let req = Payload::<AddScopedSecp256k1MasterKey>::decode(payload).map_err(|e| {
                anyhow::anyhow!("Failed to decode AddScopedSecp256k1MasterKey: {}", e)
            })?;
            Ok(req.request.struct_hash())
        }
        RequestType::RevokeScopedSecp256k1MasterKey => {
            let req = Payload::<RevokeScopedSecp256k1MasterKey>::decode(payload).map_err(|e| {
                anyhow::anyhow!("Failed to decode RevokeScopedSecp256k1MasterKey: {}", e)
            })?;
            Ok(req.request.struct_hash())
        }
        RequestType::CreateSession => {
            let req = Payload::<CreateSession>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode CreateSession: {}", e))?;
            Ok(req.request.struct_hash())
        }
        RequestType::RevokeSession => {
            let req = Payload::<RevokeSession>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode RevokeSession: {}", e))?;
            Ok(req.request.struct_hash())
        }
        RequestType::ListSessions => {
            let req = Payload::<ListSessions>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode ListSessions: {}", e))?;
            Ok(req.request.struct_hash())
        }
        _ => anyhow::bail!(
            "Unsupported request type for EIP-712 signing: {:?}",
            request_type
        ),
    }
}

impl Eip712Struct for Request<CreateSecp256k1Account> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        hasher.update(type_hashes().create_secp256k1_account);

        // requestId (bytes16) -> padded to 32 bytes
        let pad16 = [0u8; 16];
        hasher.update(self.request_id.as_bytes());
        hasher.update(pad16);

        // sessionPublicKey (bytes32) - already 32 bytes
        hasher.update(self.body.public_key);

        // validUntilMillis (uint64) - padded to 32 bytes (uint256), big-endian per ABI encoding
        let pad24 = [0u8; 24];
        hasher.update(pad24);
        hasher.update(self.body.valid_until.to_be_bytes());

        // role (uint8) -> padded to 32 bytes (uint256). This is the bundled session's role; the
        // master key's is not signed, an account's first key is always FullAccess.
        let mut role = [0u8; 32];
        role[31] = self.body.role as u8;
        hasher.update(role);

        hasher.finalize().into()
    }
}

impl Eip712Struct for Request<AddAdminSecp256k1MasterKey> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        hash_master_key_request(
            &type_hashes().add_admin_secp256k1_master_key,
            self.request_id,
            self.body.account_id,
            &self.body.master_key,
            Some(self.body.proof.as_bytes()),
        )
    }
}

impl Eip712Struct for Request<DisableAdminSecp256k1MasterKey> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        hash_master_key_request(
            &type_hashes().disable_admin_secp256k1_master_key,
            self.request_id,
            self.body.account_id,
            &self.body.master_key,
            None,
        )
    }
}

impl Eip712Struct for Request<AddAdminPasskeyMasterKey> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        hash_master_key_request(
            &type_hashes().add_admin_passkey_master_key,
            self.request_id,
            self.body.account_id,
            &self.body.master_key,
            Some(self.body.proof.as_bytes()),
        )
    }
}

impl Eip712Struct for Request<DisableAdminPasskeyMasterKey> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        hash_master_key_request(
            &type_hashes().disable_admin_passkey_master_key,
            self.request_id,
            self.body.account_id,
            &self.body.master_key,
            None,
        )
    }
}

impl Eip712Struct for Request<AddScopedSecp256k1MasterKey> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        hash_scoped_master_key_request(
            &type_hashes().add_scoped_secp256k1_master_key,
            self.request_id,
            self.body.account_id,
            self.body.subaccount_index,
            &self.body.master_key,
            Some(self.body.proof.as_bytes()),
        )
    }
}

impl Eip712Struct for Request<RevokeScopedSecp256k1MasterKey> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        hash_scoped_master_key_request(
            &type_hashes().revoke_scoped_secp256k1_master_key,
            self.request_id,
            self.body.account_id,
            self.body.subaccount_index,
            &self.body.master_key,
            None,
        )
    }
}

impl Eip712Struct for MasterKeyPossession {
    // Fields: `bytes16 requestId, uint64 accountId, bytes publicKey`.
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        hasher.update(type_hashes().master_key_possession);

        let pad16 = [0u8; 16];
        hasher.update(self.request_id.as_bytes());
        hasher.update(pad16);

        let pad24 = [0u8; 24];
        hasher.update(pad24);
        hasher.update(self.account_id.to_be_bytes());

        hasher.update(keccak256(&self.public_key.0));

        hasher.finalize().into()
    }
}

impl Eip712Struct for Request<CreateSession> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        hasher.update(type_hashes().create_session);

        // requestId (bytes16) -> padded to 32 bytes
        let pad16 = [0u8; 16];
        hasher.update(self.request_id.as_bytes());
        hasher.update(pad16);

        // accountId (uint64) -> padded to 32 bytes (uint256)
        let pad24 = [0u8; 24];
        hasher.update(pad24);
        hasher.update(self.body.account_id.to_be_bytes());

        // scope (uint32) -> padded to 32 bytes (uint256). `SubaccountIndex::MAX` (u32::MAX) is the
        // wire-level "no pin" sentinel; it's hashed as-is so the signed bytes match the request.
        let pad28 = [0u8; 28];
        hasher.update(pad28);
        hasher.update(u32::from(self.body.scope).to_be_bytes());

        // sessionPublicKey (bytes32) - already 32 bytes
        hasher.update(self.body.public_key);

        // validUntilMillis (uint64) - padded to 32 bytes (uint256), big-endian per ABI encoding
        hasher.update(pad24);
        hasher.update(self.body.valid_until.to_be_bytes());

        // role (uint8) -> padded to 32 bytes (uint256)
        let mut role = [0u8; 32];
        role[31] = self.body.role as u8;
        hasher.update(role);

        hasher.finalize().into()
    }
}

impl Eip712Struct for Request<RevokeSession> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        hasher.update(type_hashes().revoke_session);

        // requestId (bytes16) -> padded to 32 bytes
        let pad16 = [0u8; 16];
        hasher.update(self.request_id.as_bytes());
        hasher.update(pad16);

        // accountId (uint64) -> padded to 32 bytes (uint256)
        let pad24 = [0u8; 24];
        hasher.update(pad24);
        hasher.update(self.body.account_id.to_be_bytes());

        // sessionPublicKey (bytes32) - already 32 bytes
        hasher.update(self.body.public_key);

        hasher.finalize().into()
    }
}

impl Eip712Struct for Request<ListSessions> {
    #[inline]
    fn struct_hash(&self) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        hasher.update(type_hashes().list_sessions);

        // requestId (bytes16) -> padded to 32 bytes
        let pad16 = [0u8; 16];
        hasher.update(self.request_id.as_bytes());
        hasher.update(pad16);

        // accountId (uint64) -> padded to 32 bytes (uint256)
        let pad24 = [0u8; 24];
        hasher.update(pad24);
        hasher.update(self.body.account_id.to_be_bytes());

        hasher.finalize().into()
    }
}

/// EIP-712 encoding for master-key-shaped fields inside an add/disable request's struct hash.
pub trait Eip712MasterKeyFields {
    /// Appends this master key's EIP-712-encoded fields to the hasher in declaration order.
    fn append_eip712_fields(&self, hasher: &mut Keccak256);
}

impl Eip712MasterKeyFields for Secp256k1MasterKey {
    // Fields: `bytes publicKey, uint8 role`.
    fn append_eip712_fields(&self, hasher: &mut Keccak256) {
        hasher.update(keccak256(&self.public_key));
        let mut role = [0u8; 32];
        role[31] = self.role as u8;
        hasher.update(role);
    }
}

impl Eip712MasterKeyFields for PasskeyMasterKey {
    // Fields: `bytes publicKey, uint8 role`.
    fn append_eip712_fields(&self, hasher: &mut Keccak256) {
        hasher.update(keccak256(&self.public_key));
        let mut role = [0u8; 32];
        role[31] = self.role as u8;
        hasher.update(role);
    }
}

/// Helper to compute the struct hash for admin-scope master-key add/disable requests.
///
/// Parent type string shape:
/// `Type(bytes16 requestId,uint64 accountId,<master-key fields>[,bytes proof])`
///
/// `proof` is the added key's proof-of-possession wire bytes on an add request, and `None` on
/// a disable request, which carries none.
fn hash_master_key_request<M: Eip712MasterKeyFields>(
    type_hash: &'static [u8; 32],
    request_id: RequestId,
    account_id: AccountId,
    master_key: &M,
    proof: Option<&[u8]>,
) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(type_hash);

    // requestId (bytes16) -> padded to 32 bytes
    let pad16 = [0u8; 16];
    hasher.update(request_id.as_bytes());
    hasher.update(pad16);

    // accountId (uint64) -> padded to 32 bytes (uint256)
    let pad24 = [0u8; 24];
    hasher.update(pad24);
    hasher.update(account_id.to_be_bytes());

    master_key.append_eip712_fields(&mut hasher);

    if let Some(proof) = proof {
        hasher.update(keccak256(proof));
    }

    hasher.finalize().into()
}

/// Helper for subaccount-scope master key add/revoke requests, which carry an extra
/// `subaccountIndex` field between the account id and the master-key fields.
fn hash_scoped_master_key_request<M: Eip712MasterKeyFields>(
    type_hash: &'static [u8; 32],
    request_id: RequestId,
    account_id: AccountId,
    subaccount_index: SubaccountIndex,
    master_key: &M,
    proof: Option<&[u8]>,
) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(type_hash);

    let pad16 = [0u8; 16];
    hasher.update(request_id.as_bytes());
    hasher.update(pad16);

    let pad24 = [0u8; 24];
    hasher.update(pad24);
    hasher.update(account_id.to_be_bytes());

    // subaccountIndex (uint32) -> padded to 32 bytes (uint256)
    let pad28 = [0u8; 28];
    hasher.update(pad28);
    hasher.update(u32::from(subaccount_index).to_be_bytes());

    master_key.append_eip712_fields(&mut hasher);

    if let Some(proof) = proof {
        hasher.update(keccak256(proof));
    }

    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Forced requests
// ---------------------------------------------------------------------------

/// The digest a secp256k1 master key signs for a forced payload
/// (`[ForcedHeader || RequestId || Body]`): `keccak256("\x19\x01" || domain separator || struct
/// hash)`, under the forced domain of `verifying_contract`.
pub fn forced_signing_digest(
    payload: &[u8],
    verifying_contract: EthereumAddress,
) -> Result<[u8; 32], anyhow::Error> {
    let header = ForcedHeader::read(payload)
        .map_err(|e| anyhow::anyhow!("Failed to read forced header: {}", e))?;
    let struct_hash = compute_forced_struct_hash(header.request_type, payload)?;
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19\x01");
    hasher.update(forced_domain_separator(verifying_contract));
    hasher.update(struct_hash);
    Ok(hasher.finalize().into())
}

/// Computes the EIP-712 struct hash for a forced payload based on its forced request type.
///
/// Each forced type hashes under its own type string (`ForcedWithdrawCash`, ...), so a
/// signature over a forced request can never verify as an ordinary request of the same
/// shape, and the wallet prompt names the forced action.
#[inline]
pub fn compute_forced_struct_hash(
    request_type: ForcedRequestType,
    payload: &[u8],
) -> Result<[u8; 32], anyhow::Error> {
    match request_type {
        ForcedRequestType::WithdrawCash => {
            let req = ForcedPayload::<WithdrawCash>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode forced WithdrawCash: {}", e))?;
            Ok(forced_withdraw_cash_struct_hash(&req.request))
        }
        ForcedRequestType::CancelOrder => {
            let req = ForcedPayload::<CancelOrder>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode forced CancelOrder: {}", e))?;
            Ok(forced_cancel_order_struct_hash(&req.request))
        }
        ForcedRequestType::PlaceLimitOrder => {
            let req = ForcedPayload::<PlaceLimitOrder>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode forced PlaceLimitOrder: {}", e))?;
            Ok(forced_place_limit_order_struct_hash(&req.request))
        }
        ForcedRequestType::RevokeSession => {
            let req = ForcedPayload::<RevokeSession>::decode(payload)
                .map_err(|e| anyhow::anyhow!("Failed to decode forced RevokeSession: {}", e))?;
            Ok(forced_revoke_session_struct_hash(&req.request))
        }
    }
}

/// EIP-712 encoding of a `PortfolioId` as its three components:
/// `uint64 accountId, uint32 subaccountIndex, uint32 portfolioIndex`.
fn update_portfolio_id(hasher: &mut Keccak256, portfolio_id: primitives::id::PortfolioId) {
    let pad24 = [0u8; 24];
    let pad28 = [0u8; 28];
    hasher.update(pad24);
    hasher.update(portfolio_id.account_id().to_be_bytes());
    hasher.update(pad28);
    hasher.update(u32::from(portfolio_id.subaccount_index()).to_be_bytes());
    hasher.update(pad28);
    hasher.update(u32::from(portfolio_id.portfolio_index()).to_be_bytes());
}

/// EIP-712 encoding of an `int64` as `int256`: sign-extended to 32 bytes, big-endian.
fn update_int64(hasher: &mut Keccak256, value: i64) {
    let pad = if value < 0 { [0xffu8; 24] } else { [0u8; 24] };
    hasher.update(pad);
    hasher.update(value.to_be_bytes());
}

/// EIP-712 encoding of a `bool` as `uint256` 0/1.
fn update_bool(hasher: &mut Keccak256, value: bool) {
    let mut word = [0u8; 32];
    word[31] = value as u8;
    hasher.update(word);
}

/// EIP-712 encoding of a `u8` as `uint256`.
fn update_u8(hasher: &mut Keccak256, value: u8) {
    let mut word = [0u8; 32];
    word[31] = value;
    hasher.update(word);
}

/// EIP-712 encoding of a `u16` as `uint256`, big-endian.
fn update_u16(hasher: &mut Keccak256, value: u16) {
    let pad30 = [0u8; 30];
    hasher.update(pad30);
    hasher.update(value.to_be_bytes());
}

fn update_u32(hasher: &mut Keccak256, value: u32) {
    let pad28 = [0u8; 28];
    hasher.update(pad28);
    hasher.update(value.to_be_bytes());
}

/// EIP-712 encoding of a `u64` as `uint256`, big-endian.
fn update_u64(hasher: &mut Keccak256, value: u64) {
    let pad24 = [0u8; 24];
    hasher.update(pad24);
    hasher.update(value.to_be_bytes());
}

fn forced_withdraw_cash_struct_hash(req: &Request<WithdrawCash>) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(type_hashes().forced_withdraw_cash);

    // requestId (bytes16) -> padded to 32 bytes
    let pad16 = [0u8; 16];
    hasher.update(req.request_id.as_bytes());
    hasher.update(pad16);

    update_portfolio_id(&mut hasher, req.body.portfolio_id);
    update_int64(&mut hasher, req.body.size.value());

    // recipient (address) -> 12 zero bytes then the 20 address bytes
    let pad12 = [0u8; 12];
    hasher.update(pad12);
    hasher.update(req.body.recipient.as_bytes());

    hasher.finalize().into()
}

fn forced_cancel_order_struct_hash(req: &Request<CancelOrder>) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(type_hashes().forced_cancel_order);

    let pad16 = [0u8; 16];
    hasher.update(req.request_id.as_bytes());
    hasher.update(pad16);

    update_portfolio_id(&mut hasher, req.body.portfolio_id);

    // targetRequestId (bytes16) -> padded to 32 bytes
    hasher.update(req.body.target_request_id.as_bytes());
    hasher.update(pad16);

    update_u16(&mut hasher, req.body.market.id());

    hasher.finalize().into()
}

fn forced_place_limit_order_struct_hash(req: &Request<PlaceLimitOrder>) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(type_hashes().forced_place_limit_order);

    let pad16 = [0u8; 16];
    hasher.update(req.request_id.as_bytes());
    hasher.update(pad16);

    update_portfolio_id(&mut hasher, req.body.portfolio_id);
    update_u64(&mut hasher, req.body.price.to_u64());
    update_int64(&mut hasher, req.body.quantity.to_i64());
    let (tif, time) = req.body.flags.to_parts();
    update_u8(&mut hasher, tif as u8);
    update_u32(&mut hasher, time);
    update_bool(&mut hasher, req.body.flags.post_only());
    update_bool(&mut hasher, req.body.flags.reduce_only());
    update_u8(&mut hasher, req.body.flags.stp() as u8);
    update_u16(&mut hasher, req.body.market.id());

    hasher.finalize().into()
}

fn forced_revoke_session_struct_hash(req: &Request<RevokeSession>) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(type_hashes().forced_revoke_session);

    let pad16 = [0u8; 16];
    hasher.update(req.request_id.as_bytes());
    hasher.update(pad16);

    let pad24 = [0u8; 24];
    hasher.update(pad24);
    hasher.update(req.body.account_id.to_be_bytes());

    hasher.update(req.body.public_key);

    hasher.finalize().into()
}

// Helper to keccak256
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forced::ForcedSignatureType;
    use crate::master_key::{
        MasterPublicKey, PasskeyPossessionProof, Secp256k1Auth, Secp256k1PossessionProof,
    };
    use crate::requests::OrderFlags;
    use k256::ecdsa::SigningKey;
    use k256::ecdsa::signature::hazmat::PrehashSigner;

    use primitives::common::KeyRole;
    use primitives::ethereum::EthereumAddress;
    use primitives::id::{PortfolioId, PortfolioIndex, SubaccountIndex};
    use primitives::invariant::Pad;
    use primitives::market::PERP_MARKETS;
    use primitives::nonzero::PositiveCentiCents;
    use primitives::price_and_positions::{PriceOfAtom, SignedQuantityOfAtoms};
    use primitives::time::{SessionExpiryMillis, TimeStampMillis};

    const TEST_RID: RequestId =
        RequestId::from_u128_panicking(0x0123_4567_89ab_7def_9032_5476_98ba_dcfe);

    #[test]
    fn verify_domain_separator_matches_eip712_spec() {
        // Recompute the domain separator from scratch per EIP-712 and verify
        // it matches the hardcoded DOMAIN_SEPARATOR constant.
        //
        // domainSeparator = keccak256(typeHash || nameHash || versionHash || chainId)
        let type_hash = keccak256(b"EIP712Domain(string name,string version,uint256 chainId)");
        let name_hash = keccak256(b"ZeroLatency");
        let version_hash = keccak256(b"1");
        let mut chain_id = [0u8; 32];
        chain_id[31] = 1;

        let mut hasher = Keccak256::new();
        hasher.update(type_hash);
        hasher.update(name_hash);
        hasher.update(version_hash);
        hasher.update(chain_id);
        let computed: [u8; 32] = hasher.finalize().into();

        assert_eq!(
            computed, DOMAIN_SEPARATOR,
            "DOMAIN_SEPARATOR does not match EIP-712 spec computation"
        );
    }

    fn secp256k1_key(role: KeyRole) -> Secp256k1MasterKey {
        Secp256k1MasterKey::new([0x42; 33], role)
    }

    fn passkey_key(role: KeyRole) -> PasskeyMasterKey {
        PasskeyMasterKey::new([0x42; 33], role)
    }

    fn secp256k1_proof(byte: u8) -> Secp256k1PossessionProof {
        Secp256k1PossessionProof {
            signature: [byte; 64],
        }
    }

    fn passkey_proof(byte: u8) -> PasskeyPossessionProof {
        PasskeyPossessionProof {
            signature: [byte; 64],
            authenticator_data: [0; 64],
            authenticator_data_len: 0,
            client_data_json: [0; 256],
            client_data_json_len: [0; 2],
            _pad: Pad::ZERO,
        }
    }

    #[test]
    fn proof_is_bound_into_add_struct_hashes() {
        let secp = AddAdminSecp256k1MasterKey {
            account_id: AccountId::from(7u64),
            master_key: secp256k1_key(KeyRole::FullAccess),
            proof: secp256k1_proof(0x01),
        };
        let other_proof = AddAdminSecp256k1MasterKey {
            proof: secp256k1_proof(0x02),
            ..secp
        };
        assert_ne!(
            Request::new(TEST_RID, secp).struct_hash(),
            Request::new(TEST_RID, other_proof).struct_hash(),
        );

        let passkey = AddAdminPasskeyMasterKey {
            account_id: AccountId::from(7u64),
            master_key: passkey_key(KeyRole::FullAccess),
            proof: passkey_proof(0x01),
        };
        let other_proof = AddAdminPasskeyMasterKey {
            proof: passkey_proof(0x02),
            ..passkey
        };
        assert_ne!(
            Request::new(TEST_RID, passkey).struct_hash(),
            Request::new(TEST_RID, other_proof).struct_hash(),
        );
    }

    #[test]
    fn possession_binds_request_account_and_key() {
        let base = MasterKeyPossession {
            request_id: TEST_RID,
            account_id: AccountId::from(7u64),
            public_key: MasterPublicKey([0x42; 33]),
        };
        let other_request = MasterKeyPossession {
            request_id: RequestId::from_int(0xCD),
            ..base
        };
        let other_account = MasterKeyPossession {
            account_id: AccountId::from(8u64),
            ..base
        };
        let other_key = MasterKeyPossession {
            public_key: MasterPublicKey([0x43; 33]),
            ..base
        };
        let hash = base.struct_hash();
        assert_eq!(hash, base.struct_hash());
        assert_ne!(hash, other_request.struct_hash());
        assert_ne!(hash, other_account.struct_hash());
        assert_ne!(hash, other_key.struct_hash());
    }

    #[test]
    fn secp256k1_role_is_bound_into_admin_struct_hash() {
        let full = AddAdminSecp256k1MasterKey {
            account_id: AccountId::from(7u64),
            master_key: secp256k1_key(KeyRole::FullAccess),
            proof: secp256k1_proof(0x01),
        };
        let trading = AddAdminSecp256k1MasterKey {
            master_key: secp256k1_key(KeyRole::TradingOnly),
            ..full
        };
        let full = Request::new(TEST_RID, full);
        let trading = Request::new(TEST_RID, trading);
        assert_ne!(
            full.struct_hash(),
            trading.struct_hash(),
            "flipping role must change the signed struct hash (privilege-escalation guard)",
        );
    }

    #[test]
    fn secp256k1_role_is_bound_into_scoped_struct_hash() {
        let full = AddScopedSecp256k1MasterKey {
            account_id: AccountId::from(7u64),
            subaccount_index: SubaccountIndex::new(3),
            master_key: secp256k1_key(KeyRole::FullAccess),
            _pad: Pad::ZERO,
            proof: secp256k1_proof(0x01),
        };
        let trading = AddScopedSecp256k1MasterKey {
            master_key: secp256k1_key(KeyRole::TradingOnly),
            ..full
        };
        let full = Request::new(TEST_RID, full);
        let trading = Request::new(TEST_RID, trading);
        assert_ne!(full.struct_hash(), trading.struct_hash(),);
    }

    #[test]
    fn passkey_role_is_bound_into_struct_hash() {
        let base = AddAdminPasskeyMasterKey {
            account_id: AccountId::from(7u64),
            master_key: passkey_key(KeyRole::FullAccess),
            proof: passkey_proof(0x01),
        };
        let role_flipped = AddAdminPasskeyMasterKey {
            master_key: passkey_key(KeyRole::TradingOnly),
            ..base
        };
        let base = Request::new(TEST_RID, base);
        let role_flipped = Request::new(TEST_RID, role_flipped);
        assert_ne!(base.struct_hash(), role_flipped.struct_hash());
    }

    /// Pins the session-creating struct hashes byte for byte: these are what wallets sign, so a
    /// change in field order, padding or the type string must show up here, not in production.
    #[test]
    fn session_struct_hashes_are_pinned() {
        fn hex(bytes: [u8; 32]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        let account = Request::new(
            TEST_RID,
            CreateSecp256k1Account::new(
                [0x5a; 32],
                SessionExpiryMillis::gtt(TimeStampMillis::from_millis(1_700_000_000_000)),
                KeyRole::TradingOnly,
            ),
        );
        assert_eq!(
            hex(account.struct_hash()),
            "b2771f2cd94f8bb0c31033c6ec4fb261bb94969931f760be475e75e27843daf8"
        );

        let session = Request::new(
            TEST_RID,
            CreateSession::new(
                AccountId::from(42u64),
                SessionExpiryMillis::GTC,
                [0x5a; 32],
                Some(SubaccountIndex::new(3)),
                KeyRole::TradingOnly,
            ),
        );
        assert_eq!(
            hex(session.struct_hash()),
            "4aa2f073848fad7dee9386cbc8a7e55abc29de467fe94ce1e7ff8c641fec79ed"
        );
    }

    /// Pins the forced-order struct hashes byte for byte. The round-trip test below signs and
    /// verifies with the same type string, so it would still pass after a rename; this is what
    /// catches one.
    #[test]
    fn forced_order_struct_hashes_are_pinned() {
        fn hex(bytes: [u8; 32]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        let portfolio_id = PortfolioId::new(
            AccountId::new(42),
            SubaccountIndex::new(3),
            PortfolioIndex::new(1),
        );

        let cancel = Request::new(
            TEST_RID,
            CancelOrder {
                portfolio_id,
                target_request_id: RequestId::from_int(0xCD),
                market: PERP_MARKETS.eth,
                _pad: Pad::ZERO,
            },
        );
        assert_eq!(
            hex(forced_cancel_order_struct_hash(&cancel)),
            "06b379c0e0dae353f68f0e6dd0fe3483284edb4aa70840c434bbe7240138df5b"
        );

        let place = Request::new(
            TEST_RID,
            PlaceLimitOrder {
                portfolio_id,
                price: PriceOfAtom::new_const(65_000),
                quantity: SignedQuantityOfAtoms::new(-25),
                flags: OrderFlags::GTC.set_po(true),
                market: PERP_MARKETS.eth,
                _pad: Pad::ZERO,
            },
        );
        assert_eq!(
            hex(forced_place_limit_order_struct_hash(&place)),
            "e9a5df4f68bba8f7aa71f4026e1ae681f1b094a5a7b11958fc05c470800ae9a9"
        );
    }

    #[test]
    fn struct_hash_is_deterministic() {
        let req = Request::new(
            TEST_RID,
            AddAdminSecp256k1MasterKey {
                account_id: AccountId::from(42u64),
                master_key: secp256k1_key(KeyRole::FullAccess),
                proof: secp256k1_proof(0x01),
            },
        );
        assert_eq!(req.struct_hash(), req.struct_hash());
    }

    #[test]
    fn forced_revoke_session_hash_differs_from_ordinary() {
        // The same fields under the forced type string must produce a different struct
        // hash, or a signature over an ordinary revoke could be replayed as a forced one.
        let req = Request::new(
            TEST_RID,
            RevokeSession {
                account_id: AccountId::from(42u64),
                public_key: [7u8; 32],
            },
        );
        assert_ne!(req.struct_hash(), forced_revoke_session_struct_hash(&req));
    }

    #[test]
    fn forced_withdraw_cash_signature_round_trips() {
        let body = WithdrawCash {
            portfolio_id: PortfolioId::new(
                AccountId::new(42),
                SubaccountIndex::new(0),
                PortfolioIndex::new(0),
            ),
            size: PositiveCentiCents::new_panicking(1_000_000),
            recipient: EthereumAddress::TEST_ADDRESS,
            _pad: Pad::ZERO,
        };
        let payload = ForcedPayload::new(TEST_RID, body, ForcedSignatureType::Secp256k1);
        let bytes = payload.encode();
        let settlement_contract = EthereumAddress::new([0x77; 20]);

        let struct_hash =
            compute_forced_struct_hash(ForcedRequestType::WithdrawCash, &bytes).unwrap();
        let mut hasher = Keccak256::new();
        hasher.update(b"\x19\x01");
        hasher.update(forced_domain_separator(settlement_contract));
        hasher.update(struct_hash);
        let digest: [u8; 32] = hasher.finalize().into();

        let signing_key = SigningKey::from_slice(&[0x5A; 32]).unwrap();
        let signature: k256::ecdsa::Signature = signing_key.sign_prehash(&digest).unwrap();
        let public_key: [u8; 33] = signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap();

        let auth = Secp256k1Auth {
            public_key,
            signature: signature.to_bytes().into(),
            _pad: Pad::ZERO,
        };

        auth.verify_forced(&bytes, settlement_contract)
            .expect("signature must verify");

        // The signature must not verify against a different settlement deployment.
        let other_contract = EthereumAddress::new([0x78; 20]);
        assert!(auth.verify_forced(&bytes, other_contract).is_err());

        // Changing a signed field must break verification. (Body padding is not a signed
        // field: the struct hash covers the decoded fields, as for ordinary requests.)
        let mut tampered = bytes.clone();
        let recipient_offset =
            bytes.len() - size_of::<WithdrawCash>() + std::mem::offset_of!(WithdrawCash, recipient);
        tampered[recipient_offset] ^= 1;
        assert!(auth.verify_forced(&tampered, settlement_contract).is_err());

        // The client-frame verifier must reject a forced frame outright.
        assert!(auth.verify(&bytes).is_err());
    }

    /// The session expiry changed meaning (nanoseconds to milliseconds) without changing width,
    /// and the header version is outside the signed struct; naming the unit in the EIP-712 type
    /// string is what stops a signature over the old meaning verifying under the new one. The
    /// trailing `role` is the session's role, which a wallet must see before it signs.
    #[test]
    fn session_type_strings_bind_the_millisecond_unit_and_the_role() {
        assert_eq!(
            type_hashes().create_secp256k1_account,
            keccak256(
                b"CreateSecp256k1Account(bytes16 requestId,bytes32 sessionPublicKey,uint64 validUntilMillis,uint8 role)"
            )
        );
        assert_eq!(
            type_hashes().create_session,
            keccak256(
                b"CreateSession(bytes16 requestId,uint64 accountId,uint32 scope,bytes32 sessionPublicKey,uint64 validUntilMillis,uint8 role)"
            )
        );
    }
}
