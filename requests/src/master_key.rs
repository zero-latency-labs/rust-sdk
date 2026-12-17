use primitives::common::KeyRole;
use primitives::id::{AccountId, RequestId};
use primitives::invariant::Pad;

use wincode::{SchemaRead, SchemaWrite};

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned};

#[cfg(feature = "crypto")]
use base64::{Engine as _, engine::general_purpose};

#[cfg(feature = "crypto")]
use crate::crypto::eip712::{
    DOMAIN_SEPARATOR, Eip712Struct, compute_forced_struct_hash, compute_struct_hash,
    forced_domain_separator, signing_digest,
};
#[cfg(feature = "crypto")]
use crate::crypto::ethereum::verify_eip712_signature;
#[cfg(feature = "crypto")]
use crate::crypto::webauthn::{signed_hash as webauthn_signed_hash, verify_webauthn_assertion};
#[cfg(feature = "crypto")]
use crate::crypto::{secp256k1_verifying_key, sha256};
#[cfg(feature = "crypto")]
use crate::forced::ForcedHeader;
#[cfg(feature = "crypto")]
use crate::requests::{HEADER_SIZE, Header};
#[cfg(feature = "crypto")]
use primitives::ethereum::EthereumAddress;

// ---------------------------------------------------------------------------
// Common types
// ---------------------------------------------------------------------------

/// Most master keys an account holds over its lifetime: admin, scoped and disabled together.
pub const MAX_LIFETIME_MASTER_KEYS: usize = 32;

/// Zero-cost wrapper for a master key's compressed public key bytes.
/// Provides compile-time length enforcement and semantic clarity.
#[repr(transparent)]
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    SchemaWrite,
    SchemaRead,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct MasterPublicKey(#[serde(with = "serde_big_array::BigArray")] pub [u8; 33]);

impl MasterPublicKey {
    /// The all-zero key, which no compressed secp256k1 point encodes to.
    pub const ZERO: Self = Self([0; 33]);
}

impl AsRef<[u8]> for MasterPublicKey {
    #[inline(always)]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Represents the different types of Master Keys supported by the exchange.
///
/// A Master Key is the root of trust for an account. It has the authority to:
/// 1. Create and revoke Session Keys (used for high-frequency trading).
/// 2. Add or remove other Master Keys.
/// 3. Withdraw funds (if permitted by its role).
///
/// Master keys are typically slower to sign with or require manual user interaction
/// (e.g., hardware wallets, Metamask), which is why they delegate trading authority
/// to ephemeral Session Keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SchemaWrite, SchemaRead)]
#[repr(u8)]
pub enum MasterKey {
    /// A Secp256k1 key, commonly used by Ethereum and other crypto wallets.
    /// This is the standard key type for most users connecting via a wallet.
    Secp256k1(Secp256k1MasterKey) = 1,
    /// A Passkey (WebAuthn/P-256) key, used for platform authenticators
    /// (Face ID, fingerprint, security keys).
    Passkey(PasskeyMasterKey) = 2,
}

impl MasterKey {
    /// Returns the role (permissions) associated with this master key.
    #[inline]
    pub fn role(&self) -> KeyRole {
        match self {
            MasterKey::Secp256k1(k) => k.role,
            MasterKey::Passkey(k) => k.role,
        }
    }

    /// Returns the compressed public key bytes for this master key.
    #[inline]
    pub fn public_key(&self) -> MasterPublicKey {
        match self {
            MasterKey::Secp256k1(k) => MasterPublicKey(k.public_key),
            MasterKey::Passkey(k) => MasterPublicKey(k.public_key),
        }
    }
}

// ---------------------------------------------------------------------------
// Secp256k1
// ---------------------------------------------------------------------------

pub const SECP256K1_PUBLIC_KEY_LENGTH: usize = 33;
pub const SECP256K1_SIGNATURE_LENGTH: usize = 64;
pub const SECP256K1_AUTH_PADDING_LENGTH: usize =
    8 - ((SECP256K1_PUBLIC_KEY_LENGTH + SECP256K1_SIGNATURE_LENGTH) % 8);

/// A master key backed by a secp256k1 key pair.
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq, SchemaWrite, SchemaRead)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[repr(C)]
pub struct Secp256k1MasterKey {
    /// Compressed secp256k1 public key (33 bytes); base64-encoded in the JSON request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub public_key: [u8; SECP256K1_PUBLIC_KEY_LENGTH],
    /// Key role: 0 = FullAccess, 1 = TradingOnly.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub role: KeyRole,
    /// Padding to ensure the struct size is a multiple of 8 bytes.
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<6>,
}

impl Secp256k1MasterKey {
    /// Creates a new Secp256k1 master key with the given public key and role.
    #[inline]
    pub fn new(public_key: [u8; SECP256K1_PUBLIC_KEY_LENGTH], role: KeyRole) -> Self {
        Self {
            public_key,
            role,
            _pad: Pad::ZERO,
        }
    }
}

/// Decodes a base64 (standard) 33-byte compressed secp256k1 public key and checks it is
/// a valid curve point, matching the client REST convention.
#[cfg(feature = "crypto")]
pub fn decode_secp256k1_public_key(
    encoded: &str,
) -> Result<[u8; SECP256K1_PUBLIC_KEY_LENGTH], String> {
    let decoded = general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("public_key is not valid base64: {e}"))?;
    secp256k1_public_key(decoded)
}

/// Checks that `bytes` are a 33-byte compressed secp256k1 public key on the curve.
#[cfg(feature = "crypto")]
pub fn secp256k1_public_key(bytes: Vec<u8>) -> Result<[u8; SECP256K1_PUBLIC_KEY_LENGTH], String> {
    let public_key: [u8; SECP256K1_PUBLIC_KEY_LENGTH] =
        bytes.try_into().map_err(|bytes: Vec<u8>| {
            format!(
                "public_key must be {SECP256K1_PUBLIC_KEY_LENGTH} bytes, got {}",
                bytes.len()
            )
        })?;
    if secp256k1_verifying_key(&public_key).is_none() {
        return Err("public_key is not a valid compressed secp256k1 point".to_string());
    }
    Ok(public_key)
}

/// Authentication layout for Secp256k1 keys, used for Master Keys.
///
/// This structure matches the standard format for ECDSA signatures used in
/// the crypto ecosystem (e.g., Ethereum). These keys are typically managed
/// by external wallet software or hardware devices.
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct Secp256k1Auth {
    /// The 33-byte compressed public key.
    pub public_key: [u8; SECP256K1_PUBLIC_KEY_LENGTH],
    /// The 64-byte signature (r, s).
    pub signature: [u8; SECP256K1_SIGNATURE_LENGTH],
    /// Padding for alignment to 8 bytes.
    pub _pad: Pad<SECP256K1_AUTH_PADDING_LENGTH>,
}

impl Secp256k1Auth {
    #[inline]
    #[cfg(feature = "crypto")]
    pub fn verify(&self, payload: &[u8]) -> Result<(), String> {
        // 1. Parse Header to get RequestType
        // We use Header::read because it handles alignment and endianness safely.
        if payload.len() < HEADER_SIZE {
            return Err("Payload too short for header".to_string());
        }
        let header = Header::read(&payload[..HEADER_SIZE])
            .map_err(|_| "Failed to read header".to_string())?;

        // 2. Decode specific request type and compute struct hash
        let struct_hash = compute_struct_hash(header.request_type, payload)
            .map_err(|e| format!("Failed to compute struct hash: {}", e))?;

        // 3. Verify EIP-712 signature
        verify_eip712_signature(
            &self.public_key,
            &DOMAIN_SEPARATOR,
            &struct_hash,
            &self.signature,
        )
        .map_err(|e| e.to_string())
    }

    /// Verifies the EIP-712 signature over a forced payload
    /// (`[ForcedHeader || RequestId || Body]`).
    #[inline]
    #[cfg(feature = "crypto")]
    pub fn verify_forced(
        &self,
        payload: &[u8],
        verifying_contract: EthereumAddress,
    ) -> Result<(), String> {
        if payload.len() < HEADER_SIZE {
            return Err("Payload too short for header".to_string());
        }
        let header = ForcedHeader::read(&payload[..HEADER_SIZE])
            .map_err(|_| "Failed to read forced header".to_string())?;

        let struct_hash = compute_forced_struct_hash(header.request_type, payload)
            .map_err(|e| format!("Failed to compute struct hash: {}", e))?;

        verify_eip712_signature(
            &self.public_key,
            &forced_domain_separator(verifying_contract),
            &struct_hash,
            &self.signature,
        )
        .map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Passkey (WebAuthn / P-256)
// ---------------------------------------------------------------------------

pub const P256_PUBLIC_KEY_LENGTH: usize = 33;
pub const P256_SIGNATURE_LENGTH: usize = 64;
pub const PASSKEY_AUTHENTICATOR_DATA_MAX: usize = 64;
pub const PASSKEY_CLIENT_DATA_JSON_MAX: usize = 256;

/// SHA-256 of a WebAuthn relying-party ID, the domain a passkey is bound to.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SchemaWrite,
    SchemaRead,
)]
pub struct RpIdHash(pub [u8; 32]);

impl RpIdHash {
    #[cfg(feature = "crypto")]
    pub fn new(rp_id: &str) -> Self {
        Self(sha256(&[rp_id.as_bytes()]))
    }
}

/// A master key backed by a passkey (WebAuthn / P-256) key pair.
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq, SchemaWrite, SchemaRead)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[repr(C)]
pub struct PasskeyMasterKey {
    /// Compressed P-256 public key (33 bytes); base64-encoded in the JSON request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub public_key: [u8; P256_PUBLIC_KEY_LENGTH],
    /// Key role: 0 = FullAccess, 1 = TradingOnly.
    #[cfg_attr(feature = "openapi", schema(value_type = u8))]
    pub role: KeyRole,
    /// Padding to ensure the struct size is a multiple of 8 bytes.
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<6>,
}

impl PasskeyMasterKey {
    /// Creates a new Passkey master key with the given public key and role.
    #[inline]
    pub fn new(public_key: [u8; P256_PUBLIC_KEY_LENGTH], role: KeyRole) -> Self {
        Self {
            public_key,
            role,
            _pad: Pad::ZERO,
        }
    }
}

/// Authentication layout for Passkey (WebAuthn) assertions.
///
/// Fixed-size wire format containing the full WebAuthn assertion data needed for
/// verification. Variable-length fields use max-size buffers with explicit lengths.
///
/// Layout (424 bytes total):
/// - public_key:            33 bytes (compressed P-256 point)
/// - signature:             64 bytes (raw r || s)
/// - authenticator_data:    64 bytes (max buffer)
/// - authenticator_data_len: 1 byte
/// - client_data_json:     256 bytes (max buffer)
/// - client_data_json_len:   2 bytes (LE u16, avoids alignment issues)
/// - _pad:                   4 bytes
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct PasskeyAuth {
    /// The 33-byte compressed P-256 public key.
    pub public_key: [u8; P256_PUBLIC_KEY_LENGTH],
    /// The 64-byte raw signature (r || s).
    pub signature: [u8; P256_SIGNATURE_LENGTH],
    /// Authenticator data buffer (variable length, max 64 bytes).
    pub authenticator_data: [u8; PASSKEY_AUTHENTICATOR_DATA_MAX],
    /// Actual length of authenticator_data.
    pub authenticator_data_len: u8,
    /// Client data JSON buffer (variable length, max 256 bytes).
    pub client_data_json: [u8; PASSKEY_CLIENT_DATA_JSON_MAX],
    /// Actual length of client_data_json as little-endian u16 (avoids alignment padding).
    pub client_data_json_len: [u8; 2],
    /// Padding for alignment to 8 bytes.
    pub _pad: Pad<4>,
}

impl PasskeyAuth {
    /// Returns the actual authenticator data slice.
    ///
    /// Clamps the length field to the buffer size to prevent out-of-bounds access
    /// from malformed wire data.
    #[inline]
    pub fn authenticator_data_slice(&self) -> &[u8] {
        let len = (self.authenticator_data_len as usize).min(PASSKEY_AUTHENTICATOR_DATA_MAX);
        &self.authenticator_data[..len]
    }

    /// Returns the actual client data JSON length, clamped to the buffer size.
    #[inline(always)]
    pub fn client_data_json_len(&self) -> usize {
        (u16::from_le_bytes(self.client_data_json_len) as usize).min(PASSKEY_CLIENT_DATA_JSON_MAX)
    }

    /// Returns the actual client data JSON slice.
    #[inline]
    pub fn client_data_json_slice(&self) -> &[u8] {
        &self.client_data_json[..self.client_data_json_len()]
    }

    #[inline]
    #[cfg(feature = "crypto")]
    pub fn verify(&self, payload: &[u8], rp_id_hash: &RpIdHash) -> Result<(), String> {
        self.check_lengths()?;
        verify_webauthn_assertion(
            &self.public_key,
            &self.signature,
            self.authenticator_data_slice(),
            self.client_data_json_slice(),
            payload,
            rp_id_hash,
        )
    }

    /// Validates the assertion fields and returns the message hash the authenticator signed.
    #[inline]
    #[cfg(feature = "crypto")]
    pub fn signed_hash(&self, payload: &[u8], rp_id_hash: &RpIdHash) -> Result<[u8; 32], String> {
        self.check_lengths()?;
        webauthn_signed_hash(
            self.authenticator_data_slice(),
            self.client_data_json_slice(),
            payload,
            rp_id_hash,
        )
    }

    #[cfg(feature = "crypto")]
    fn check_lengths(&self) -> Result<(), String> {
        if (self.authenticator_data_len as usize) > PASSKEY_AUTHENTICATOR_DATA_MAX {
            return Err(format!(
                "authenticator_data_len {} exceeds max {}",
                self.authenticator_data_len, PASSKEY_AUTHENTICATOR_DATA_MAX
            ));
        }
        let raw_cd_len = u16::from_le_bytes(self.client_data_json_len) as usize;
        if raw_cd_len > PASSKEY_CLIENT_DATA_JSON_MAX {
            return Err(format!(
                "client_data_json_len {} exceeds max {}",
                raw_cd_len, PASSKEY_CLIENT_DATA_JSON_MAX
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Proof of possession for a key being added to an account
// ---------------------------------------------------------------------------

/// What a master key signs to prove that whoever asks to add it to an account holds it: the
/// add request's id, the account, and the key itself. A secp256k1 key signs it as the EIP-712
/// struct `MasterKeyPossession(bytes16 requestId,uint64 accountId,bytes publicKey)`; a passkey
/// signs a WebAuthn assertion whose challenge is the hash of [`Self::to_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MasterKeyPossession {
    pub request_id: RequestId,
    pub account_id: AccountId,
    pub public_key: MasterPublicKey,
}

impl MasterKeyPossession {
    pub const ENCODED_LENGTH: usize = 16 + 8 + SECP256K1_PUBLIC_KEY_LENGTH;

    /// The bytes a passkey's assertion challenge is derived from: the request id, the account
    /// id as a little-endian u64, and the compressed public key, concatenated.
    pub fn to_bytes(&self) -> [u8; Self::ENCODED_LENGTH] {
        let mut out = [0u8; Self::ENCODED_LENGTH];
        out[..16].copy_from_slice(self.request_id.as_bytes());
        out[16..24].copy_from_slice(&u64::from(self.account_id).to_le_bytes());
        out[24..].copy_from_slice(&self.public_key.0);
        out
    }

    /// The digest a secp256k1 key signs: `keccak256(0x19 0x01 || DOMAIN_SEPARATOR || structHash)`.
    #[cfg(feature = "crypto")]
    pub fn signing_digest(&self) -> [u8; 32] {
        signing_digest(&DOMAIN_SEPARATOR, &self.struct_hash())
    }
}

/// A master key's proof that it is held, checked against the [`MasterKeyPossession`] it claims.
pub trait PossessionProof {
    #[cfg(feature = "crypto")]
    fn verify(&self, possession: &MasterKeyPossession, rp_id_hash: &RpIdHash)
    -> Result<(), String>;
}

/// Proof that you hold a secp256k1 key: its EIP-712 signature over the struct
/// `MasterKeyPossession(bytes16 requestId,uint64 accountId,bytes publicKey)`.
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Secp256k1PossessionProof {
    /// The 64-byte signature (r, s); base64-encoded in the JSON request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub signature: [u8; SECP256K1_SIGNATURE_LENGTH],
}

impl PossessionProof for Secp256k1PossessionProof {
    #[inline]
    #[cfg(feature = "crypto")]
    fn verify(
        &self,
        possession: &MasterKeyPossession,
        _rp_id_hash: &RpIdHash,
    ) -> Result<(), String> {
        verify_eip712_signature(
            possession.public_key.as_ref(),
            &DOMAIN_SEPARATOR,
            &possession.struct_hash(),
            &self.signature,
        )
        .map_err(|e| e.to_string())
    }
}

/// Proof that you hold a passkey: a WebAuthn assertion whose challenge is the hash of the
/// request id (16 bytes), the account id (8 bytes, little-endian), and the compressed public
/// key, concatenated.
//
// The challenge bytes are [`MasterKeyPossession::to_bytes`]. The buffers are the same as
// [`PasskeyAuth`]'s, without the key material the request body already carries.
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable)] // zerocopy stuff
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PasskeyPossessionProof {
    /// The 64-byte raw signature (r || s); base64-encoded in the JSON request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub signature: [u8; P256_SIGNATURE_LENGTH],
    /// Authenticator data buffer (variable length, max 64 bytes); base64-encoded in the JSON
    /// request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub authenticator_data: [u8; PASSKEY_AUTHENTICATOR_DATA_MAX],
    /// Actual length of `authenticator_data`.
    pub authenticator_data_len: u8,
    /// Client data JSON buffer (variable length, max 256 bytes); base64-encoded in the JSON
    /// request body.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub client_data_json: [u8; PASSKEY_CLIENT_DATA_JSON_MAX],
    /// Actual length of `client_data_json`, as a 16-bit integer.
    #[cfg_attr(feature = "openapi", schema(value_type = u16))]
    pub client_data_json_len: [u8; 2],
    #[cfg_attr(feature = "openapi", schema(ignore, value_type = Object))]
    pub _pad: Pad<5>,
}

impl PasskeyPossessionProof {
    #[inline]
    pub fn authenticator_data_slice(&self) -> &[u8] {
        let len = (self.authenticator_data_len as usize).min(PASSKEY_AUTHENTICATOR_DATA_MAX);
        &self.authenticator_data[..len]
    }

    #[inline]
    pub fn client_data_json_slice(&self) -> &[u8] {
        let len = (u16::from_le_bytes(self.client_data_json_len) as usize)
            .min(PASSKEY_CLIENT_DATA_JSON_MAX);
        &self.client_data_json[..len]
    }
}

impl PossessionProof for PasskeyPossessionProof {
    #[inline]
    #[cfg(feature = "crypto")]
    fn verify(
        &self,
        possession: &MasterKeyPossession,
        rp_id_hash: &RpIdHash,
    ) -> Result<(), String> {
        if (self.authenticator_data_len as usize) > PASSKEY_AUTHENTICATOR_DATA_MAX {
            return Err(format!(
                "authenticator_data_len {} exceeds max {}",
                self.authenticator_data_len, PASSKEY_AUTHENTICATOR_DATA_MAX
            ));
        }
        let raw_cd_len = u16::from_le_bytes(self.client_data_json_len) as usize;
        if raw_cd_len > PASSKEY_CLIENT_DATA_JSON_MAX {
            return Err(format!(
                "client_data_json_len {} exceeds max {}",
                raw_cd_len, PASSKEY_CLIENT_DATA_JSON_MAX
            ));
        }
        verify_webauthn_assertion(
            possession.public_key.as_ref(),
            &self.signature,
            self.authenticator_data_slice(),
            self.client_data_json_slice(),
            &possession.to_bytes(),
            rp_id_hash,
        )
    }
}

const _: () = assert!(std::mem::size_of::<Secp256k1PossessionProof>() == 64);
const _: () = assert!(std::mem::size_of::<PasskeyPossessionProof>() == 392);
const _: () = assert!(std::mem::align_of::<PasskeyPossessionProof>() == 1);

// ---------------------------------------------------------------------------
// MasterKeyAuth trait
// ---------------------------------------------------------------------------

/// Trait for extracting the signer's master public key from an auth layout.
///
/// Implemented by auth types used for master-key-level operations
/// (`Secp256k1Auth`, `PasskeyAuth`), but not by session-level auth (`Ed25519Auth`).
pub trait MasterKeyAuth {
    fn master_public_key(&self) -> MasterPublicKey;
}

impl MasterKeyAuth for Secp256k1Auth {
    #[inline(always)]
    fn master_public_key(&self) -> MasterPublicKey {
        MasterPublicKey(self.public_key)
    }
}

impl MasterKeyAuth for PasskeyAuth {
    #[inline(always)]
    fn master_public_key(&self) -> MasterPublicKey {
        MasterPublicKey(self.public_key)
    }
}

// ---------------------------------------------------------------------------
// Size/alignment assertions (all #[repr(C)] wire types)
// ---------------------------------------------------------------------------

const _: () = assert!(std::mem::size_of::<Secp256k1MasterKey>() == 40);
const _: () = assert!(std::mem::align_of::<Secp256k1MasterKey>() <= 8);
const _: () = assert!(std::mem::size_of::<Secp256k1Auth>() == 104);
const _: () = assert!(std::mem::align_of::<Secp256k1Auth>() <= 8);
const _: () = assert!(std::mem::size_of::<PasskeyMasterKey>() == 40);
const _: () = assert!(std::mem::align_of::<PasskeyMasterKey>() <= 8);
const _: () = assert!(std::mem::size_of::<PasskeyAuth>() == 424);
const _: () = assert!(std::mem::align_of::<PasskeyAuth>() <= 8);

#[cfg(all(test, feature = "crypto"))]
mod tests {
    use super::*;
    use crate::crypto::eip712::{DOMAIN_SEPARATOR, Eip712Struct};
    use crate::requests::HeaderVersion;
    use crate::requests::{CreateSession, Header, Payload, Request, RequestType, SignatureType};
    use k256::ecdsa::{SigningKey, VerifyingKey};
    use primitives::id::{AccountId, RequestId, SubaccountIndex};
    use primitives::time::{SessionExpiryMillis, TimeStampMillis};
    use sha3::{Digest, Keccak256};

    /// RustCrypto accepts the key retagged 0x05, SEC1's compact form, which the exchange refuses.
    #[test]
    fn compact_keys_cannot_be_registered() {
        let signing_key = (1..)
            .map(|seed| SigningKey::from_slice(&[seed; 32]).unwrap())
            .find(|key| key.verifying_key().to_encoded_point(true).as_bytes()[0] == 0x02)
            .unwrap();
        let mut public_key = signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let decode =
            |key: &[u8]| decode_secp256k1_public_key(&general_purpose::STANDARD.encode(key));
        assert!(decode(&public_key).is_ok());

        public_key[0] = 0x05;
        assert!(VerifyingKey::from_sec1_bytes(&public_key).is_ok());
        assert!(decode(&public_key).is_err());
    }

    #[test]
    fn test_verify_valid_eip712_signature() {
        // 1. Generate key
        let signing_key = SigningKey::from_slice(&[1u8; 32]).unwrap();
        let verifying_key = signing_key.verifying_key();
        let public_key = verifying_key.to_sec1_bytes();

        // 2. Create Request
        let request_id = RequestId::now();
        let req = Request::new(
            request_id,
            CreateSession {
                account_id: AccountId::new(1),
                scope: SubaccountIndex::MAX,
                role: KeyRole::FullAccess,
                _pad: Pad::ZERO,
                public_key: [1u8; 32],
                valid_until: SessionExpiryMillis::gtt(TimeStampMillis::from_millis(1234567890)),
            },
        );

        // 3. Create Payload which replicates the wire format
        // Wire format: header + request body
        // We use Payload struct to help us encode
        let header = Header::new(
            HeaderVersion::V2,
            RequestType::CreateSession,
            SignatureType::Secp256k1,
        );

        // Note: Payload::encode will serialize header + request
        let payload_struct = Payload {
            header,
            request: req,
        };
        let encoded_payload = payload_struct.encode();

        // 4. Sign
        // Replicate client logic for EIP-712 signing
        let struct_hash = req.struct_hash();

        let mut hasher = Keccak256::new();
        hasher.update(b"\x19\x01");
        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(struct_hash);
        let digest = hasher.finalize();

        let (signature, _recid) = signing_key.sign_prehash_recoverable(&digest).unwrap();

        // 5. Construct Auth
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&signature.to_bytes());

        let mut pk_bytes = [0u8; 33];
        pk_bytes.copy_from_slice(&public_key);

        let auth = Secp256k1Auth {
            public_key: pk_bytes,
            signature: sig_bytes,
            _pad: Pad::ZERO,
        };

        // 6. Verify
        let result = auth.verify(&encoded_payload);
        assert!(result.is_ok(), "Verification failed: {:?}", result.err());
    }
}

#[cfg(all(test, feature = "crypto"))]
mod possession_tests {
    use super::*;
    use crate::crypto::webauthn::build_test_assertion;

    const RP_ID: &str = "zerolatency.exchange";

    fn possession(account: u64, public_key: [u8; 33]) -> MasterKeyPossession {
        MasterKeyPossession {
            request_id: RequestId::from_int(0xAB),
            account_id: AccountId::from(account),
            public_key: MasterPublicKey(public_key),
        }
    }

    #[test]
    fn secp256k1_proof_binds_key_account_and_request() {
        let key = k256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
        let public_key: [u8; 33] = key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let claim = possession(7, public_key);
        let (signature, _) = key
            .sign_prehash_recoverable(&claim.signing_digest())
            .unwrap();
        let proof = Secp256k1PossessionProof {
            signature: signature.to_bytes().into(),
        };
        let rp_id_hash = RpIdHash::new(RP_ID);

        assert!(proof.verify(&claim, &rp_id_hash).is_ok());
        assert!(
            proof
                .verify(&possession(8, public_key), &rp_id_hash)
                .is_err()
        );
        assert!(
            proof
                .verify(&possession(8, public_key), &rp_id_hash)
                .is_err()
        );
        assert!(
            proof
                .verify(
                    &MasterKeyPossession {
                        request_id: RequestId::from_int(0xCD),
                        ..claim
                    },
                    &rp_id_hash,
                )
                .is_err()
        );
        assert!(
            proof
                .verify(&possession(7, [0x22; 33]), &rp_id_hash)
                .is_err()
        );
        assert!(
            Secp256k1PossessionProof { signature: [0; 64] }
                .verify(&claim, &rp_id_hash)
                .is_err()
        );
    }

    #[test]
    fn passkey_proof_binds_key_account_and_request() {
        let key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
        let public_key: [u8; 33] = key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let claim = possession(7, public_key);
        let (auth_data, client_data, signature) =
            build_test_assertion(&key, RP_ID, &claim.to_bytes());
        let mut proof = PasskeyPossessionProof {
            signature: signature.try_into().unwrap(),
            authenticator_data: [0; PASSKEY_AUTHENTICATOR_DATA_MAX],
            authenticator_data_len: auth_data.len() as u8,
            client_data_json: [0; PASSKEY_CLIENT_DATA_JSON_MAX],
            client_data_json_len: (client_data.len() as u16).to_le_bytes(),
            _pad: Pad::ZERO,
        };
        proof.authenticator_data[..auth_data.len()].copy_from_slice(&auth_data);
        proof.client_data_json[..client_data.len()].copy_from_slice(&client_data);
        let rp_id_hash = RpIdHash::new(RP_ID);

        assert!(proof.verify(&claim, &rp_id_hash).is_ok());
        assert!(proof.verify(&claim, &RpIdHash::new("example.com")).is_err());
        assert!(
            proof
                .verify(&possession(8, public_key), &rp_id_hash)
                .is_err()
        );
        assert!(
            proof
                .verify(&possession(7, [0x22; 33]), &rp_id_hash)
                .is_err()
        );
        let mut tampered = proof;
        tampered.signature[0] ^= 1;
        assert!(tampered.verify(&claim, &rp_id_hash).is_err());
        let mut oversized = proof;
        oversized.client_data_json_len = (PASSKEY_CLIENT_DATA_JSON_MAX as u16 + 1).to_le_bytes();
        assert!(oversized.verify(&claim, &rp_id_hash).is_err());
    }
}
