//! Signing credentials: ed25519 session keys and secp256k1 master keys.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::SigningKey;
use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use k256::elliptic_curve::rand_core::OsRng;
use primitives::invariant::Pad;
use requests::Request;
use requests::crypto::eip712::{DOMAIN_SEPARATOR, Eip712Struct, signing_digest};
use requests::master_key::{
    MasterKeyPossession, MasterPublicKey, Secp256k1Auth, Secp256k1PossessionProof,
};

use crate::error::{Result, SdkError};
use crate::types::{AccountId, RequestId};

/// An ed25519 session key. Signs the trading payloads and the
/// header-signature (`X-PUBLIC-KEY`/`X-SIGNATURE`) endpoints.
#[derive(Clone)]
pub struct SessionKey {
    signing_key: SigningKey,
}

impl SessionKey {
    pub fn generate() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    /// # Errors
    ///
    /// Fails unless `secret` is valid base64 for exactly 32 bytes.
    pub fn from_base64(secret: &str) -> Result<Self> {
        let bytes: [u8; 32] = BASE64
            .decode(secret)
            .map_err(|e| SdkError::Config(format!("invalid base64 session key: {e}")))?
            .try_into()
            .map_err(|_| SdkError::Config("session key must be 32 bytes".to_string()))?;
        Ok(Self::from_bytes(&bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.public_key())
    }

    /// Signs `message`: an encoded request payload, or the ad-hoc message of
    /// a header-signature endpoint.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.signing_key.sign(message).to_bytes()
    }
}

/// A secp256k1 master key. Signs account, session, and master-key management
/// requests with an EIP-712 digest over the request's typed fields.
#[derive(Clone)]
pub struct MasterKey {
    signing_key: Secp256k1SigningKey,
}

impl MasterKey {
    pub fn generate() -> Self {
        Self {
            signing_key: Secp256k1SigningKey::random(&mut OsRng),
        }
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Result<Self> {
        let signing_key = Secp256k1SigningKey::from_slice(secret)
            .map_err(|e| SdkError::Config(format!("invalid secp256k1 secret: {e}")))?;
        Ok(Self { signing_key })
    }

    /// # Errors
    ///
    /// Fails unless `secret` is valid base64 for exactly 32 bytes forming a
    /// valid secp256k1 secret.
    pub fn from_base64(secret: &str) -> Result<Self> {
        let bytes: [u8; 32] = BASE64
            .decode(secret)
            .map_err(|e| SdkError::Config(format!("invalid base64 master key: {e}")))?
            .try_into()
            .map_err(|_| SdkError::Config("master key must be 32 bytes".to_string()))?;
        Self::from_bytes(&bytes)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes().into()
    }

    /// The 33-byte compressed SEC1 public key.
    pub fn public_key(&self) -> [u8; 33] {
        self.signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .expect("compressed SEC1 key is 33 bytes")
    }

    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.public_key())
    }

    /// Proves this key is held, for a request adding it to `account_id` under
    /// `request_id`: the `proof` field of an add-key body.
    pub fn prove_possession(
        &self,
        request_id: RequestId,
        account_id: AccountId,
    ) -> Result<Secp256k1PossessionProof> {
        let possession = MasterKeyPossession {
            request_id,
            account_id,
            public_key: MasterPublicKey(self.public_key()),
        };
        let (signature, _) = self
            .signing_key
            .sign_prehash_recoverable(&possession.signing_digest())
            .map_err(|e| SdkError::Signing(e.to_string()))?;
        Ok(Secp256k1PossessionProof {
            signature: signature.to_bytes().into(),
        })
    }

    /// Signs a request with the EIP-712 scheme the exchange verifies: the
    /// [`request_digest`], signed pre-hashed, recovery id dropped.
    pub fn sign_request<T>(&self, request_id: RequestId, body: &T) -> Result<Secp256k1Auth>
    where
        T: Copy,
        Request<T>: Eip712Struct,
    {
        let digest = request_digest(request_id, body);
        let (signature, _) = self
            .signing_key
            .sign_prehash_recoverable(&digest)
            .map_err(|e| SdkError::Signing(e.to_string()))?;
        Ok(Secp256k1Auth {
            public_key: self.public_key(),
            signature: signature.to_bytes().into(),
            _pad: Pad::ZERO,
        })
    }
}

/// The EIP-712 digest a master key signs, with no further hash, for `body` under `request_id`.
pub fn request_digest<T>(request_id: RequestId, body: &T) -> [u8; 32]
where
    T: Copy,
    Request<T>: Eip712Struct,
{
    signing_digest(
        &DOMAIN_SEPARATOR,
        &Request::new(request_id, *body).struct_hash(),
    )
}
