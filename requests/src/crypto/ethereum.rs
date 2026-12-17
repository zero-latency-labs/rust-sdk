//! Ethereum (secp256k1) signature verification.
//!
//! Used for master key authentication via Ethereum wallets.
//! Supports both compressed (33 bytes) and uncompressed (65 bytes) public keys.

use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};

use super::eip712::signing_digest;
use super::{Digest, Keccak256, secp256k1_verifying_key};

/// Error messages for Ethereum verification.
const ERR_INVALID_PUBLIC_KEY: &str = "Invalid Ethereum public key";
const ERR_INVALID_SIGNATURE: &str = "Invalid Ethereum signature format";
const ERR_VERIFICATION_FAILED: &str = "Ethereum signature verification failed";

/// Helper function to recover the public key from a signature and message hash.
///
/// Use this if you need to recover the signer's address.
#[inline]
pub fn recover_public_key(
    message_hash: &[u8],
    signature: &[u8],
) -> Result<VerifyingKey, &'static str> {
    let recid = if signature.len() == 65 {
        let v = signature[64];
        let recovery_id = if v >= 27 { v - 27 } else { v };
        k256::ecdsa::RecoveryId::try_from(recovery_id).map_err(|_| "Invalid recovery ID")?
    } else {
        return Err("Signature must be 65 bytes for recovery");
    };

    let sig = Signature::from_slice(&signature[..64]).map_err(|_| ERR_INVALID_SIGNATURE)?;

    VerifyingKey::recover_from_prehash(message_hash, &sig, recid)
        .map_err(|_| ERR_VERIFICATION_FAILED)
}

/// Verifies an EIP-712 signature.
///
/// Implements the verification logic:
/// `recover(keccak256("\x19\x01" || domainSeparator || structHash), signature) == publicKey`
///
/// # Arguments
/// * `public_key` - The expected signer's SEC1 public key, compressed (33 bytes) or uncompressed
///   (65 bytes).
/// * `domain_separator` - The EIP-712 domain separator (32 bytes).
/// * `struct_hash` - The EIP-712 struct hash (32 bytes).
/// * `signature` - The signature (64 bytes `r || s`, or 65 bytes `r || s || v`).
///
/// # Returns
/// * `Ok(())` if the signature is valid.
/// * `Err(&'static str)` if the public key is invalid, the signature format is incorrect, or
///   verification fails.
#[inline]
pub fn verify_eip712_signature(
    public_key: &[u8],
    domain_separator: &[u8; 32],
    struct_hash: &[u8; 32],
    signature: &[u8],
) -> Result<(), &'static str> {
    // We only need the first 64 bytes (r, s) for verification against a known public key.
    // The `v` byte (recovery ID) is only needed for public key recovery.
    let sig_bytes = if signature.len() == 65 {
        &signature[..64]
    } else {
        signature
    };
    verify_secp256k1_prehash(
        public_key,
        sig_bytes,
        &signing_digest(domain_separator, struct_hash),
    )
}

/// Verifies a secp256k1 `r || s` signature on a prehashed message. As k256 does, it rejects a high
/// s.
#[inline]
pub fn verify_secp256k1_prehash(
    public_key: &[u8],
    signature: &[u8],
    prehash: &[u8; 32],
) -> Result<(), &'static str> {
    let verifying_key = secp256k1_verifying_key(public_key).ok_or(ERR_INVALID_PUBLIC_KEY)?;
    let sig = Signature::from_slice(signature).map_err(|_| ERR_INVALID_SIGNATURE)?;
    verifying_key
        .verify_prehash(prehash, &sig)
        .map_err(|_| ERR_VERIFICATION_FAILED)
}

/// Derives the 20-byte Ethereum address from a 33-byte compressed secp256k1 public key.
/// Returns `None` if the key is not a valid secp256k1 point.
#[inline]
pub fn eth_address(compressed_pubkey: &[u8; 33]) -> Option<[u8; 20]> {
    let uncompressed = secp256k1_verifying_key(compressed_pubkey)?.to_encoded_point(false);
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]); // skip 0x04 prefix
    Some(
        hash[12..]
            .try_into()
            .expect("Keccak256 always produces 32 bytes"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::eip712::DOMAIN_SEPARATOR;
    use k256::ecdsa::SigningKey;

    #[test]
    fn test_eth_address_derivation() {
        let signing_key = SigningKey::from_slice(&[1u8; 32]).unwrap();
        let compressed = signing_key.verifying_key().to_sec1_bytes();

        let mut pk = [0u8; 33];
        pk.copy_from_slice(&compressed);

        let addr = eth_address(&pk).expect("valid key should produce address");
        assert_eq!(addr.len(), 20);

        // Derive expected address independently
        use k256::elliptic_curve::sec1::ToEncodedPoint;
        let pubkey = k256::PublicKey::from_sec1_bytes(&pk).unwrap();
        let uncompressed = pubkey.to_encoded_point(false);
        let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
        let expected: [u8; 20] = hash[12..].try_into().unwrap();

        assert_eq!(addr, expected);
    }

    #[test]
    fn test_eth_address_invalid_key() {
        assert!(eth_address(&[0u8; 33]).is_none());
    }

    /// RustCrypto accepts the key retagged 0x05, SEC1's compact form, which the exchange refuses.
    #[test]
    fn compact_keys_are_rejected() {
        let signing_key = (1..)
            .map(|seed| SigningKey::from_slice(&[seed; 32]).unwrap())
            .find(|key| key.verifying_key().to_encoded_point(true).as_bytes()[0] == 0x02)
            .unwrap();
        let mut public_key: [u8; 33] = signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let struct_hash = [7; 32];
        let digest = Keccak256::new()
            .chain_update(b"\x19\x01")
            .chain_update(DOMAIN_SEPARATOR)
            .chain_update(struct_hash)
            .finalize();
        let (signature, _) = signing_key.sign_prehash_recoverable(&digest).unwrap();
        let verify = |public_key: &[u8]| {
            verify_eip712_signature(
                public_key,
                &DOMAIN_SEPARATOR,
                &struct_hash,
                &signature.to_bytes(),
            )
        };
        assert_eq!(verify(&public_key), Ok(()));

        public_key[0] = 0x05;
        assert!(VerifyingKey::from_sec1_bytes(&public_key).is_ok());
        assert_eq!(verify(&public_key), Err(ERR_INVALID_PUBLIC_KEY));
        assert_eq!(eth_address(&public_key), None);
    }
}
