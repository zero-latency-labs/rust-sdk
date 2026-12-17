//! Curve signature checks.

use ed25519_dalek::VerifyingKey;
use p256::ecdsa::{Signature as P256Signature, signature::hazmat::PrehashVerifier};

use super::p256_verifying_key;

/// Verifies a P-256 signature on a prehashed message.
///
/// Accepts a high s as well as a low one: WebAuthn authenticators don't normalize s, so about half
/// of honest passkey signatures have it high. A signature is therefore malleable, since
/// `(r, n - s)` verifies wherever `(r, s)` does, so nothing may key on its bytes.
pub fn verify_p256_prehash(
    public_key: &[u8],
    signature: &[u8],
    prehash: &[u8],
) -> Result<(), String> {
    let verifying_key =
        p256_verifying_key(public_key).ok_or_else(|| "Invalid P-256 public key".to_string())?;
    let signature =
        P256Signature::from_slice(signature).map_err(|_| "Invalid P-256 signature".to_string())?;
    verifying_key
        .verify_prehash(prehash, &signature)
        .map_err(|_| "P-256 signature verification failed".to_string())
}

/// Checks that `public_key` may be registered as a session key: the canonical encoding of a
/// point that is not of small order.
///
/// `VerifyingKey::from_bytes` also accepts a y coordinate at or above p, and x = 0 with the sign
/// bit set; this rejects both. Anyone can sign for a small-order key, so it rejects those too.
pub fn check_session_public_key(public_key: &[u8; 32]) -> Result<(), String> {
    let non_canonical = || "Session public key is not a canonical Ed25519 point".to_string();
    let verifying_key = VerifyingKey::from_bytes(public_key).map_err(|_| non_canonical())?;
    if verifying_key.to_edwards().compress().as_bytes() != public_key {
        return Err(non_canonical());
    }
    if verifying_key.is_weak() {
        return Err("Session public key has small order".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use p256::ecdsa::{
        Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
    };
    use p256::elliptic_curve::scalar::IsHigh;

    use super::{check_session_public_key, verify_p256_prehash};

    #[test]
    fn session_keys_must_be_canonical_and_not_small_order() {
        let honest = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        assert_eq!(check_session_public_key(&honest), Ok(()));

        // The identity (x = 0, y = 1), once with y = p + 1 and once with the sign bit set.
        let mut y_above_p = [0xff; 32];
        y_above_p[0] = 0xee;
        y_above_p[31] = 0x7f;
        let mut negative_zero = [0; 32];
        negative_zero[0] = 1;
        negative_zero[31] = 0x80;
        for non_canonical in [y_above_p, negative_zero] {
            assert!(VerifyingKey::from_bytes(&non_canonical).is_ok());
            assert_eq!(
                check_session_public_key(&non_canonical),
                Err("Session public key is not a canonical Ed25519 point".to_string())
            );
        }

        // All zeros is the canonical encoding of a point of order 4 (y = 0, x^2 = -1).
        let mut identity = [0; 32];
        identity[0] = 1;
        for small_order in [[0; 32], identity] {
            assert_eq!(
                check_session_public_key(&small_order),
                Err("Session public key has small order".to_string())
            );
        }
    }

    /// RustCrypto accepts the key retagged 0x05, SEC1's compact form, which the exchange refuses.
    #[test]
    fn compact_p256_keys_are_rejected() {
        let signing_key = (1..)
            .map(|seed| P256SigningKey::from_slice(&[seed; 32]).unwrap())
            .find(|key| key.verifying_key().to_encoded_point(true).as_bytes()[0] == 0x02)
            .unwrap();
        let mut public_key = signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let prehash = [7; 32];
        let (signature, _) = signing_key.sign_prehash_recoverable(&prehash).unwrap();
        assert_eq!(
            verify_p256_prehash(&public_key, &signature.to_bytes(), &prehash),
            Ok(())
        );

        public_key[0] = 0x05;
        assert!(P256VerifyingKey::from_sec1_bytes(&public_key).is_ok());
        assert_eq!(
            verify_p256_prehash(&public_key, &signature.to_bytes(), &prehash),
            Err("Invalid P-256 public key".to_string())
        );
    }

    /// Authenticators don't normalize s, so a high s verifies.
    #[test]
    fn high_s_p256_signatures_verify() {
        let signing_key = P256SigningKey::from_slice(&[7; 32]).unwrap();
        let public_key = signing_key.verifying_key().to_encoded_point(true);
        let prehash = [7; 32];
        let (signature, _) = signing_key.sign_prehash_recoverable(&prehash).unwrap();
        let low_s = signature.normalize_s().unwrap_or(signature);
        let (r, s) = low_s.split_scalars();
        let high_s = P256Signature::from_scalars(r, -s).unwrap();
        assert!(bool::from(high_s.s().is_high()));

        for signature in [low_s, high_s] {
            assert_eq!(
                verify_p256_prehash(public_key.as_bytes(), &signature.to_bytes(), &prehash),
                Ok(())
            );
        }
    }
}
