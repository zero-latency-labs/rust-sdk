//! WebAuthn (Passkey / P-256) assertion verification.
//!
//! Verifies WebAuthn `navigator.credentials.get()` assertions using the standard
//! authenticatorData + clientDataJSON + signature format with NIST P-256 (ES256).
//!
//! The challenge is client-generated: `base64url_no_pad(SHA-256(payload))`.
//! No server round-trip is required.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use super::sha256;
use super::signature::verify_p256_prehash;
use crate::master_key::RpIdHash;

/// Verifies a WebAuthn assertion made for the relying party whose ID hashes to `rp_id_hash`.
///
/// # Algorithm
/// 1. Derive expected challenge = `base64url_no_pad(SHA-256(payload))`
/// 2. Parse clientDataJSON, verify `type == "webauthn.get"`, verify challenge matches
/// 3. Parse authenticatorData: verify rpIdHash matches `rp_id_hash`, verify UP flag set
/// 4. Compute message = `SHA-256(authenticatorData || SHA-256(clientDataJSON))`
/// 5. Verify P-256 signature
#[inline]
pub fn verify_webauthn_assertion(
    public_key: &[u8],
    signature: &[u8],
    authenticator_data: &[u8],
    client_data_json: &[u8],
    payload: &[u8],
    rp_id_hash: &RpIdHash,
) -> Result<(), String> {
    let message_hash = signed_hash(authenticator_data, client_data_json, payload, rp_id_hash)?;
    verify_p256_prehash(public_key, signature, &message_hash)
}

/// Runs steps 1 to 4 of [`verify_webauthn_assertion`] and returns the hash the authenticator
/// signed.
#[inline]
pub fn signed_hash(
    authenticator_data: &[u8],
    client_data_json: &[u8],
    payload: &[u8],
    rp_id_hash: &RpIdHash,
) -> Result<[u8; 32], String> {
    // 1. Derive expected challenge from payload
    let payload_hash = sha256(&[payload]);
    let expected_challenge = URL_SAFE_NO_PAD.encode(payload_hash);

    // 2. Parse and verify clientDataJSON
    let client_data: serde_json::Value = serde_json::from_slice(client_data_json)
        .map_err(|e| format!("Invalid clientDataJSON: {e}"))?;

    let cd_type = client_data
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or("clientDataJSON missing 'type'")?;
    if cd_type != "webauthn.get" {
        return Err(format!(
            "Invalid clientDataJSON type: expected 'webauthn.get', got '{cd_type}'"
        ));
    }

    let cd_challenge = client_data
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or("clientDataJSON missing 'challenge'")?;
    if cd_challenge != expected_challenge {
        return Err("Challenge mismatch".to_string());
    }

    // 3. Verify authenticatorData
    if authenticator_data.len() < 37 {
        return Err(format!(
            "authenticatorData too short: {} bytes (min 37)",
            authenticator_data.len()
        ));
    }

    if authenticator_data[0..32] != rp_id_hash.0 {
        return Err("rpIdHash mismatch".to_string());
    }

    let flags = authenticator_data[32];
    if flags & 0x01 == 0 {
        return Err("User Present (UP) flag not set".to_string());
    }

    // 4. Compute verification message: SHA-256(authenticatorData || SHA-256(clientDataJSON))
    Ok(sha256(&[authenticator_data, &sha256(&[client_data_json])]))
}

/// Builds a valid WebAuthn assertion over `payload` for tests: the authenticator data, the
/// client data JSON, and the raw `r || s` signature.
#[cfg(any(test, feature = "test_utils"))]
pub fn build_test_assertion(
    signing_key: &p256::ecdsa::SigningKey,
    rp_id: &str,
    payload: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // Build authenticator data
    let rp_id_hash = sha256(&[rp_id.as_bytes()]);
    let flags: u8 = 0x01; // UP flag set
    let sign_count: [u8; 4] = [0, 0, 0, 1];
    let mut authenticator_data = Vec::with_capacity(37);
    authenticator_data.extend_from_slice(&rp_id_hash);
    authenticator_data.push(flags);
    authenticator_data.extend_from_slice(&sign_count);

    // Build clientDataJSON
    let payload_hash = sha256(&[payload]);
    let challenge = URL_SAFE_NO_PAD.encode(payload_hash);
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://{rp_id}"}}"#
    );

    // Compute message hash: SHA-256(authenticatorData || SHA-256(clientDataJSON))
    let message_hash = sha256(&[&authenticator_data, &sha256(&[client_data_json.as_bytes()])]);

    // Sign
    let (sig, _) = signing_key
        .sign_prehash_recoverable(&message_hash)
        .expect("signing should succeed");
    let signature = sig.to_bytes().to_vec();

    (authenticator_data, client_data_json.into_bytes(), signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use primitives::invariant::Pad;

    const RP_ID: &str = "zerolatency.exchange";

    fn test_keypair() -> (SigningKey, Vec<u8>) {
        let signing_key = SigningKey::from_slice(&[1u8; 32]).unwrap();
        let public_key = signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        (signing_key, public_key)
    }

    #[test]
    fn test_valid_assertion() {
        let (signing_key, public_key) = test_keypair();
        let payload = b"test payload data";

        let (auth_data, client_data, signature) =
            build_test_assertion(&signing_key, RP_ID, payload);

        let result = verify_webauthn_assertion(
            &public_key,
            &signature,
            &auth_data,
            &client_data,
            payload,
            &RpIdHash::new(RP_ID),
        );
        assert!(
            result.is_ok(),
            "Valid assertion should verify: {:?}",
            result
        );
    }

    #[test]
    fn test_challenge_mismatch() {
        let (signing_key, public_key) = test_keypair();
        let payload = b"test payload data";

        let (auth_data, _client_data, signature) =
            build_test_assertion(&signing_key, RP_ID, payload);

        // Use different payload for verification
        let wrong_payload = b"different payload";
        let result = verify_webauthn_assertion(
            &public_key,
            &signature,
            &auth_data,
            &_client_data,
            wrong_payload,
            &RpIdHash::new(RP_ID),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Challenge mismatch"));
    }

    #[test]
    fn test_rp_id_mismatch() {
        let (signing_key, public_key) = test_keypair();
        let payload = b"test payload data";

        let (auth_data, client_data, signature) =
            build_test_assertion(&signing_key, "example.com", payload);

        let result = verify_webauthn_assertion(
            &public_key,
            &signature,
            &auth_data,
            &client_data,
            payload,
            &RpIdHash::new(RP_ID),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("rpIdHash mismatch"));
    }

    #[test]
    fn test_up_flag_not_set() {
        let (signing_key, public_key) = test_keypair();
        let payload = b"test payload data";

        let (mut auth_data, client_data, signature) =
            build_test_assertion(&signing_key, RP_ID, payload);

        // Clear UP flag
        auth_data[32] = 0x00;

        let result = verify_webauthn_assertion(
            &public_key,
            &signature,
            &auth_data,
            &client_data,
            payload,
            &RpIdHash::new(RP_ID),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("User Present"));
    }

    #[test]
    fn test_invalid_signature() {
        let (_signing_key, public_key) = test_keypair();
        let payload = b"test payload data";

        let (auth_data, client_data, mut signature) =
            build_test_assertion(&_signing_key, RP_ID, payload);

        // Corrupt signature
        signature[0] ^= 0xFF;

        let result = verify_webauthn_assertion(
            &public_key,
            &signature,
            &auth_data,
            &client_data,
            payload,
            &RpIdHash::new(RP_ID),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_public_key() {
        let (signing_key, _public_key) = test_keypair();
        let payload = b"test payload data";

        let (auth_data, client_data, signature) =
            build_test_assertion(&signing_key, RP_ID, payload);

        let bad_key = [0u8; 33];
        let result = verify_webauthn_assertion(
            &bad_key,
            &signature,
            &auth_data,
            &client_data,
            payload,
            &RpIdHash::new(RP_ID),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid P-256 public key"));
    }

    #[test]
    fn test_authenticator_data_too_short() {
        let (_signing_key, public_key) = test_keypair();
        let payload = b"test payload data";

        let (_auth_data, client_data, signature) =
            build_test_assertion(&_signing_key, RP_ID, payload);

        let short_auth_data = [0u8; 10];
        let result = verify_webauthn_assertion(
            &public_key,
            &signature,
            &short_auth_data,
            &client_data,
            payload,
            &RpIdHash::new(RP_ID),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("too short"));
    }

    #[test]
    fn test_passkey_auth_roundtrip() {
        use crate::master_key::{
            PASSKEY_AUTHENTICATOR_DATA_MAX, PASSKEY_CLIENT_DATA_JSON_MAX, PasskeyAuth,
        };

        let (signing_key, public_key) = test_keypair();
        let payload = b"roundtrip test";

        let (auth_data, client_data, signature) =
            build_test_assertion(&signing_key, RP_ID, payload);

        // Build PasskeyAuth struct
        let mut pk = [0u8; 33];
        pk.copy_from_slice(&public_key);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&signature);
        let mut ad_buf = [0u8; PASSKEY_AUTHENTICATOR_DATA_MAX];
        ad_buf[..auth_data.len()].copy_from_slice(&auth_data);
        let mut cd_buf = [0u8; PASSKEY_CLIENT_DATA_JSON_MAX];
        cd_buf[..client_data.len()].copy_from_slice(&client_data);

        let auth = PasskeyAuth {
            public_key: pk,
            signature: sig,
            authenticator_data: ad_buf,
            authenticator_data_len: auth_data.len() as u8,
            client_data_json: cd_buf,
            client_data_json_len: (client_data.len() as u16).to_le_bytes(),
            _pad: Pad::ZERO,
        };

        // Verify using the PasskeyAuth method
        let result = auth.verify(payload, &RpIdHash::new(RP_ID));
        assert!(result.is_ok(), "PasskeyAuth roundtrip failed: {:?}", result);
    }
}
