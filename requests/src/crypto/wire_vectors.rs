//! Golden signing vectors: request payloads, and the signatures over them, that every client and
//! verifier must agree on byte for byte. The Rust SDK writes them, in `sdk/src/wire_vectors.rs`;
//! the exchange checks them. Every byte string is hex.
//!
//! Every key signs deterministically: Ed25519 by definition, and secp256k1 and P-256 with RFC 6979
//! nonces. A signer that does the same reproduces each signature here exactly; one that adds
//! entropy to its ECDSA nonces makes different signatures, as valid, and should compare digests
//! and verify instead.
//!
//! The add-passkey request's proof is a WebAuthn assertion as `build_test_assertion` builds it.
//! Its authenticator data and client data JSON are in the payload; a signer reproducing the
//! payload from the secrets takes those two byte strings from there and signs them with the
//! passkey.

use serde::{Deserialize, Serialize};

/// The vectors' file, for the test that rewrites it.
pub const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/wire.json");

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct WireVectors {
    #[serde(with = "hex::serde")]
    pub domain_separator: [u8; 32],
    /// Every vector's request id, a UUIDv7.
    #[serde(with = "hex::serde")]
    pub request_id: [u8; 16],
    #[serde(with = "hex::serde")]
    pub session_secret: [u8; 32],
    #[serde(with = "hex::serde")]
    pub session_public_key: [u8; 32],
    #[serde(with = "hex::serde")]
    pub master_secret: [u8; 32],
    /// SEC1 compressed.
    #[serde(with = "hex::serde")]
    pub master_public_key: [u8; 33],
    /// The secp256k1 key the add-key requests add, which signs their proof that it is held.
    #[serde(with = "hex::serde")]
    pub added_master_secret: [u8; 32],
    #[serde(with = "hex::serde")]
    pub added_master_public_key: [u8; 33],
    /// The passkey the add-passkey request adds, which signs its WebAuthn proof that it is held.
    #[serde(with = "hex::serde")]
    pub added_passkey_secret: [u8; 32],
    /// SEC1 compressed.
    #[serde(with = "hex::serde")]
    pub added_passkey_public_key: [u8; 33],
    /// The WebAuthn relying party the passkey's proof names.
    pub rp_id: String,
    pub session_signed: Vec<SessionSigned>,
    pub master_signed: Vec<MasterSigned>,
}

/// A request signed by the session key.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct SessionSigned {
    pub name: String,
    pub request_type: u16,
    #[serde(with = "hex::serde")]
    pub payload: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub signature: [u8; 64],
    /// The bytes the API takes: the payload, the public key, then the signature.
    #[serde(with = "hex::serde")]
    pub frame: Vec<u8>,
}

/// A request signed by the secp256k1 master key over its EIP-712 digest.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct MasterSigned {
    pub name: String,
    pub request_type: u16,
    #[serde(with = "hex::serde")]
    pub payload: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub struct_hash: [u8; 32],
    #[serde(with = "hex::serde")]
    pub digest: [u8; 32],
    /// `r || s`, with s low.
    #[serde(with = "hex::serde")]
    pub signature: [u8; 64],
    /// The bytes the API takes: the payload, the public key, the signature, then 7 zero bytes.
    #[serde(with = "hex::serde")]
    pub frame: Vec<u8>,
}

/// The checked-in vectors.
pub fn load() -> WireVectors {
    serde_json::from_str(include_str!("../../testdata/wire.json")).expect("the wire vectors parse")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use strum::VariantArray;

    use super::*;
    use crate::requests::{HEADER_SIZE, Header, RequestType, SignatureType};

    /// A new request type fails this until it has a vector. Only a passkey signs the excluded
    /// ones, in a browser, with random nonces.
    #[test]
    fn every_request_type_a_client_key_signs_has_a_vector() {
        let vectors = load();
        let covered: BTreeSet<u16> = vectors
            .session_signed
            .iter()
            .map(|vector| vector.request_type)
            .chain(
                vectors
                    .master_signed
                    .iter()
                    .map(|vector| vector.request_type),
            )
            .collect();
        let passkey_only = [
            RequestType::CreatePasskeyAccount,
            RequestType::AddScopedPasskeyMasterKey,
            RequestType::RevokeScopedPasskeyMasterKey,
        ];
        let missing: Vec<_> = RequestType::VARIANTS
            .iter()
            .filter(|ty| !passkey_only.contains(ty) && !covered.contains(&(**ty as u16)))
            .collect();
        assert!(missing.is_empty(), "no vector for {missing:?}");
    }

    #[test]
    fn names_are_unique() {
        let vectors = load();
        let mut names = BTreeSet::new();
        for name in vectors
            .session_signed
            .iter()
            .map(|vector| &vector.name)
            .chain(vectors.master_signed.iter().map(|vector| &vector.name))
        {
            assert!(names.insert(name), "{name} is repeated");
        }
    }

    /// Each payload's header names the vector's request type and its key's signature type, and
    /// its request id is the vectors' one.
    #[test]
    fn headers_match() {
        let vectors = load();
        let session = vectors.session_signed.iter().map(|vector| {
            let signature_type = SignatureType::Ed25519;
            (
                &vector.name,
                vector.request_type,
                signature_type,
                &vector.payload,
            )
        });
        let master = vectors.master_signed.iter().map(|vector| {
            let signature_type = SignatureType::Secp256k1;
            (
                &vector.name,
                vector.request_type,
                signature_type,
                &vector.payload,
            )
        });
        for (name, request_type, signature_type, payload) in session.chain(master) {
            let header = Header::read(&payload[..HEADER_SIZE]).expect("a payload has a header");
            assert_eq!(header.request_type as u16, request_type, "{name}");
            assert_eq!(header.signature_type, signature_type, "{name}");
            assert_eq!(
                payload[HEADER_SIZE..HEADER_SIZE + 16],
                vectors.request_id,
                "{name}"
            );
        }
    }
}
