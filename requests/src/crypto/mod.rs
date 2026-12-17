pub mod eip712;
pub mod ethereum;
pub mod signature;
pub mod webauthn;
#[cfg(any(test, feature = "test_utils"))]
pub mod wire_vectors;
#[cfg(any(test, feature = "test_utils"))]
pub mod wycheproof;

pub(crate) use sha2::Digest;
pub(crate) use sha3::Keccak256;

/// Decodes a SEC1 secp256k1 public key, refusing the compact form. Every secp256k1 key check here
/// decodes through this, not `VerifyingKey::from_sec1_bytes`.
pub(crate) fn secp256k1_verifying_key(public_key: &[u8]) -> Option<k256::ecdsa::VerifyingKey> {
    if is_compact_sec1(public_key) {
        return None;
    }
    k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).ok()
}

/// Decodes a SEC1 P-256 public key, refusing the compact form. Every P-256 key check here decodes
/// through this, not `VerifyingKey::from_sec1_bytes`.
pub(crate) fn p256_verifying_key(public_key: &[u8]) -> Option<p256::ecdsa::VerifyingKey> {
    if is_compact_sec1(public_key) {
        return None;
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).ok()
}

/// Whether `public_key` is in SEC1's compact form, tag 0x05, which RustCrypto decodes and the
/// exchange refuses.
fn is_compact_sec1(public_key: &[u8]) -> bool {
    public_key.first() == Some(&0x05)
}

/// SHA-256 of `parts`, concatenated.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    // Through `Digest`, in case `Sha256` also has inherent methods of the same names.
    let mut hasher = <sha2::Sha256 as Digest>::new();
    for part in parts {
        Digest::update(&mut hasher, part);
    }
    Digest::finalize(hasher).into()
}
