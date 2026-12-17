//! Wycheproof's Ed25519 and ECDSA vectors, in the forms this crate's verifiers take. The ECDSA
//! vectors are secp256k1's and P-256's with SHA-256 and `r || s` signatures.

use std::iter;

use wycheproof::{TestResult, ecdsa, eddsa};

use super::sha256;

/// An Ed25519 case.
pub struct Ed25519Case {
    pub name: String,
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
    pub message: Vec<u8>,
    /// Whether Wycheproof says the signature verifies.
    pub valid: bool,
}

/// An ECDSA case, with the key in SEC1's compressed form and the message hashed.
pub struct EcdsaCase {
    pub name: String,
    pub public_key: [u8; 33],
    pub signature: Vec<u8>,
    pub prehash: [u8; 32],
    /// Whether Wycheproof says the signature verifies.
    pub valid: bool,
}

/// The Ed25519 cases with a 32-byte key and a 64-byte signature. The rest are skipped: the
/// verifiers take fixed-size arrays, so a case of any other length can't be passed to one.
pub fn ed25519() -> Vec<Ed25519Case> {
    let set = eddsa::TestSet::load(eddsa::TestName::Ed25519).expect("Wycheproof's Ed25519 loads");
    set.test_groups
        .iter()
        .flat_map(|group| group.tests.iter().map(move |test| (group, test)))
        .filter_map(|(group, test)| {
            Some(Ed25519Case {
                public_key: group.key.pk.as_ref().try_into().ok()?,
                signature: test.sig.as_ref().try_into().ok()?,
                message: test.msg.to_vec(),
                valid: valid(test.tc_id, &test.result),
                name: name(test.tc_id, &test.comment),
            })
        })
        .collect()
}

/// The secp256k1 cases, each with a high s followed by a twin with s negated. k256 rejects a high s
/// before any curve arithmetic, so on its own such a case never reaches the edge case it was
/// written for. Negating s negates R without moving its x, so the twin keeps Wycheproof's verdict
/// and does reach the edge case.
pub fn secp256k1() -> Vec<EcdsaCase> {
    ecdsa_cases(ecdsa::TestName::EcdsaSecp256k1Sha256P1363)
        .into_iter()
        .flat_map(|case| {
            let twin = k256::ecdsa::Signature::from_slice(&case.signature)
                .ok()
                .and_then(|signature| signature.normalize_s())
                .map(|low_s| EcdsaCase {
                    name: format!("{}, s negated", case.name),
                    public_key: case.public_key,
                    signature: low_s.to_vec(),
                    prehash: case.prehash,
                    valid: case.valid,
                });
            iter::once(case).chain(twin)
        })
        .collect()
}

/// The P-256 cases.
pub fn p256() -> Vec<EcdsaCase> {
    ecdsa_cases(ecdsa::TestName::EcdsaSecp256r1Sha256P1363)
}

fn ecdsa_cases(set: ecdsa::TestName) -> Vec<EcdsaCase> {
    let set = ecdsa::TestSet::load(set).expect("Wycheproof's ECDSA set loads");
    set.test_groups
        .iter()
        .flat_map(|group| group.tests.iter().map(move |test| (group, test)))
        .map(|(group, test)| {
            // SEC1's uncompressed form: 0x04, x, then y.
            let uncompressed: &[u8] = group.key.key.as_ref();
            let mut public_key = [0; 33];
            public_key[0] = 0x02 | (uncompressed[64] & 1);
            public_key[1..].copy_from_slice(&uncompressed[1..33]);
            EcdsaCase {
                public_key,
                signature: test.sig.to_vec(),
                prehash: sha256(&[&test.msg]),
                valid: valid(test.tc_id, &test.result),
                name: name(test.tc_id, &test.comment),
            }
        })
        .collect()
}

fn valid(id: usize, result: &TestResult) -> bool {
    match result {
        TestResult::Valid => true,
        TestResult::Invalid => false,
        TestResult::Acceptable => panic!("Wycheproof test {id} is only acceptable"),
    }
}

fn name(id: usize, comment: &str) -> String {
    format!("Wycheproof test {id} ({comment})")
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::Signature as Secp256k1Signature;
    use k256::elliptic_curve::scalar::IsHigh;

    use super::*;
    use crate::crypto::ethereum::verify_secp256k1_prehash;
    use crate::crypto::signature::verify_p256_prehash;

    /// Fails naming each case whose verdict differs from the expected one.
    fn assert_verdicts<C>(
        cases: &[C],
        name: impl Fn(&C) -> &str,
        expected: impl Fn(&C) -> bool,
        actual: impl Fn(&C) -> bool,
    ) {
        let differing: Vec<_> = cases
            .iter()
            .filter(|case| expected(case) != actual(case))
            .map(|case| format!("{}: expected {}", name(case), expected(case)))
            .collect();
        assert!(differing.is_empty(), "{}", differing.join("\n"));
    }

    /// Wycheproof accepts a high s, which k256 rejects.
    #[test]
    fn secp256k1_matches_wycheproof_but_for_high_s() {
        let cases = secp256k1();
        // 252, and the 80 twins: 72 of valid cases, 8 of invalid ones whose r and s are in range.
        assert_eq!(cases.len(), 332);
        assert_verdicts(
            &cases,
            |case| &case.name,
            |case| {
                let high_s = Secp256k1Signature::from_slice(&case.signature)
                    .is_ok_and(|signature| signature.s().is_high().into());
                case.valid && !high_s
            },
            |case| {
                verify_secp256k1_prehash(&case.public_key, &case.signature, &case.prehash).is_ok()
            },
        );
    }

    #[test]
    fn p256_matches_wycheproof() {
        let cases = p256();
        assert_eq!(cases.len(), 262);
        assert_verdicts(
            &cases,
            |case| &case.name,
            |case| case.valid,
            |case| verify_p256_prehash(&case.public_key, &case.signature, &case.prehash).is_ok(),
        );
    }
}
