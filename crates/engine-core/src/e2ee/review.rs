//! Cryptographically signed human review envelopes (`dynodoc.history-review\0v1\0`).
//!
//! In private projects (`sealed` or `zk_delta_only`), branch approvals are bound by an
//! Ed25519 signature from an active human member key registered in the membership log,
//! defeating forged approvals even from a compromised server.
//!
//! Without `local` (the WebAssembly build) the canonical envelope validation and signing
//! bytes still build so browsers sign with Web Crypto.

use super::{canonical, unhex, Error};
#[cfg(feature = "local")]
use super::{public_hex, sign, verify};
use crate::repository::valid_branch;
use crate::shared_checkpoint::Address;
#[cfg(feature = "local")]
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const REVIEW_VERSION: u8 = 1;
pub const REVIEW_DOMAIN: &[u8] = b"dynodoc.history-review\0v1\0";

/// Canonical review approval/change-request payload signed by a human reviewer's device key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewEnvelope {
    pub version: u8,
    pub project: Uuid,
    pub branch: String,
    pub candidate: Address,
    pub expected_generation: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_commit: Option<Address>,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_set: Option<String>,
    /// Lowercase hex Ed25519 public key of the human reviewer.
    pub reviewer_key: String,
}

/// A canonical [`ReviewEnvelope`] paired with its lowercase-hex Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReview {
    pub review: ReviewEnvelope,
    pub signature: String,
}

impl ReviewEnvelope {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != REVIEW_VERSION {
            return Err(Error::Unsupported("review envelope version"));
        }
        if self.project.is_nil()
            || !valid_branch(&self.branch)
            || !matches!(self.decision.as_str(), "approve" | "request_changes")
            || self.expected_generation < 0
            || (self.expected_generation == 0) != self.expected_commit.is_none()
        {
            return Err(Error::Malformed("review envelope"));
        }
        if let Some(res) = &self.resolution_set {
            unhex::<32>(res, "resolution set")?;
        }
        unhex::<32>(&self.reviewer_key, "reviewer key")?;
        Ok(())
    }

    /// The exact domain-separated bytes signed by the reviewer's Ed25519 key.
    pub fn signing_message(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok([REVIEW_DOMAIN, &canonical(self)?].concat())
    }
}

#[cfg(feature = "local")]
impl SignedReview {
    /// Sign `review` with `key`, filling `review.reviewer_key` with `key`'s public key.
    pub fn sign(mut review: ReviewEnvelope, key: &Ed25519KeyPair) -> Result<Self, Error> {
        review.reviewer_key = public_hex(key);
        let msg = review.signing_message()?;
        let signature = sign(key, &msg);
        Ok(Self { review, signature })
    }

    /// Verify envelope structure and Ed25519 signature under `review.reviewer_key`.
    pub fn verify(&self) -> Result<(), Error> {
        let msg = self.review.signing_message()?;
        verify(&self.review.reviewer_key, &msg, &self.signature)
    }
}

#[cfg(all(test, feature = "local"))]
mod tests {
    use super::*;

    fn sample_envelope() -> ReviewEnvelope {
        ReviewEnvelope {
            version: REVIEW_VERSION,
            project: Uuid::from_u128(101),
            branch: "main".into(),
            candidate: Address::try_from("aa".repeat(32)).unwrap(),
            expected_generation: 3,
            expected_commit: Some(Address::try_from("bb".repeat(32)).unwrap()),
            decision: "approve".into(),
            resolution_set: Some("cc".repeat(32)),
            reviewer_key: String::new(),
        }
    }

    #[test]
    fn signed_review_round_trips_and_rejects_any_field_tampering() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[0x31; 32]).unwrap();
        let signed = SignedReview::sign(sample_envelope(), &key).unwrap();
        signed.verify().unwrap();

        // Tampering with every single bound field must fail verification.
        let mut cases = Vec::new();
        let mut c = signed.clone();
        c.review.project = Uuid::from_u128(102);
        cases.push(c);
        let mut c = signed.clone();
        c.review.branch = "release".into();
        cases.push(c);
        let mut c = signed.clone();
        c.review.candidate = Address::try_from("dd".repeat(32)).unwrap();
        cases.push(c);
        let mut c = signed.clone();
        c.review.expected_generation = 4;
        cases.push(c);
        let mut c = signed.clone();
        c.review.expected_commit = Some(Address::try_from("ee".repeat(32)).unwrap());
        cases.push(c);
        let mut c = signed.clone();
        c.review.decision = "request_changes".into();
        cases.push(c);
        let mut c = signed.clone();
        c.review.resolution_set = None;
        cases.push(c);
        let mut c = signed.clone();
        c.review.reviewer_key = "11".repeat(32);
        cases.push(c);
        let mut c = signed.clone();
        c.signature = "00".repeat(64);
        cases.push(c);

        for tampered in cases {
            assert!(tampered.verify().is_err());
        }
    }

    #[test]
    fn generation_zero_requires_no_expected_commit() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[0x32; 32]).unwrap();
        let mut env = sample_envelope();
        env.expected_generation = 0;
        env.expected_commit = None;
        let signed = SignedReview::sign(env, &key).unwrap();
        signed.verify().unwrap();

        let mut bad = sample_envelope();
        bad.expected_generation = 0;
        assert!(SignedReview::sign(bad, &key).is_err());
    }
}
