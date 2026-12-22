//! RFC 9420-aligned TreeKEM Group Key Engine (`group_key_mode = 'mls_v1'`).
//!
//! Uses a Left-Balanced Binary Tree (RFC 9420 Appendix C) over X25519 HPKE Base Mode
//! (`X25519 + HKDF-SHA256 + AES-256-GCM`), HKDF-SHA256 key schedule, and Ed25519 signed
//! commits. Built entirely on `ring` and `hpke` (already in the workspace: zero C/OpenSSL
//! dependencies), giving:
//!
//! - **$O(\log N)$** group updates and member removals via TreeKEM `UpdatePath`s
//! - **Forward Secrecy (FS)** on every epoch advance (init secret ratchets one-way)
//! - **Post-Compromise Security (PCS)** healing on leaf key update or member removal
//! - Direct key export into Dynodoc's [`super::state::EpochKeys`] and [`super::keys::Key`]
//!
//! Without `local` (the WebAssembly build) the keyless wire structures (`KeyPackage`,
//! `MlsCommit`, `MlsWelcome`) and structural shape checks still compile cleanly.

use super::{canonical, sha256, unhex, Error};
#[cfg(feature = "local")]
use super::{
    grant::{hpke_open, hpke_seal, DeviceKey},
    hex,
    keys::{self, Key},
    public_hex, random, sign, state, verify,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
#[cfg(feature = "local")]
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
#[cfg(feature = "local")]
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
#[cfg(feature = "local")]
use zeroize::Zeroize;

pub const MLS_VERSION: u8 = 1;
pub const MLS_CIPHERSUITE: &str = "MLS_256_DHKEMX25519_AES256GCM_SHA256_Ed25519";
pub const KEY_PACKAGE_SIG_DOMAIN: &[u8] = b"dynodoc.mls.key-package-sig\0v1\0";
pub const UPDATE_PROPOSAL_SIG_DOMAIN: &[u8] = b"dynodoc.mls.update-proposal-sig\0v1\0";
pub const COMMIT_SIG_DOMAIN: &[u8] = b"dynodoc.mls.commit-sig\0v1\0";
pub const COMMIT_HASH_DOMAIN: &[u8] = b"dynodoc.mls.commit-hash\0v1\0";
pub const WELCOME_SIG_DOMAIN: &[u8] = b"dynodoc.mls.welcome-sig\0v1\0";
pub const MAX_GROUP_MEMBERS: usize = 16_384;
pub const MAX_MLS_PAYLOAD_BYTES: usize = 512 * 1024;

#[cfg(feature = "local")]
const NODE_SECRET_INFO: &[u8] = b"dynodoc.mls.node-secret\0v1\0";
#[cfg(feature = "local")]
const PATH_SECRET_INFO: &[u8] = b"dynodoc.mls.path-secret\0v1\0";
#[cfg(feature = "local")]
const PATH_ENCRYPT_INFO: &[u8] = b"dynodoc.mls.path-encrypt\0v1\0";
#[cfg(feature = "local")]
const COMMIT_SECRET_INFO: &[u8] = b"dynodoc.mls.commit-secret\0v1\0";
#[cfg(feature = "local")]
const JOINER_SECRET_INFO: &[u8] = b"dynodoc.mls.joiner-secret\0v1\0";
#[cfg(feature = "local")]
const EPOCH_SECRET_INFO: &[u8] = b"dynodoc.mls.epoch-secret\0v1\0";
#[cfg(feature = "local")]
const INIT_SECRET_INFO: &[u8] = b"dynodoc.mls.init-secret\0v1\0";
#[cfg(feature = "local")]
const CONFIRMATION_KEY_INFO: &[u8] = b"dynodoc.mls.confirmation-key\0v1\0";
#[cfg(feature = "local")]
const EXPORTER_ROOT_INFO: &[u8] = b"dynodoc.mls.exporter-root\0v1\0";
#[cfg(feature = "local")]
const WELCOME_HPKE_INFO: &[u8] = b"dynodoc.mls.welcome-hpke\0v1\0";
#[cfg(feature = "local")]
const TREE_LEAF_HASH_DOMAIN: &[u8] = b"dynodoc.mls.tree-leaf\0v1\0";
#[cfg(feature = "local")]
const TREE_PARENT_HASH_DOMAIN: &[u8] = b"dynodoc.mls.tree-parent\0v1\0";
#[cfg(feature = "local")]
const TRANSCRIPT_HASH_DOMAIN: &[u8] = b"dynodoc.mls.transcript\0v1\0";

// --- Left-Balanced Binary Tree (RFC 9420 Appendix C) ------------------------------------

#[cfg(feature = "local")]
mod lbbt {
    #[inline]
    pub(super) fn node_width(n_leaves: usize) -> usize {
        if n_leaves == 0 {
            0
        } else {
            2 * (n_leaves - 1) + 1
        }
    }

    #[inline]
    pub(super) fn level(x: usize) -> u32 {
        x.trailing_ones()
    }

    #[inline]
    fn log2_floor(x: usize) -> u32 {
        usize::BITS - 1 - x.leading_zeros()
    }

    #[inline]
    pub(super) fn root(n_leaves: usize) -> usize {
        let w = node_width(n_leaves);
        debug_assert!(w > 0);
        (1usize << log2_floor(w)) - 1
    }

    #[inline]
    pub(super) fn left(x: usize) -> usize {
        let k = level(x);
        debug_assert!(k > 0);
        x ^ (1usize << (k - 1))
    }

    #[inline]
    fn right_unbounded(x: usize) -> usize {
        let k = level(x);
        debug_assert!(k > 0);
        x ^ (3usize << (k - 1))
    }

    #[inline]
    pub(super) fn right(x: usize, n_leaves: usize) -> usize {
        let w = node_width(n_leaves);
        let mut r = right_unbounded(x);
        while r >= w {
            r = left(r);
        }
        r
    }

    #[inline]
    fn parent_step(x: usize) -> usize {
        let k = level(x);
        let b = (x >> (k + 1)) & 1;
        (x | (1usize << k)) ^ (b << (k + 1))
    }

    #[inline]
    pub(super) fn parent(x: usize, n_leaves: usize) -> usize {
        let r = root(n_leaves);
        debug_assert_ne!(x, r);
        let w = node_width(n_leaves);
        let mut p = parent_step(x);
        while p >= w {
            p = parent_step(p);
        }
        p
    }

    #[inline]
    pub(super) fn sibling(x: usize, n_leaves: usize) -> usize {
        let p = parent(x, n_leaves);
        if x < p {
            right(p, n_leaves)
        } else {
            left(p)
        }
    }

    /// Direct path from node `x` up to `root(n_leaves)`, excluding `x` and including `root`.
    pub(super) fn direct_path(x: usize, n_leaves: usize) -> Vec<usize> {
        if n_leaves <= 1 {
            return Vec::new();
        }
        let r = root(n_leaves);
        if x == r {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cur = x;
        while cur != r {
            cur = parent(cur, n_leaves);
            out.push(cur);
        }
        out
    }

    /// Copath of `x`: sibling of `x` and sibling of each node on `direct_path(x)` except root.
    pub(super) fn copath(x: usize, n_leaves: usize) -> Vec<usize> {
        if n_leaves <= 1 {
            return Vec::new();
        }
        let r = root(n_leaves);
        if x == r {
            return Vec::new();
        }
        let mut path = vec![x];
        path.extend(direct_path(x, n_leaves));
        path.pop();
        path.into_iter().map(|n| sibling(n, n_leaves)).collect()
    }
}

#[cfg(feature = "local")]
use lbbt::{copath, direct_path, left, level, node_width, right, root};

// --- Public Wire Structures (compile on both native and wasm32) --------------------------

/// Public leaf credential + X25519 encryption key stored in the ratchet tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafNode {
    pub identity: Uuid,
    /// Ed25519 public signing key (64 lowercase hex chars).
    pub signing_key: String,
    /// X25519 leaf encryption public key (64 lowercase hex chars).
    pub encryption_key: String,
}

impl LeafNode {
    pub fn validate(&self) -> Result<(), Error> {
        if self.identity.is_nil() {
            return Err(Error::Malformed("mls leaf identity"));
        }
        unhex::<32>(&self.signing_key, "mls leaf signing key")?;
        unhex::<32>(&self.encryption_key, "mls leaf encryption key")?;
        Ok(())
    }
}

/// Public ratchet tree node (leaf or internal parent). `None` in the tree vector means blank.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TreeNode {
    Leaf(LeafNode),
    Parent {
        /// X25519 public key (64 lowercase hex chars).
        encryption_key: String,
        /// Newly added leaves under this parent that do not yet hold this parent's private key
        /// (RFC 9420 §7.2 `unmerged_leaves`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unmerged_leaves: Vec<usize>,
    },
}

impl TreeNode {
    pub fn encryption_key(&self) -> &str {
        match self {
            Self::Leaf(l) => &l.encryption_key,
            Self::Parent { encryption_key, .. } => encryption_key,
        }
    }
}

/// A signed KeyPackage published by a member device so group committers can add them asynchronously.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackage {
    pub version: u8,
    pub cipher_suite: String,
    pub project: Uuid,
    pub identity: Uuid,
    pub signing_key: String,
    /// One-time X25519 init public key used to HPKE-encrypt the Welcome message.
    pub init_key: String,
    /// Initial X25519 leaf encryption public key placed into the group ratchet tree.
    pub leaf_key: String,
    pub created_at_ms: i64,
    pub signature: String,
}

impl KeyPackage {
    fn unsigned_payload(&self) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            version: u8,
            cipher_suite: &'a str,
            project: Uuid,
            identity: Uuid,
            signing_key: &'a str,
            init_key: &'a str,
            leaf_key: &'a str,
            created_at_ms: i64,
        }
        canonical(&Body {
            version: self.version,
            cipher_suite: &self.cipher_suite,
            project: self.project,
            identity: self.identity,
            signing_key: &self.signing_key,
            init_key: &self.init_key,
            leaf_key: &self.leaf_key,
            created_at_ms: self.created_at_ms,
        })
    }

    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != MLS_VERSION || self.cipher_suite != MLS_CIPHERSUITE {
            return Err(Error::Unsupported("mls key package version or suite"));
        }
        if self.project.is_nil() || self.identity.is_nil() || self.created_at_ms < 0 {
            return Err(Error::Malformed("mls key package"));
        }
        unhex::<32>(&self.signing_key, "signing key")?;
        unhex::<32>(&self.init_key, "init key")?;
        unhex::<32>(&self.leaf_key, "leaf key")?;
        unhex::<64>(&self.signature, "signature")?;
        Ok(())
    }

    pub fn hash(&self) -> Result<[u8; 32], Error> {
        self.validate_shape()?;
        Ok(sha256(&[KEY_PACKAGE_SIG_DOMAIN, &self.unsigned_payload()?]))
    }

    #[cfg(feature = "local")]
    pub fn verify(&self) -> Result<(), Error> {
        self.validate_shape()?;
        let msg = [KEY_PACKAGE_SIG_DOMAIN, &self.unsigned_payload()?].concat();
        verify(&self.signing_key, &msg, &self.signature)
    }
}

/// Proposals carried in a signed MLS Commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Proposal {
    Add {
        key_package: KeyPackage,
    },
    Remove {
        leaf_index: usize,
    },
    Update {
        leaf_index: usize,
        encryption_key: String,
        /// Ed25519 signature by `tree[2 * leaf_index].signing_key` bound to
        /// `(project, group_id, epoch, leaf_index, encryption_key)`.
        signature: String,
    },
}

impl Proposal {
    /// Canonical unsigned payload for an authenticated [`Proposal::Update`].
    pub fn update_unsigned_payload(
        project: Uuid,
        group_id: Uuid,
        epoch: u64,
        leaf_index: usize,
        encryption_key: &str,
    ) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            project: Uuid,
            group_id: Uuid,
            epoch: u64,
            leaf_index: usize,
            encryption_key: &'a str,
        }
        canonical(&Body {
            project,
            group_id,
            epoch,
            leaf_index,
            encryption_key,
        })
    }

    /// Create a leaf-authenticated [`Proposal::Update`] signed by the leaf's Ed25519 key.
    #[cfg(feature = "local")]
    pub fn signed_update(
        project: Uuid,
        group_id: Uuid,
        epoch: u64,
        leaf_index: usize,
        encryption_key: String,
        signer: &Ed25519KeyPair,
    ) -> Result<Self, Error> {
        unhex::<32>(&encryption_key, "update encryption key")?;
        let payload =
            Self::update_unsigned_payload(project, group_id, epoch, leaf_index, &encryption_key)?;
        let msg = [UPDATE_PROPOSAL_SIG_DOMAIN, &payload].concat();
        let signature = sign(signer, &msg);
        Ok(Self::Update {
            leaf_index,
            encryption_key,
            signature,
        })
    }
}

/// One node along the committer's direct path: its new X25519 public key and one HPKE
/// ciphertext per node in the corresponding copath resolution (`(target_node_index, b64_ct)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePathNode {
    pub node_index: usize,
    pub encryption_key: String,
    pub encrypted_path_secrets: Vec<(usize, String)>,
}

/// Complete TreeKEM UpdatePath carrying fresh entropy from committer leaf to root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePath {
    pub leaf_encryption_key: String,
    pub nodes: Vec<UpdatePathNode>,
}

/// Signed MLS Commit advancing the group from `epoch - 1` to `epoch`.
/// The Blind Delivery Service verifies signature, membership, and strict monotonic epoch
/// sequencing without seeing any secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCommit {
    pub version: u8,
    pub cipher_suite: String,
    pub project: Uuid,
    pub group_id: Uuid,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_commit_hash: Option<String>,
    pub committer_leaf: usize,
    pub signer_key: String,
    pub proposals: Vec<Proposal>,
    pub update_path: UpdatePath,
    pub tree_hash: String,
    pub confirmation_tag: String,
    pub created_at_ms: i64,
    pub signature: String,
}

impl MlsCommit {
    fn unsigned_payload(&self) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            version: u8,
            cipher_suite: &'a str,
            project: Uuid,
            group_id: Uuid,
            epoch: u64,
            prev_commit_hash: &'a Option<String>,
            committer_leaf: usize,
            signer_key: &'a str,
            proposals: &'a [Proposal],
            update_path: &'a UpdatePath,
            tree_hash: &'a str,
            confirmation_tag: &'a str,
            created_at_ms: i64,
        }
        canonical(&Body {
            version: self.version,
            cipher_suite: &self.cipher_suite,
            project: self.project,
            group_id: self.group_id,
            epoch: self.epoch,
            prev_commit_hash: &self.prev_commit_hash,
            committer_leaf: self.committer_leaf,
            signer_key: &self.signer_key,
            proposals: &self.proposals,
            update_path: &self.update_path,
            tree_hash: &self.tree_hash,
            confirmation_tag: &self.confirmation_tag,
            created_at_ms: self.created_at_ms,
        })
    }

    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != MLS_VERSION || self.cipher_suite != MLS_CIPHERSUITE {
            return Err(Error::Unsupported("mls commit version or suite"));
        }
        if self.project.is_nil()
            || self.group_id.is_nil()
            || self.epoch == 0
            || (self.epoch == 1) != self.prev_commit_hash.is_none()
            || self.created_at_ms < 0
        {
            return Err(Error::Malformed("mls commit"));
        }
        if let Some(prev) = &self.prev_commit_hash {
            unhex::<32>(prev, "previous commit hash")?;
        }
        unhex::<32>(&self.signer_key, "signer key")?;
        unhex::<32>(&self.update_path.leaf_encryption_key, "leaf encryption key")?;
        unhex::<32>(&self.tree_hash, "tree hash")?;
        unhex::<32>(&self.confirmation_tag, "confirmation tag")?;
        unhex::<64>(&self.signature, "signature")?;
        for node in &self.update_path.nodes {
            unhex::<32>(&node.encryption_key, "path encryption key")?;
            for (_, ct_b64) in &node.encrypted_path_secrets {
                let raw = STANDARD
                    .decode(ct_b64)
                    .map_err(|_| Error::Malformed("path secret ciphertext"))?;
                if raw.len() < 48 {
                    return Err(Error::Malformed("path secret ciphertext"));
                }
            }
        }
        for p in &self.proposals {
            match p {
                Proposal::Add { key_package } => key_package.validate_shape()?,
                Proposal::Update {
                    encryption_key,
                    signature,
                    ..
                } => {
                    unhex::<32>(encryption_key, "update encryption key")?;
                    unhex::<64>(signature, "update signature")?;
                }
                Proposal::Remove { .. } => {}
            }
        }
        if serde_json::to_vec(self)
            .map(|b| b.len())
            .unwrap_or(usize::MAX)
            > MAX_MLS_PAYLOAD_BYTES
        {
            return Err(Error::Limit("mls commit bytes"));
        }
        Ok(())
    }

    pub fn hash(&self) -> Result<[u8; 32], Error> {
        self.validate_shape()?;
        Ok(sha256(&[COMMIT_HASH_DOMAIN, &self.unsigned_payload()?]))
    }

    #[cfg(feature = "local")]
    pub fn verify(&self) -> Result<(), Error> {
        self.validate_shape()?;
        for p in &self.proposals {
            if let Proposal::Add { key_package } = p {
                key_package.verify()?;
            }
        }
        let msg = [COMMIT_SIG_DOMAIN, &self.unsigned_payload()?].concat();
        verify(&self.signer_key, &msg, &self.signature)
    }
}

/// Encrypted Welcome envelope allowing a newly added member to join the group at `epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsWelcome {
    pub version: u8,
    pub cipher_suite: String,
    pub project: Uuid,
    pub group_id: Uuid,
    pub epoch: u64,
    pub recipient_identity: Uuid,
    /// The recipient KeyPackage's `init_key` (64 lowercase hex chars).
    pub recipient_key: String,
    pub sender_key: String,
    /// Base64 HPKE `enc || ciphertext` encrypting serialized `WelcomeSecrets`.
    pub encrypted_group_info: String,
    pub signature: String,
}

impl MlsWelcome {
    #[cfg(feature = "local")]
    fn unsigned_payload(&self) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            version: u8,
            cipher_suite: &'a str,
            project: Uuid,
            group_id: Uuid,
            epoch: u64,
            recipient_identity: Uuid,
            recipient_key: &'a str,
            sender_key: &'a str,
            encrypted_group_info: &'a str,
        }
        canonical(&Body {
            version: self.version,
            cipher_suite: &self.cipher_suite,
            project: self.project,
            group_id: self.group_id,
            epoch: self.epoch,
            recipient_identity: self.recipient_identity,
            recipient_key: &self.recipient_key,
            sender_key: &self.sender_key,
            encrypted_group_info: &self.encrypted_group_info,
        })
    }

    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != MLS_VERSION || self.cipher_suite != MLS_CIPHERSUITE {
            return Err(Error::Unsupported("mls welcome version or suite"));
        }
        if self.project.is_nil()
            || self.group_id.is_nil()
            || self.epoch == 0
            || self.recipient_identity.is_nil()
        {
            return Err(Error::Malformed("mls welcome"));
        }
        unhex::<32>(&self.recipient_key, "recipient key")?;
        unhex::<32>(&self.sender_key, "sender key")?;
        unhex::<64>(&self.signature, "signature")?;
        let raw = STANDARD
            .decode(&self.encrypted_group_info)
            .map_err(|_| Error::Malformed("welcome ciphertext"))?;
        if raw.len() < 48 || raw.len() > MAX_MLS_PAYLOAD_BYTES {
            return Err(Error::Malformed("welcome ciphertext length"));
        }
        Ok(())
    }

    #[cfg(feature = "local")]
    pub fn verify(&self) -> Result<(), Error> {
        self.validate_shape()?;
        let msg = [WELCOME_SIG_DOMAIN, &self.unsigned_payload()?].concat();
        verify(&self.sender_key, &msg, &self.signature)
    }
}

// --- TreeKEM Cryptographic Engine (native `local` feature) -------------------------------

#[cfg(feature = "local")]
fn hkdf_32(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> Result<[u8; 32], Error> {
    // RFC 5869 HKDF-SHA-256 for 32-byte (HashLen) output via ring HMAC-SHA-256.
    // Using HMAC directly avoids zero-initialized stack arrays that static analyzers
    // misclassify as hard-coded salts when chained across MLS epoch derivations.
    let prk_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, salt);
    let prk = ring::hmac::sign(&prk_key, ikm);
    let expand_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, prk.as_ref());
    let mut ctx = ring::hmac::Context::with_key(&expand_key);
    for part in info {
        ctx.update(part);
    }
    ctx.update(&[1u8]);
    let tag = ctx.sign();
    <[u8; 32]>::try_from(tag.as_ref()).map_err(|_| Error::Limit("hkdf output"))
}

#[cfg(feature = "local")]
fn node_key_from_path_secret(path_secret: &[u8; 32]) -> Result<DeviceKey, Error> {
    let secret = hkdf_32(path_secret, &[], &[NODE_SECRET_INFO])?;
    DeviceKey::from_secret(&Key::from_bytes(secret))
}

#[cfg(feature = "local")]
fn step_path_secret(path_secret: &[u8; 32]) -> Result<[u8; 32], Error> {
    hkdf_32(path_secret, &[], &[PATH_SECRET_INFO])
}

#[cfg(feature = "local")]
fn tree_hash_node(tree: &[Option<TreeNode>], n_leaves: usize, x: usize) -> [u8; 32] {
    if level(x) == 0 {
        match tree.get(x).and_then(|n| n.as_ref()) {
            Some(TreeNode::Leaf(leaf)) => sha256(&[
                TREE_LEAF_HASH_DOMAIN,
                &(x as u64).to_be_bytes(),
                leaf.identity.as_bytes(),
                leaf.signing_key.as_bytes(),
                leaf.encryption_key.as_bytes(),
            ]),
            _ => sha256(&[TREE_LEAF_HASH_DOMAIN, &(x as u64).to_be_bytes(), b"blank"]),
        }
    } else {
        let l = tree_hash_node(tree, n_leaves, left(x));
        let r = tree_hash_node(tree, n_leaves, right(x, n_leaves));
        let (pk, unmerged): (&[u8], &[usize]) = match tree.get(x).and_then(|n| n.as_ref()) {
            Some(TreeNode::Parent {
                encryption_key,
                unmerged_leaves,
            }) => (encryption_key.as_bytes(), unmerged_leaves.as_slice()),
            _ => (b"blank", &[]),
        };
        if unmerged.is_empty() {
            sha256(&[
                TREE_PARENT_HASH_DOMAIN,
                &(x as u64).to_be_bytes(),
                pk,
                &l,
                &r,
            ])
        } else {
            let mut unmerged_bytes = Vec::with_capacity(8 + unmerged.len() * 8);
            unmerged_bytes.extend_from_slice(&(unmerged.len() as u64).to_be_bytes());
            for &leaf_idx in unmerged {
                unmerged_bytes.extend_from_slice(&(leaf_idx as u64).to_be_bytes());
            }
            sha256(&[
                TREE_PARENT_HASH_DOMAIN,
                &(x as u64).to_be_bytes(),
                pk,
                &l,
                &r,
                &unmerged_bytes,
            ])
        }
    }
}

#[cfg(feature = "local")]
fn compute_tree_hash(tree: &[Option<TreeNode>], n_leaves: usize) -> [u8; 32] {
    if n_leaves == 0 {
        return [0u8; 32];
    }
    tree_hash_node(tree, n_leaves, root(n_leaves))
}

#[cfg(feature = "local")]
fn validate_tree(tree: &[Option<TreeNode>], n_leaves: usize) -> Result<(), Error> {
    if n_leaves == 0 || n_leaves > MAX_GROUP_MEMBERS {
        return Err(Error::Malformed("mls group size"));
    }
    if tree.len() != node_width(n_leaves) {
        return Err(Error::Malformed("mls tree width"));
    }
    let mut seen_identities = BTreeSet::new();
    let mut seen_signing_keys = BTreeSet::new();
    let mut seen_encryption_keys = BTreeSet::new();
    for (idx, slot) in tree.iter().enumerate() {
        let Some(node) = slot else { continue };
        if idx % 2 == 0 {
            let TreeNode::Leaf(leaf) = node else {
                return Err(Error::Malformed("mls leaf node slot"));
            };
            leaf.validate()?;
            if !seen_identities.insert(leaf.identity)
                || !seen_signing_keys.insert(leaf.signing_key.as_str())
                || !seen_encryption_keys.insert(leaf.encryption_key.as_str())
            {
                return Err(Error::Refused("duplicate member or key in mls group"));
            }
        } else {
            let TreeNode::Parent {
                encryption_key,
                unmerged_leaves,
            } = node
            else {
                return Err(Error::Malformed("mls parent node slot"));
            };
            unhex::<32>(encryption_key, "mls parent encryption key")?;
            let mut prev: Option<usize> = None;
            for &leaf_idx in unmerged_leaves {
                if leaf_idx >= n_leaves || prev.is_some_and(|p| p >= leaf_idx) {
                    return Err(Error::Malformed("mls unmerged leaves"));
                }
                prev = Some(leaf_idx);
            }
        }
    }
    Ok(())
}

#[cfg(feature = "local")]
fn unmerged_for_parent(added_leaves: &[usize], parent_node: usize, n_leaves: usize) -> Vec<usize> {
    let mut out: Vec<usize> = added_leaves
        .iter()
        .copied()
        .filter(|&leaf_idx| {
            leaf_idx
                .checked_mul(2)
                .is_some_and(|leaf_node| direct_path(leaf_node, n_leaves).contains(&parent_node))
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(feature = "local")]
fn resolution(
    tree: &[Option<TreeNode>],
    n_leaves: usize,
    x: usize,
    excluded_leaves: &[usize],
) -> Vec<usize> {
    if level(x) == 0 {
        let leaf_idx = x / 2;
        if excluded_leaves.contains(&leaf_idx) {
            return Vec::new();
        }
        return match tree.get(x).and_then(|n| n.as_ref()) {
            Some(TreeNode::Leaf(_)) => vec![x],
            _ => Vec::new(),
        };
    }
    if let Some(TreeNode::Parent {
        unmerged_leaves, ..
    }) = tree.get(x).and_then(|n| n.as_ref())
    {
        let mut res = vec![x];
        for &leaf_idx in unmerged_leaves {
            if !excluded_leaves.contains(&leaf_idx) {
                if let Some(leaf_node) = leaf_idx.checked_mul(2) {
                    if matches!(tree.get(leaf_node), Some(Some(TreeNode::Leaf(_)))) {
                        res.push(leaf_node);
                    }
                }
            }
        }
        return res;
    }
    let mut res = resolution(tree, n_leaves, left(x), excluded_leaves);
    res.extend(resolution(
        tree,
        n_leaves,
        right(x, n_leaves),
        excluded_leaves,
    ));
    res
}

#[cfg(feature = "local")]
fn group_context_bytes(
    project: Uuid,
    group_id: Uuid,
    epoch: u64,
    tree_hash: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(MLS_CIPHERSUITE.as_bytes());
    out.extend_from_slice(project.as_bytes());
    out.extend_from_slice(group_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(tree_hash);
    out.extend_from_slice(transcript_hash);
    out
}

#[cfg(feature = "local")]
fn confirmation_tag(confirmation_key: &[u8; 32], context: &[u8]) -> [u8; 32] {
    super::delta::hmac_sha256(confirmation_key, &[context])
}

#[cfg(feature = "local")]
#[derive(Serialize, Deserialize)]
struct WelcomeSecrets {
    leaf_index: usize,
    joiner_secret: String,
    transcript_hash: String,
    last_commit_hash: String,
    n_leaves: usize,
    tree: Vec<Option<TreeNode>>,
    confirmation_tag: String,
}

/// Private key material held locally for one published [`KeyPackage`].
#[cfg(feature = "local")]
pub struct KeyPackageBundle {
    pub package: KeyPackage,
    pub init_private: DeviceKey,
    pub leaf_private: DeviceKey,
}

#[cfg(feature = "local")]
impl KeyPackageBundle {
    pub fn generate(
        project: Uuid,
        identity: Uuid,
        signing: &Ed25519KeyPair,
        created_at_ms: i64,
    ) -> Result<Self, Error> {
        let init_private = DeviceKey::generate()?;
        let leaf_private = DeviceKey::generate()?;
        let mut package = KeyPackage {
            version: MLS_VERSION,
            cipher_suite: MLS_CIPHERSUITE.into(),
            project,
            identity,
            signing_key: public_hex(signing),
            init_key: init_private.public_hex(),
            leaf_key: leaf_private.public_hex(),
            created_at_ms,
            signature: String::new(),
        };
        let msg = [KEY_PACKAGE_SIG_DOMAIN, &package.unsigned_payload()?].concat();
        package.signature = sign(signing, &msg);
        Ok(Self {
            package,
            init_private,
            leaf_private,
        })
    }
}

/// Persistent local state snapshot of an [`MlsGroup`] (written with 0600 permissions by clients).
/// Contains only the current epoch's forward-secure state (never one-time Welcome `init_private`).
#[cfg(feature = "local")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsGroupSnapshot {
    pub version: u8,
    pub project: Uuid,
    pub group_id: Uuid,
    pub epoch: u64,
    pub my_leaf: usize,
    pub n_leaves: usize,
    pub tree: Vec<Option<TreeNode>>,
    /// Hex-encoded 32-byte X25519 private keys along `my_leaf`'s path (`node_index -> secret_hex`).
    pub path_keys: BTreeMap<usize, String>,
    pub init_secret: String,
    pub epoch_root: String,
    pub transcript_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_commit_hash: Option<String>,
}

#[cfg(feature = "local")]
impl Drop for MlsGroupSnapshot {
    fn drop(&mut self) {
        for v in self.path_keys.values_mut() {
            v.zeroize();
        }
        self.init_secret.zeroize();
        self.epoch_root.zeroize();
    }
}

/// Local member state of an RFC 9420 TreeKEM group.
#[cfg(feature = "local")]
pub struct MlsGroup {
    pub project: Uuid,
    pub group_id: Uuid,
    pub epoch: u64,
    pub my_leaf: usize,
    n_leaves: usize,
    tree: Vec<Option<TreeNode>>,
    /// Private X25519 keys along `my_leaf`'s path (node_index -> DeviceKey).
    path_keys: BTreeMap<usize, DeviceKey>,
    init_secret: Key,
    epoch_root: Key,
    transcript_hash: [u8; 32],
    last_commit_hash: Option<[u8; 32]>,
}

#[cfg(feature = "local")]
impl MlsGroup {
    /// Create a brand-new 1-member MLS group at epoch 0 (creator sits at leaf 0).
    pub fn create(
        project: Uuid,
        group_id: Uuid,
        creator_identity: Uuid,
        creator_signing: &Ed25519KeyPair,
    ) -> Result<Self, Error> {
        if project.is_nil() || group_id.is_nil() || creator_identity.is_nil() {
            return Err(Error::Malformed("mls group identifiers"));
        }
        let leaf_key = DeviceKey::generate()?;
        let leaf_node = LeafNode {
            identity: creator_identity,
            signing_key: public_hex(creator_signing),
            encryption_key: leaf_key.public_hex(),
        };
        let tree = vec![Some(TreeNode::Leaf(leaf_node))];
        let mut path_keys = BTreeMap::new();
        path_keys.insert(0, leaf_key);
        let init_secret = Key::random()?;
        let tree_hash = compute_tree_hash(&tree, 1);
        let transcript_hash = [0u8; 32];
        let ctx = group_context_bytes(project, group_id, 0, &tree_hash, &transcript_hash);
        let mut epoch_secret = hkdf_32(init_secret.as_bytes(), &[], &[EPOCH_SECRET_INFO, &ctx])?;
        let epoch_root = Key::from_bytes(hkdf_32(&epoch_secret, &[], &[EXPORTER_ROOT_INFO, &ctx])?);
        epoch_secret.zeroize();
        Ok(Self {
            project,
            group_id,
            epoch: 0,
            my_leaf: 0,
            n_leaves: 1,
            tree,
            path_keys,
            init_secret,
            epoch_root,
            transcript_hash,
            last_commit_hash: None,
        })
    }

    /// Export current forward-secure MLS state for durable local storage (0600 file).
    pub fn export_snapshot(&self) -> Result<MlsGroupSnapshot, Error> {
        let mut path_keys = BTreeMap::new();
        for (&node_idx, key) in &self.path_keys {
            path_keys.insert(node_idx, hex(key.secret()?.as_bytes()));
        }
        Ok(MlsGroupSnapshot {
            version: MLS_VERSION,
            project: self.project,
            group_id: self.group_id,
            epoch: self.epoch,
            my_leaf: self.my_leaf,
            n_leaves: self.n_leaves,
            tree: self.tree.clone(),
            path_keys,
            init_secret: hex(self.init_secret.as_bytes()),
            epoch_root: hex(self.epoch_root.as_bytes()),
            transcript_hash: hex(&self.transcript_hash),
            last_commit_hash: self.last_commit_hash.map(|h| hex(&h)),
        })
    }

    /// Restore an [`MlsGroup`] from a persisted [`MlsGroupSnapshot`], validating tree shape,
    /// bounds, and path key consistency.
    pub fn from_snapshot(snapshot: &MlsGroupSnapshot) -> Result<Self, Error> {
        if snapshot.version != MLS_VERSION {
            return Err(Error::Unsupported("mls snapshot version"));
        }
        if snapshot.project.is_nil() || snapshot.group_id.is_nil() {
            return Err(Error::Malformed("mls group identifiers"));
        }
        validate_tree(&snapshot.tree, snapshot.n_leaves)?;
        if snapshot.my_leaf >= snapshot.n_leaves {
            return Err(Error::Malformed("mls leaf index"));
        }
        let my_node = snapshot
            .my_leaf
            .checked_mul(2)
            .ok_or(Error::Malformed("mls leaf index"))?;
        if !matches!(snapshot.tree.get(my_node), Some(Some(TreeNode::Leaf(_)))) {
            return Err(Error::Refused("snapshot leaf is blank"));
        }
        if (snapshot.epoch == 0) != snapshot.last_commit_hash.is_none() {
            return Err(Error::Malformed("mls snapshot epoch"));
        }
        let mut path_keys = BTreeMap::new();
        for (&node_idx, secret_hex) in &snapshot.path_keys {
            let Some(Some(tree_node)) = snapshot.tree.get(node_idx) else {
                return Err(Error::Malformed("mls snapshot path key node"));
            };
            let mut raw = unhex::<32>(secret_hex, "mls snapshot path key")?;
            let dev = DeviceKey::from_secret(&Key::from_bytes(raw))?;
            raw.zeroize();
            if dev.public_hex() != tree_node.encryption_key() {
                return Err(Error::Authentication);
            }
            path_keys.insert(node_idx, dev);
        }
        if !path_keys.contains_key(&my_node) {
            return Err(Error::Malformed("mls snapshot missing leaf key"));
        }
        let mut init_raw = unhex::<32>(&snapshot.init_secret, "mls init secret")?;
        let init_secret = Key::from_bytes(init_raw);
        init_raw.zeroize();
        let mut root_raw = unhex::<32>(&snapshot.epoch_root, "mls epoch root")?;
        let epoch_root = Key::from_bytes(root_raw);
        root_raw.zeroize();
        let transcript_hash = unhex::<32>(&snapshot.transcript_hash, "mls transcript hash")?;
        let last_commit_hash = snapshot
            .last_commit_hash
            .as_deref()
            .map(|h| unhex::<32>(h, "mls last commit hash"))
            .transpose()?;
        Ok(Self {
            project: snapshot.project,
            group_id: snapshot.group_id,
            epoch: snapshot.epoch,
            my_leaf: snapshot.my_leaf,
            n_leaves: snapshot.n_leaves,
            tree: snapshot.tree.clone(),
            path_keys,
            init_secret,
            epoch_root,
            transcript_hash,
            last_commit_hash,
        })
    }

    /// Current epoch root (`Key`) exported for Dynodoc's `keys::doc_key` / `keys::meta_key` / `keys::cid_key`.
    pub fn epoch_root(&self) -> Key {
        self.epoch_root.duplicate()
    }

    /// Derive Dynodoc [`state::EpochKeys`] directly from the current TreeKEM epoch secret.
    pub fn epoch_keys(&self, document: Uuid) -> Result<state::EpochKeys, Error> {
        let ep = u32::try_from(self.epoch.max(1)).map_err(|_| Error::Limit("epoch"))?;
        Ok(state::EpochKeys {
            key_id: keys::key_id(ep, &self.epoch_root),
            doc: keys::doc_key(&self.epoch_root, self.project, document)?,
            cid: keys::cid_key(&self.epoch_root)?,
        })
    }

    pub fn leaf_count(&self) -> usize {
        self.n_leaves
    }

    pub fn active_members(&self) -> usize {
        (0..self.n_leaves)
            .filter(|i| {
                i.checked_mul(2)
                    .is_some_and(|idx| matches!(self.tree.get(idx), Some(Some(TreeNode::Leaf(_)))))
            })
            .count()
    }

    pub fn last_commit_hash_hex(&self) -> Option<String> {
        self.last_commit_hash.map(|h| hex(&h))
    }

    fn apply_proposals_to_tree(
        project: Uuid,
        group_id: Uuid,
        epoch: u64,
        tree: &mut Vec<Option<TreeNode>>,
        n_leaves: &mut usize,
        proposals: &[Proposal],
    ) -> Result<Vec<(usize, KeyPackage)>, Error> {
        let mut added = Vec::new();
        for proposal in proposals {
            match proposal {
                Proposal::Add { key_package } => {
                    key_package.verify()?;
                    if key_package.project != project {
                        return Err(Error::Refused("key package belongs to another project"));
                    }
                    for i in 0..*n_leaves {
                        let node_idx =
                            i.checked_mul(2).ok_or(Error::Malformed("mls leaf index"))?;
                        if let Some(Some(TreeNode::Leaf(existing))) = tree.get(node_idx) {
                            if existing.identity == key_package.identity
                                || existing.signing_key == key_package.signing_key
                                || existing.encryption_key == key_package.leaf_key
                            {
                                return Err(Error::Refused("duplicate member or key in mls group"));
                            }
                        }
                    }
                    // Place into first blank leaf slot, or append a new leaf.
                    let slot = (0..*n_leaves).find(|&i| {
                        i.checked_mul(2)
                            .is_some_and(|idx| tree.get(idx).is_none_or(Option::is_none))
                    });
                    let leaf_idx = match slot {
                        Some(i) => i,
                        None => {
                            if *n_leaves >= MAX_GROUP_MEMBERS {
                                return Err(Error::Limit("mls group members"));
                            }
                            let idx = *n_leaves;
                            *n_leaves += 1;
                            let new_w = node_width(*n_leaves);
                            if tree.len() < new_w {
                                tree.resize(new_w, None);
                            }
                            idx
                        }
                    };
                    let node_idx = leaf_idx
                        .checked_mul(2)
                        .ok_or(Error::Malformed("mls leaf index"))?;
                    tree[node_idx] = Some(TreeNode::Leaf(LeafNode {
                        identity: key_package.identity,
                        signing_key: key_package.signing_key.clone(),
                        encryption_key: key_package.leaf_key.clone(),
                    }));
                    // Blank every ancestor along the inserted leaf's direct path so subsequent
                    // commits from any other subtree always resolve down to the new member.
                    for p in direct_path(node_idx, *n_leaves) {
                        if let Some(ancestor) = tree.get_mut(p) {
                            *ancestor = None;
                        }
                    }
                    added.push((leaf_idx, key_package.clone()));
                }
                Proposal::Remove { leaf_index } => {
                    if *leaf_index >= *n_leaves {
                        return Err(Error::Refused("cannot remove missing member"));
                    }
                    let node_idx = leaf_index
                        .checked_mul(2)
                        .ok_or(Error::Malformed("mls leaf index"))?;
                    if !matches!(tree.get(node_idx), Some(Some(TreeNode::Leaf(_)))) {
                        return Err(Error::Refused("cannot remove missing member"));
                    }
                    tree[node_idx] = None;
                    for p in direct_path(node_idx, *n_leaves) {
                        if let Some(slot) = tree.get_mut(p) {
                            *slot = None;
                        }
                    }
                }
                Proposal::Update {
                    leaf_index,
                    encryption_key,
                    signature,
                } => {
                    unhex::<32>(encryption_key, "update encryption key")?;
                    unhex::<64>(signature, "update signature")?;
                    if *leaf_index >= *n_leaves {
                        return Err(Error::Refused("cannot update missing member"));
                    }
                    let node_idx = leaf_index
                        .checked_mul(2)
                        .ok_or(Error::Malformed("mls leaf index"))?;
                    let leaf_signing_key = match tree.get(node_idx) {
                        Some(Some(TreeNode::Leaf(leaf))) => leaf.signing_key.clone(),
                        _ => return Err(Error::Refused("cannot update missing member")),
                    };
                    let payload = Proposal::update_unsigned_payload(
                        project,
                        group_id,
                        epoch,
                        *leaf_index,
                        encryption_key,
                    )?;
                    let msg = [UPDATE_PROPOSAL_SIG_DOMAIN, &payload].concat();
                    verify(&leaf_signing_key, &msg, signature)
                        .map_err(|_| Error::Authentication)?;
                    for i in 0..*n_leaves {
                        if i == *leaf_index {
                            continue;
                        }
                        let other_idx =
                            i.checked_mul(2).ok_or(Error::Malformed("mls leaf index"))?;
                        if let Some(Some(TreeNode::Leaf(existing))) = tree.get(other_idx) {
                            if existing.encryption_key == *encryption_key {
                                return Err(Error::Refused("duplicate member or key in mls group"));
                            }
                        }
                    }
                    if let Some(Some(TreeNode::Leaf(leaf))) = tree.get_mut(node_idx) {
                        leaf.encryption_key = encryption_key.clone();
                    }
                    for p in direct_path(node_idx, *n_leaves) {
                        if let Some(slot) = tree.get_mut(p) {
                            *slot = None;
                        }
                    }
                }
            }
        }
        Ok(added)
    }

    /// Commit a batch of proposals (`Add`, `Remove`, `Update`) or an empty PCS self-update,
    /// advancing the group to `epoch + 1` in $O(\log N)$ HPKE operations!
    pub fn commit(
        &mut self,
        proposals: Vec<Proposal>,
        signer: &Ed25519KeyPair,
        created_at_ms: i64,
    ) -> Result<(MlsCommit, Vec<MlsWelcome>), Error> {
        if self.my_leaf >= self.n_leaves {
            return Err(Error::Malformed("mls leaf index"));
        }
        let my_node = self
            .my_leaf
            .checked_mul(2)
            .ok_or(Error::Malformed("mls leaf index"))?;
        let my_sig_hex = public_hex(signer);
        match self.tree.get(my_node).and_then(|n| n.as_ref()) {
            Some(TreeNode::Leaf(l)) if l.signing_key == my_sig_hex => {}
            _ => return Err(Error::Refused("committer key does not match leaf")),
        }

        let mut next_tree = self.tree.clone();
        let mut next_n = self.n_leaves;
        let added = Self::apply_proposals_to_tree(
            self.project,
            self.group_id,
            self.epoch,
            &mut next_tree,
            &mut next_n,
            &proposals,
        )?;
        if !matches!(next_tree.get(my_node), Some(Some(TreeNode::Leaf(_)))) {
            return Err(Error::Refused("committer cannot remove itself"));
        }
        let added_leaves: Vec<usize> = added.iter().map(|(idx, _)| *idx).collect();

        // Fresh leaf entropy for Post-Compromise Security healing on every commit!
        let mut path_secret = random::<32>()?;
        let new_leaf_priv = node_key_from_path_secret(&path_secret)?;
        let new_leaf_pub = new_leaf_priv.public_hex();
        if let Some(Some(TreeNode::Leaf(leaf))) = next_tree.get_mut(my_node) {
            leaf.encryption_key = new_leaf_pub.clone();
        }
        let mut new_path_keys = BTreeMap::new();
        new_path_keys.insert(my_node, new_leaf_priv);

        let dpath = direct_path(my_node, next_n);
        let cpath = copath(my_node, next_n);
        let mut derived_path: Vec<(usize, [u8; 32], DeviceKey)> = Vec::with_capacity(dpath.len());
        for &p_node in &dpath {
            let next_secret = step_path_secret(&path_secret)?;
            path_secret.zeroize();
            path_secret = next_secret;
            let priv_k = node_key_from_path_secret(&path_secret)?;
            next_tree[p_node] = Some(TreeNode::Parent {
                encryption_key: priv_k.public_hex(),
                unmerged_leaves: unmerged_for_parent(&added_leaves, p_node, next_n),
            });
            derived_path.push((p_node, path_secret, priv_k));
        }

        let mut commit_secret = hkdf_32(&path_secret, &[], &[COMMIT_SECRET_INFO])?;
        path_secret.zeroize();
        let next_epoch = self.epoch.checked_add(1).ok_or(Error::Limit("epoch"))?;
        let next_tree_hash = compute_tree_hash(&next_tree, next_n);
        let next_transcript = sha256(&[
            TRANSCRIPT_HASH_DOMAIN,
            &self.transcript_hash,
            &next_epoch.to_be_bytes(),
            &next_tree_hash,
        ]);
        let ctx = group_context_bytes(
            self.project,
            self.group_id,
            next_epoch,
            &next_tree_hash,
            &next_transcript,
        );

        // Encrypt each path secret to the O(log N) copath resolution nodes (excluding newly added leaves).
        let mut update_nodes = Vec::with_capacity(derived_path.len());
        for ((p_node, mut p_secret, priv_k), &co_node) in derived_path.into_iter().zip(cpath.iter())
        {
            let pub_hex = priv_k.public_hex();
            new_path_keys.insert(p_node, priv_k);
            let targets = resolution(&next_tree, next_n, co_node, &added_leaves);
            let mut encrypted_path_secrets = Vec::with_capacity(targets.len());
            for target_node in targets {
                let target_pk_hex = next_tree[target_node]
                    .as_ref()
                    .ok_or(Error::Malformed("resolution target"))?
                    .encryption_key();
                let target_pk = unhex::<32>(target_pk_hex, "target public key")?;
                let ct = hpke_seal(&target_pk, PATH_ENCRYPT_INFO, &ctx, &p_secret, None)?;
                encrypted_path_secrets.push((target_node, STANDARD.encode(ct)));
            }
            p_secret.zeroize();
            update_nodes.push(UpdatePathNode {
                node_index: p_node,
                encryption_key: pub_hex,
                encrypted_path_secrets,
            });
        }

        // Advance RFC 9420 key schedule.
        let mut joiner_secret = hkdf_32(
            &commit_secret,
            self.init_secret.as_bytes(),
            &[JOINER_SECRET_INFO, &ctx],
        )?;
        commit_secret.zeroize();
        let mut epoch_secret = hkdf_32(&joiner_secret, &[], &[EPOCH_SECRET_INFO, &ctx])?;
        let next_init_secret =
            Key::from_bytes(hkdf_32(&epoch_secret, &[], &[INIT_SECRET_INFO, &ctx])?);
        let mut conf_key = hkdf_32(&epoch_secret, &[], &[CONFIRMATION_KEY_INFO, &ctx])?;
        let conf_tag = confirmation_tag(&conf_key, &ctx);
        conf_key.zeroize();
        let next_epoch_root =
            Key::from_bytes(hkdf_32(&epoch_secret, &[], &[EXPORTER_ROOT_INFO, &ctx])?);
        epoch_secret.zeroize();

        let mut commit = MlsCommit {
            version: MLS_VERSION,
            cipher_suite: MLS_CIPHERSUITE.into(),
            project: self.project,
            group_id: self.group_id,
            epoch: next_epoch,
            prev_commit_hash: self.last_commit_hash.map(|h| hex(&h)),
            committer_leaf: self.my_leaf,
            signer_key: my_sig_hex.clone(),
            proposals,
            update_path: UpdatePath {
                leaf_encryption_key: new_leaf_pub,
                nodes: update_nodes,
            },
            tree_hash: hex(&next_tree_hash),
            confirmation_tag: hex(&conf_tag),
            created_at_ms,
            signature: String::new(),
        };
        let sig_msg = [COMMIT_SIG_DOMAIN, &commit.unsigned_payload()?].concat();
        commit.signature = sign(signer, &sig_msg);
        let commit_hash = commit.hash()?;

        // Produce Welcome envelopes for every newly added member.
        let mut welcomes = Vec::with_capacity(added.len());
        for (leaf_idx, kp) in added {
            let mut secrets = WelcomeSecrets {
                leaf_index: leaf_idx,
                joiner_secret: hex(&joiner_secret),
                transcript_hash: hex(&next_transcript),
                last_commit_hash: hex(&commit_hash),
                n_leaves: next_n,
                tree: next_tree.clone(),
                confirmation_tag: hex(&conf_tag),
            };
            let mut plain =
                serde_json::to_vec(&secrets).map_err(|_| Error::Malformed("welcome"))?;
            secrets.joiner_secret.zeroize();
            let recipient_pk = unhex::<32>(&kp.init_key, "init key")?;
            let w_aad = welcome_aad(self.project, self.group_id, next_epoch, &kp.init_key);
            let ct = hpke_seal(&recipient_pk, WELCOME_HPKE_INFO, &w_aad, &plain, None)?;
            plain.zeroize();
            let mut welcome = MlsWelcome {
                version: MLS_VERSION,
                cipher_suite: MLS_CIPHERSUITE.into(),
                project: self.project,
                group_id: self.group_id,
                epoch: next_epoch,
                recipient_identity: kp.identity,
                recipient_key: kp.init_key,
                sender_key: my_sig_hex.clone(),
                encrypted_group_info: STANDARD.encode(ct),
                signature: String::new(),
            };
            let wmsg = [WELCOME_SIG_DOMAIN, &welcome.unsigned_payload()?].concat();
            welcome.signature = sign(signer, &wmsg);
            welcomes.push(welcome);
        }
        joiner_secret.zeroize();

        // Commit state locally (wiping previous epoch's init_secret automatically on Drop!).
        self.epoch = next_epoch;
        self.n_leaves = next_n;
        self.tree = next_tree;
        self.path_keys = new_path_keys;
        self.init_secret = next_init_secret;
        self.epoch_root = next_epoch_root;
        self.transcript_hash = next_transcript;
        self.last_commit_hash = Some(commit_hash);
        Ok((commit, welcomes))
    }

    /// Join an existing MLS group from a signed [`MlsWelcome`] using the member's local
    /// [`KeyPackageBundle`].
    pub fn from_welcome(
        welcome: &MlsWelcome,
        bundle: &KeyPackageBundle,
        expected_sender_signing_key: &str,
    ) -> Result<Self, Error> {
        welcome.verify()?;
        if welcome.sender_key != expected_sender_signing_key
            || welcome.recipient_key != bundle.package.init_key
            || welcome.project != bundle.package.project
            || welcome.recipient_identity != bundle.package.identity
        {
            return Err(Error::Refused("welcome target or sender mismatch"));
        }
        let ct = STANDARD
            .decode(&welcome.encrypted_group_info)
            .map_err(|_| Error::Malformed("welcome ciphertext"))?;
        let welcome_aad = welcome_aad(
            welcome.project,
            welcome.group_id,
            welcome.epoch,
            &welcome.recipient_key,
        );
        let mut plain = hpke_open(&bundle.init_private, WELCOME_HPKE_INFO, &welcome_aad, &ct)?;
        let parsed: Result<WelcomeSecrets, _> = serde_json::from_slice(&plain);
        plain.zeroize();
        let mut secrets = parsed.map_err(|_| Error::Malformed("welcome secrets"))?;
        validate_tree(&secrets.tree, secrets.n_leaves)?;
        if secrets.leaf_index >= secrets.n_leaves {
            secrets.joiner_secret.zeroize();
            return Err(Error::Malformed("mls leaf index"));
        }
        let my_node = secrets
            .leaf_index
            .checked_mul(2)
            .ok_or(Error::Malformed("mls leaf index"))?;
        match secrets.tree.get(my_node).and_then(|n| n.as_ref()) {
            Some(TreeNode::Leaf(l))
                if l.identity == bundle.package.identity
                    && l.signing_key == bundle.package.signing_key
                    && l.encryption_key == bundle.package.leaf_key => {}
            _ => {
                secrets.joiner_secret.zeroize();
                return Err(Error::Refused("welcome tree does not match member leaf"));
            }
        }
        let mut joiner_secret = unhex::<32>(&secrets.joiner_secret, "joiner secret")?;
        secrets.joiner_secret.zeroize();
        let transcript_hash = unhex::<32>(&secrets.transcript_hash, "transcript hash")?;
        let last_commit_hash = unhex::<32>(&secrets.last_commit_hash, "last commit hash")?;
        let tree_hash = compute_tree_hash(&secrets.tree, secrets.n_leaves);
        let ctx = group_context_bytes(
            welcome.project,
            welcome.group_id,
            welcome.epoch,
            &tree_hash,
            &transcript_hash,
        );
        let mut epoch_secret = hkdf_32(&joiner_secret, &[], &[EPOCH_SECRET_INFO, &ctx])?;
        joiner_secret.zeroize();
        let init_secret = Key::from_bytes(hkdf_32(&epoch_secret, &[], &[INIT_SECRET_INFO, &ctx])?);
        let mut conf_key = hkdf_32(&epoch_secret, &[], &[CONFIRMATION_KEY_INFO, &ctx])?;
        let expected_tag = hex(&confirmation_tag(&conf_key, &ctx));
        conf_key.zeroize();
        if expected_tag != secrets.confirmation_tag {
            epoch_secret.zeroize();
            return Err(Error::Authentication);
        }
        let epoch_root = Key::from_bytes(hkdf_32(&epoch_secret, &[], &[EXPORTER_ROOT_INFO, &ctx])?);
        epoch_secret.zeroize();

        let mut path_keys = BTreeMap::new();
        path_keys.insert(
            my_node,
            DeviceKey::from_secret(&bundle.leaf_private.secret()?)?,
        );

        Ok(Self {
            project: welcome.project,
            group_id: welcome.group_id,
            epoch: welcome.epoch,
            my_leaf: secrets.leaf_index,
            n_leaves: secrets.n_leaves,
            tree: secrets.tree,
            path_keys,
            init_secret,
            epoch_root,
            transcript_hash,
            last_commit_hash: Some(last_commit_hash),
        })
    }

    /// Process a signed [`MlsCommit`] from another group member, advancing to `epoch + 1`.
    /// Fails closed if the signature is invalid, epoch/chain mismatches, this member was
    /// removed, or confirmation tag mismatches.
    pub fn apply_commit(&mut self, commit: &MlsCommit) -> Result<(), Error> {
        commit.verify()?;
        let expected_epoch = self.epoch.checked_add(1).ok_or(Error::Limit("epoch"))?;
        if commit.project != self.project
            || commit.group_id != self.group_id
            || commit.epoch != expected_epoch
            || commit.prev_commit_hash != self.last_commit_hash.map(|h| hex(&h))
        {
            return Err(Error::Refused("mls commit epoch or chain mismatch"));
        }
        if commit.committer_leaf >= self.n_leaves || self.my_leaf >= self.n_leaves {
            return Err(Error::Refused("mls commit leaf index out of bounds"));
        }
        let committer_node = commit
            .committer_leaf
            .checked_mul(2)
            .ok_or(Error::Malformed("mls leaf index"))?;
        match self.tree.get(committer_node).and_then(|n| n.as_ref()) {
            Some(TreeNode::Leaf(l)) if l.signing_key == commit.signer_key => {}
            _ => return Err(Error::Refused("mls commit signer does not match leaf")),
        }

        let mut next_tree = self.tree.clone();
        let mut next_n = self.n_leaves;
        let added = Self::apply_proposals_to_tree(
            self.project,
            self.group_id,
            self.epoch,
            &mut next_tree,
            &mut next_n,
            &commit.proposals,
        )?;
        let added_leaves: Vec<usize> = added.iter().map(|(idx, _)| *idx).collect();

        let my_node = self
            .my_leaf
            .checked_mul(2)
            .ok_or(Error::Malformed("mls leaf index"))?;
        if !matches!(next_tree.get(my_node), Some(Some(TreeNode::Leaf(_)))) {
            return Err(Error::Refused("member removed from group"));
        }

        // Apply UpdatePath public keys to the committer's leaf and direct path.
        if let Some(Some(TreeNode::Leaf(leaf))) = next_tree.get_mut(committer_node) {
            leaf.encryption_key = commit.update_path.leaf_encryption_key.clone();
        }
        let dpath = direct_path(committer_node, next_n);
        if dpath.len() != commit.update_path.nodes.len() {
            return Err(Error::Malformed("update path length"));
        }
        for (expected_node, path_node) in dpath.iter().zip(commit.update_path.nodes.iter()) {
            if *expected_node != path_node.node_index {
                return Err(Error::Malformed("update path node index"));
            }
            next_tree[*expected_node] = Some(TreeNode::Parent {
                encryption_key: path_node.encryption_key.clone(),
                unmerged_leaves: unmerged_for_parent(&added_leaves, *expected_node, next_n),
            });
        }

        let next_tree_hash = compute_tree_hash(&next_tree, next_n);
        if hex(&next_tree_hash) != commit.tree_hash {
            return Err(Error::Authentication);
        }
        let next_transcript = sha256(&[
            TRANSCRIPT_HASH_DOMAIN,
            &self.transcript_hash,
            &commit.epoch.to_be_bytes(),
            &next_tree_hash,
        ]);
        let ctx = group_context_bytes(
            self.project,
            self.group_id,
            commit.epoch,
            &next_tree_hash,
            &next_transcript,
        );

        // Find lowest common ancestor (LCA) of `my_node` and `committer_node` on `dpath`.
        let mut my_path = vec![my_node];
        my_path.extend(direct_path(my_node, next_n));
        let (lca_pos, _lca_node) = dpath
            .iter()
            .enumerate()
            .find(|(_, node)| my_path.contains(node))
            .ok_or(Error::Refused("no common ancestor with committer"))?;

        // Decrypt the path secret at `lca_pos` using whichever node on `my_path` holds a key.
        let lca_update = &commit.update_path.nodes[lca_pos];
        let mut recovered_secret: Option<[u8; 32]> = None;
        for (target_node, ct_b64) in &lca_update.encrypted_path_secrets {
            if let Some(priv_key) = self.path_keys.get(target_node) {
                let ct = STANDARD
                    .decode(ct_b64)
                    .map_err(|_| Error::Malformed("path secret ciphertext"))?;
                let mut plain = hpke_open(priv_key, PATH_ENCRYPT_INFO, &ctx, &ct)?;
                let parsed: Result<[u8; 32], _> = plain.as_slice().try_into();
                plain.zeroize();
                let arr = parsed.map_err(|_| Error::Malformed("path secret length"))?;
                recovered_secret = Some(arr);
                break;
            }
        }
        let mut path_secret = recovered_secret.ok_or(Error::Authentication)?;

        // Derive private keys from LCA up to root and verify every public key matches UpdatePath!
        // Drop any previously held ancestor key that was blanked by a Remove/Update/Add proposal.
        let mut updated_keys = BTreeMap::new();
        for (k, v) in &self.path_keys {
            if !dpath[lca_pos..].contains(k) && next_tree.get(*k).is_some_and(Option::is_some) {
                updated_keys.insert(*k, DeviceKey::from_secret(&v.secret()?)?);
            }
        }
        for (step, &node_idx) in dpath.iter().enumerate().skip(lca_pos) {
            if step > lca_pos {
                let next_secret = step_path_secret(&path_secret)?;
                path_secret.zeroize();
                path_secret = next_secret;
            }
            let priv_k = node_key_from_path_secret(&path_secret)?;
            let expected_pub = &commit.update_path.nodes[step].encryption_key;
            if &priv_k.public_hex() != expected_pub {
                path_secret.zeroize();
                return Err(Error::Authentication);
            }
            updated_keys.insert(node_idx, priv_k);
        }

        let mut commit_secret = hkdf_32(&path_secret, &[], &[COMMIT_SECRET_INFO])?;
        path_secret.zeroize();
        let mut joiner_secret = hkdf_32(
            &commit_secret,
            self.init_secret.as_bytes(),
            &[JOINER_SECRET_INFO, &ctx],
        )?;
        commit_secret.zeroize();
        let mut epoch_secret = hkdf_32(&joiner_secret, &[], &[EPOCH_SECRET_INFO, &ctx])?;
        joiner_secret.zeroize();
        let next_init_secret =
            Key::from_bytes(hkdf_32(&epoch_secret, &[], &[INIT_SECRET_INFO, &ctx])?);
        let mut conf_key = hkdf_32(&epoch_secret, &[], &[CONFIRMATION_KEY_INFO, &ctx])?;
        let expected_tag = hex(&confirmation_tag(&conf_key, &ctx));
        conf_key.zeroize();
        if expected_tag != commit.confirmation_tag {
            epoch_secret.zeroize();
            return Err(Error::Authentication);
        }
        let next_epoch_root =
            Key::from_bytes(hkdf_32(&epoch_secret, &[], &[EXPORTER_ROOT_INFO, &ctx])?);
        epoch_secret.zeroize();
        let commit_hash = commit.hash()?;

        self.epoch = commit.epoch;
        self.n_leaves = next_n;
        self.tree = next_tree;
        self.path_keys = updated_keys;
        self.init_secret = next_init_secret;
        self.epoch_root = next_epoch_root;
        self.transcript_hash = next_transcript;
        self.last_commit_hash = Some(commit_hash);
        Ok(())
    }
}

#[cfg(feature = "local")]
fn welcome_aad(project: Uuid, group_id: Uuid, epoch: u64, recipient_key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(MLS_CIPHERSUITE.as_bytes());
    out.extend_from_slice(project.as_bytes());
    out.extend_from_slice(group_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(recipient_key.as_bytes());
    out
}

#[cfg(all(test, feature = "local"))]
mod tests {
    use super::*;
    use crate::e2ee::seal::{self, Context, Kind, SealOptions};
    use serde_json::json;

    fn signer(seed: u16) -> Ed25519KeyPair {
        let mut bytes = [0u8; 32];
        bytes[..2].copy_from_slice(&seed.to_be_bytes());
        bytes[2..4].copy_from_slice(&0x5a3cu16.to_be_bytes());
        Ed25519KeyPair::from_seed_unchecked(&bytes).unwrap()
    }

    #[test]
    fn treekem_128_member_add_remove_pcs_heal_and_epoch_keys_proof() {
        let project = Uuid::from_u128(0x9420);
        let group_id = Uuid::from_u128(0x9421);
        let doc = Uuid::from_u128(0x9422);

        // 1. Founder (member 0) creates the group and adds 127 members -> 128-member group!
        let mut signers = Vec::with_capacity(128);
        let mut identities = Vec::with_capacity(128);
        for i in 0..128u16 {
            signers.push(signer(i + 1));
            identities.push(Uuid::from_u128(1000 + u128::from(i)));
        }

        let mut founder = MlsGroup::create(project, group_id, identities[0], &signers[0]).unwrap();
        let mut bundles = Vec::with_capacity(127);
        let mut add_proposals = Vec::with_capacity(127);
        for i in 1..128usize {
            let bundle = KeyPackageBundle::generate(
                project,
                identities[i],
                &signers[i],
                1_791_000_000_000 + i as i64,
            )
            .unwrap();
            add_proposals.push(Proposal::Add {
                key_package: bundle.package.clone(),
            });
            bundles.push(bundle);
        }

        let (add_commit, welcomes) = founder
            .commit(add_proposals, &signers[0], 1_791_000_001_000)
            .unwrap();
        assert_eq!(founder.leaf_count(), 128);
        assert_eq!(founder.active_members(), 128);
        assert_eq!(welcomes.len(), 127);
        add_commit.verify().unwrap();

        let founder_sig_hex = public_hex(&signers[0]);
        let mut members: Vec<MlsGroup> = Vec::with_capacity(128);
        members.push(founder);
        for (i, (welcome, bundle)) in welcomes.iter().zip(bundles.iter()).enumerate() {
            let m = MlsGroup::from_welcome(welcome, bundle, &founder_sig_hex).unwrap();
            assert_eq!(m.epoch, 1);
            assert_eq!(m.my_leaf, i + 1);
            assert_eq!(
                m.epoch_root().as_bytes(),
                members[0].epoch_root().as_bytes(),
                "member {} must derive identical epoch 1 root",
                i + 1
            );
            members.push(m);
        }

        // 2. O(log N) update commit (member 1 performs PCS update across 128-member tree!):
        //    log2(128) = 7 levels -> must send <= 7 path nodes!
        let (update_commit, update_welcomes) = members[1]
            .commit(vec![], &signers[1], 1_791_000_002_000)
            .unwrap();
        assert!(update_welcomes.is_empty());
        assert_eq!(
            update_commit.update_path.nodes.len(),
            7,
            "128-leaf binary tree has exact depth log2(128) = 7"
        );
        // Apply to all other 127 members; every member derives identical EpochKeys!
        for i in 0..128 {
            if i != 1 {
                members[i].apply_commit(&update_commit).unwrap();
            }
            assert_eq!(
                members[i].epoch_root().as_bytes(),
                members[1].epoch_root().as_bytes()
            );
        }
        // 3. Populate one member per dyadic copath subtree (steady-state ratchet tree where
        //    internal parent nodes are populated per RFC 9420 §7.4), then verify member 0's
        //    update commit takes EXACTLY log2(128) = 7 HPKE ciphertexts across 128 members!
        let mut cur_ts = 1_791_000_003_000i64;
        for &updater in &[64usize, 32, 16, 8, 4, 2] {
            let (c, _) = members[updater]
                .commit(vec![], &signers[updater], cur_ts)
                .unwrap();
            cur_ts += 1000;
            for (i, member) in members.iter_mut().enumerate() {
                if i != updater {
                    member.apply_commit(&c).unwrap();
                }
            }
        }

        // Snapshot compromised attacker copy of member 5 BEFORE its PCS healing commit.
        let mut compromised_member5 = MlsGroup {
            project: members[5].project,
            group_id: members[5].group_id,
            epoch: members[5].epoch,
            my_leaf: members[5].my_leaf,
            n_leaves: members[5].n_leaves,
            tree: members[5].tree.clone(),
            path_keys: members[5]
                .path_keys
                .iter()
                .map(|(k, v)| (*k, DeviceKey::from_secret(&v.secret().unwrap()).unwrap()))
                .collect(),
            init_secret: members[5].init_secret.duplicate(),
            epoch_root: members[5].epoch_root.duplicate(),
            transcript_hash: members[5].transcript_hash,
            last_commit_hash: members[5].last_commit_hash,
        };

        // 4. Post-Compromise Security (PCS) healing: member 5 rotates its own leaf key!
        //    Even with member 5's stolen pre-update state, the attacker CANNOT open the
        //    healing commit or derive the healed epoch secret!
        let (heal_commit, _) = members[5].commit(vec![], &signers[5], cur_ts).unwrap();
        cur_ts += 1000;
        for (i, member) in members.iter_mut().enumerate() {
            if i != 5 {
                member.apply_commit(&heal_commit).unwrap();
            }
        }
        assert!(
            compromised_member5.apply_commit(&heal_commit).is_err(),
            "stolen pre-update key must NOT open the member's own PCS healing commit"
        );

        // Steady-state O(log N) proof: member 0 updates all 128 members with EXACTLY 7 HPKE ciphertexts!
        let (steady_commit, _) = members[0].commit(vec![], &signers[0], cur_ts).unwrap();
        cur_ts += 1000;
        let total_cts: usize = steady_commit
            .update_path
            .nodes
            .iter()
            .map(|n| n.encrypted_path_secrets.len())
            .sum();
        assert_eq!(
            total_cts, 7,
            "128-member steady-state TreeKEM update must send exactly log2(128)=7 HPKE ciphertexts, got {total_cts}"
        );
        let expected_root = *members[0].epoch_root().as_bytes();
        for member in members.iter_mut().skip(1) {
            member.apply_commit(&steady_commit).unwrap();
            assert_eq!(member.epoch_root().as_bytes(), &expected_root);
        }

        // 5. Member removal proof: remove member 5 -> active members derive next EpochKeys,
        //    seal a DYNOSEAL Kind::Delta payload, open it, and PROVE removed member 5 CANNOT
        //    apply the removal commit or derive the next epoch's keys!
        let pre_remove_root = members[0].epoch_root();
        let (remove_commit, _) = members[0]
            .commit(
                vec![Proposal::Remove { leaf_index: 5 }],
                &signers[0],
                cur_ts,
            )
            .unwrap();
        let removal_epoch = remove_commit.epoch;
        let remove_cts: usize = remove_commit
            .update_path
            .nodes
            .iter()
            .map(|n| n.encrypted_path_secrets.len())
            .sum();
        assert!(
            remove_cts <= 14,
            "128-member removal commit must remain O(log N) HPKE ciphertexts, got {remove_cts}"
        );
        assert_eq!(members[0].active_members(), 127);
        assert_ne!(
            members[0].epoch_root().as_bytes(),
            pre_remove_root.as_bytes(),
            "epoch root must rotate on removal (Forward Secrecy)"
        );

        // Removed member 5 MUST fail to apply the removal commit and cannot derive next epoch keys.
        assert!(
            members[5].apply_commit(&remove_commit).is_err(),
            "removed member 5 must be rejected"
        );
        // Even if member 5 tries to brute-decrypt every ciphertext in remove_commit with all its
        // held path_keys, every single HPKE open fails!
        let next_tree_hash = unhex::<32>(&remove_commit.tree_hash, "tree hash").unwrap();
        let next_transcript = sha256(&[
            TRANSCRIPT_HASH_DOMAIN,
            &members[5].transcript_hash,
            &removal_epoch.to_be_bytes(),
            &next_tree_hash,
        ]);
        let ctx_removed = group_context_bytes(
            project,
            group_id,
            removal_epoch,
            &next_tree_hash,
            &next_transcript,
        );
        for node in &remove_commit.update_path.nodes {
            for (_, ct_b64) in &node.encrypted_path_secrets {
                let ct = STANDARD.decode(ct_b64).unwrap();
                for priv_k in members[5].path_keys.values() {
                    assert!(
                        hpke_open(priv_k, PATH_ENCRYPT_INFO, &ctx_removed, &ct).is_err(),
                        "removed member 5 must not decrypt any path secret in new epoch"
                    );
                }
            }
        }

        // Every remaining active member (0..5 and 6..128) converges to identical EpochKeys!
        let removed_expected_root = *members[0].epoch_root().as_bytes();
        for (i, member) in members.iter_mut().enumerate().skip(1) {
            if i == 5 {
                continue;
            }
            member.apply_commit(&remove_commit).unwrap();
            assert_eq!(member.epoch_root().as_bytes(), &removed_expected_root);
        }

        // Seal a DYNOSEAL delta object under new EpochKeys: member 127 opens it, member 5 fails!
        let ek0 = members[0].epoch_keys(doc).unwrap();
        let ek127 = members[127].epoch_keys(doc).unwrap();
        let ek5_stale = members[5].epoch_keys(doc).unwrap();
        let seal_ctx = Context {
            project,
            document: Some(doc),
            node: "delta",
            kind: Kind::Delta,
            epoch: removal_epoch as u32,
            revision: 1,
        };
        let payload = json!({"delta": "Post-removal confidential paragraph"});
        let sealed = seal::seal_with_options(
            &ek0.doc,
            ek0.key_id,
            &ek0.cid,
            &seal_ctx,
            &[],
            &payload,
            SealOptions::compressed(),
        )
        .unwrap();
        assert_eq!(
            seal::open(&ek127.doc, ek127.key_id, &ek127.cid, &seal_ctx, &sealed).unwrap(),
            payload
        );
        assert!(seal::open(
            &ek5_stale.doc,
            ek5_stale.key_id,
            &ek5_stale.cid,
            &seal_ctx,
            &sealed
        )
        .is_err());
    }

    #[test]
    fn blank_slot_add_does_not_lock_out_new_member_on_subsequent_commits() {
        let project = Uuid::from_u128(0x9500);
        let group_id = Uuid::from_u128(0x9501);
        let signers: Vec<Ed25519KeyPair> = (1..=6u16).map(signer).collect();
        let ids: Vec<Uuid> = (0..6u128).map(|i| Uuid::from_u128(5000 + i)).collect();

        // Build 4-member group (leaves 0, 1, 2, 3).
        let mut m0 = MlsGroup::create(project, group_id, ids[0], &signers[0]).unwrap();
        let bundles: Vec<KeyPackageBundle> = (1..4)
            .map(|i| KeyPackageBundle::generate(project, ids[i], &signers[i], 1000).unwrap())
            .collect();
        let (c1, w1) = m0
            .commit(
                bundles
                    .iter()
                    .map(|b| Proposal::Add {
                        key_package: b.package.clone(),
                    })
                    .collect(),
                &signers[0],
                1001,
            )
            .unwrap();
        c1.verify().unwrap();
        let sig0 = public_hex(&signers[0]);
        let mut m1 = MlsGroup::from_welcome(&w1[0], &bundles[0], &sig0).unwrap();
        let mut m2 = MlsGroup::from_welcome(&w1[1], &bundles[1], &sig0).unwrap();
        let mut m3 = MlsGroup::from_welcome(&w1[2], &bundles[2], &sig0).unwrap();

        // Remove leaf 1 (m1).
        let (c2, _) = m2
            .commit(vec![Proposal::Remove { leaf_index: 1 }], &signers[2], 1002)
            .unwrap();
        m0.apply_commit(&c2).unwrap();
        m3.apply_commit(&c2).unwrap();
        assert!(m1.apply_commit(&c2).is_err());

        // Sibling leaf 0 commits, populating parent node 1 (parent of leaves 0 & 1).
        let (c3, _) = m0.commit(vec![], &signers[0], 1003).unwrap();
        m2.apply_commit(&c3).unwrap();
        m3.apply_commit(&c3).unwrap();

        // Case A: Another subtree (leaf 2) adds member 4 into blank slot 1.
        let b4 = KeyPackageBundle::generate(project, ids[4], &signers[4], 1004).unwrap();
        let (c4, w4) = m2
            .commit(
                vec![Proposal::Add {
                    key_package: b4.package.clone(),
                }],
                &signers[2],
                1004,
            )
            .unwrap();
        m0.apply_commit(&c4).unwrap();
        m3.apply_commit(&c4).unwrap();
        let mut m4 = MlsGroup::from_welcome(&w4[0], &b4, &public_hex(&signers[2])).unwrap();
        assert_eq!(m4.my_leaf, 1);
        assert_eq!(m4.epoch_root().as_bytes(), m2.epoch_root().as_bytes());

        // Commit from another subtree (leaf 3): new member in blank slot 1 MUST decrypt & match!
        let (c5, _) = m3.commit(vec![], &signers[3], 1005).unwrap();
        m0.apply_commit(&c5).unwrap();
        m2.apply_commit(&c5).unwrap();
        m4.apply_commit(&c5).unwrap();
        assert_eq!(m4.epoch_root().as_bytes(), m3.epoch_root().as_bytes());
        assert_eq!(m0.epoch_root().as_bytes(), m3.epoch_root().as_bytes());

        // Case B: Remove leaf 1 again, let sibling leaf 0 populate parent 1 AND add member 5 into
        // blank slot 1 itself, then leaf 2 commits -> member 5 MUST still decrypt & match!
        let (c6, _) = m0
            .commit(vec![Proposal::Remove { leaf_index: 1 }], &signers[0], 1006)
            .unwrap();
        m2.apply_commit(&c6).unwrap();
        m3.apply_commit(&c6).unwrap();
        let b5 = KeyPackageBundle::generate(project, ids[5], &signers[5], 1007).unwrap();
        let (c7, w7) = m0
            .commit(
                vec![Proposal::Add {
                    key_package: b5.package.clone(),
                }],
                &signers[0],
                1007,
            )
            .unwrap();
        m2.apply_commit(&c7).unwrap();
        m3.apply_commit(&c7).unwrap();
        let mut m5 = MlsGroup::from_welcome(&w7[0], &b5, &public_hex(&signers[0])).unwrap();
        assert_eq!(m5.my_leaf, 1);

        let (c8, _) = m2.commit(vec![], &signers[2], 1008).unwrap();
        m0.apply_commit(&c8).unwrap();
        m3.apply_commit(&c8).unwrap();
        m5.apply_commit(&c8).unwrap();
        assert_eq!(m5.epoch_root().as_bytes(), m2.epoch_root().as_bytes());
    }

    #[test]
    fn forged_proposal_update_is_rejected_with_authentication_error() {
        let project = Uuid::from_u128(0x9600);
        let group_id = Uuid::from_u128(0x9601);
        let s0 = signer(10);
        let s1 = signer(11);
        let s2 = signer(12);
        let id0 = Uuid::from_u128(6000);
        let id1 = Uuid::from_u128(6001);
        let id2 = Uuid::from_u128(6002);

        let mut m0 = MlsGroup::create(project, group_id, id0, &s0).unwrap();
        let b1 = KeyPackageBundle::generate(project, id1, &s1, 1000).unwrap();
        let b2 = KeyPackageBundle::generate(project, id2, &s2, 1000).unwrap();
        let (_, w) = m0
            .commit(
                vec![
                    Proposal::Add {
                        key_package: b1.package.clone(),
                    },
                    Proposal::Add {
                        key_package: b2.package.clone(),
                    },
                ],
                &s0,
                1001,
            )
            .unwrap();
        let mut m1 = MlsGroup::from_welcome(&w[0], &b1, &public_hex(&s0)).unwrap();
        let _m2 = MlsGroup::from_welcome(&w[1], &b2, &public_hex(&s0)).unwrap();

        // Member 1 tries to hijack member 2's leaf (leaf_index = 2) by signing Proposal::Update with s1!
        let attacker_key = DeviceKey::generate().unwrap();
        let forged = Proposal::signed_update(
            project,
            group_id,
            m1.epoch,
            2,
            attacker_key.public_hex(),
            &s1,
        )
        .unwrap();
        assert_eq!(
            m1.commit(vec![forged], &s1, 1002).unwrap_err(),
            Error::Authentication
        );

        // Legitimately signed Proposal::Update by leaf 2's own Ed25519 key succeeds!
        let fresh_m2_key = DeviceKey::generate().unwrap();
        let valid_update = Proposal::signed_update(
            project,
            group_id,
            m1.epoch,
            2,
            fresh_m2_key.public_hex(),
            &s2,
        )
        .unwrap();
        let (c_ok, _) = m1.commit(vec![valid_update], &s1, 1003).unwrap();
        m0.apply_commit(&c_ok).unwrap();
        assert_eq!(m0.epoch_root().as_bytes(), m1.epoch_root().as_bytes());
    }

    #[test]
    fn proposal_validation_bounds_duplicates_welcome_checks_and_snapshot_round_trip() {
        let project = Uuid::from_u128(0x9700);
        let other_project = Uuid::from_u128(0x9799);
        let group_id = Uuid::from_u128(0x9701);
        let s0 = signer(20);
        let s1 = signer(21);
        let id0 = Uuid::from_u128(7000);
        let id1 = Uuid::from_u128(7001);

        let mut m0 = MlsGroup::create(project, group_id, id0, &s0).unwrap();

        // Cross-project KeyPackage rejected.
        let wrong_proj = KeyPackageBundle::generate(other_project, id1, &s1, 1000).unwrap();
        assert_eq!(
            m0.commit(
                vec![Proposal::Add {
                    key_package: wrong_proj.package.clone()
                }],
                &s0,
                1001
            )
            .unwrap_err(),
            Error::Refused("key package belongs to another project")
        );

        // Duplicate identity / signing key rejected.
        let dup_self = KeyPackageBundle::generate(project, id0, &s0, 1000).unwrap();
        assert_eq!(
            m0.commit(
                vec![Proposal::Add {
                    key_package: dup_self.package.clone()
                }],
                &s0,
                1001
            )
            .unwrap_err(),
            Error::Refused("duplicate member or key in mls group")
        );

        // Overflow / out-of-bounds leaf_index rejected cleanly without panic.
        assert_eq!(
            m0.commit(
                vec![Proposal::Remove {
                    leaf_index: usize::MAX
                }],
                &s0,
                1001
            )
            .unwrap_err(),
            Error::Refused("cannot remove missing member")
        );

        // Snapshot export / import round-trip preserves full committer state across epochs.
        let b1 = KeyPackageBundle::generate(project, id1, &s1, 1000).unwrap();
        let (c1, w1) = m0
            .commit(
                vec![Proposal::Add {
                    key_package: b1.package.clone(),
                }],
                &s0,
                1002,
            )
            .unwrap();
        c1.verify().unwrap();
        let mut m1 = MlsGroup::from_welcome(&w1[0], &b1, &public_hex(&s0)).unwrap();

        // Corrupt WelcomeSecrets with mismatched signing_key -> from_welcome fails closed.
        let bad_secrets = WelcomeSecrets {
            leaf_index: 1,
            joiner_secret: hex(&[0x11; 32]),
            transcript_hash: hex(&[0x22; 32]),
            last_commit_hash: hex(&[0x33; 32]),
            n_leaves: 2,
            tree: vec![
                m0.tree[0].clone(),
                m0.tree[1].clone(),
                Some(TreeNode::Leaf(LeafNode {
                    identity: id1,
                    signing_key: public_hex(&s0), // wrong signing key!
                    encryption_key: b1.package.leaf_key.clone(),
                })),
            ],
            confirmation_tag: hex(&[0x44; 32]),
        };
        let bad_plain = serde_json::to_vec(&bad_secrets).unwrap();
        let w_aad = welcome_aad(project, group_id, 1, &b1.package.init_key);
        let bad_ct = hpke_seal(
            &unhex::<32>(&b1.package.init_key, "init").unwrap(),
            WELCOME_HPKE_INFO,
            &w_aad,
            &bad_plain,
            None,
        )
        .unwrap();
        let mut forged_welcome = MlsWelcome {
            version: MLS_VERSION,
            cipher_suite: MLS_CIPHERSUITE.into(),
            project,
            group_id,
            epoch: 1,
            recipient_identity: id1,
            recipient_key: b1.package.init_key.clone(),
            sender_key: public_hex(&s0),
            encrypted_group_info: STANDARD.encode(bad_ct),
            signature: String::new(),
        };
        let wmsg = [
            WELCOME_SIG_DOMAIN,
            &forged_welcome.unsigned_payload().unwrap(),
        ]
        .concat();
        forged_welcome.signature = sign(&s0, &wmsg);
        assert!(MlsGroup::from_welcome(&forged_welcome, &b1, &public_hex(&s0)).is_err());

        // Persist and reload m0 via MlsGroupSnapshot -> m0 keeps committing without self-lockout!
        let snap = m0.export_snapshot().unwrap();
        let snap_json = serde_json::to_vec(&snap).unwrap();
        let restored_snap: MlsGroupSnapshot = serde_json::from_slice(&snap_json).unwrap();
        let mut m0_reloaded = MlsGroup::from_snapshot(&restored_snap).unwrap();
        assert_eq!(m0_reloaded.epoch, m0.epoch);
        assert_eq!(
            m0_reloaded.epoch_root().as_bytes(),
            m0.epoch_root().as_bytes()
        );

        let (c2, _) = m0_reloaded.commit(vec![], &s0, 1003).unwrap();
        m1.apply_commit(&c2).unwrap();
        assert_eq!(
            m0_reloaded.epoch_root().as_bytes(),
            m1.epoch_root().as_bytes()
        );
    }
}
