//! The E2EE fields of project commit v4 (protocol 4.3). Commit format v4 is owned by the
//! engine-merge work (merge records, relocations, policy); this adds only `sealed`, and the
//! rules a sealed commit obeys (decision 035 records the coordination):
//!
//! - `files` keys are document UUIDs equal to their entry's `document`;
//! - `message` is empty; the message and the path map are inline `DYNOSEAL` kind 5
//!   envelopes (base64url, no padding) under `K_meta`;
//! - at most 2048 files (the inline path map, OQ-PR-3);
//! - `sealed.epoch` and `sealed.membership_head` bind the commit to an epoch and a log
//!   position, which the service checks against the project's records.
use super::{seal, Error};
use crate::repository::{Commit, FileEntry};
use crate::shared_checkpoint::Address;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use engine_shared::DocumentId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_SEALED_FILES: usize = 2048;
/// The AAD node fields that tell a sealed message from a sealed path map.
pub const MESSAGE_NODE: &str = "commit.message";
pub const PATHS_NODE: &str = "commit.paths";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    pub epoch: u32,
    pub membership_head: String,
    pub message: String,
    pub paths: String,
}

/// One file entry inside a v5 `zk_delta_only` commit: keyed manifest roots before and after
/// the edit, plus the address of the opaque `DYNOSEAL` `Kind::Delta` blob. Zero structural
/// `DYNOTYP\0\x04` tree metadata is uploaded to the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkFileEntry {
    pub document: DocumentId,
    pub base_manifest_root: String,
    pub post_manifest_root: String,
    pub delta_object: Address,
}

/// Commit format v5 (`dynodoc.project-commit\0v5\0`): zero-knowledge delta-only commit.
/// Carries epoch, membership log head, sealed message & path map (`Kind::Meta`), and per-file
/// keyed manifest roots + `DYNOSEAL` `Kind::Delta` addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkDelta {
    pub epoch: u32,
    pub membership_head: String,
    pub message: String,
    pub paths: String,
    pub files: BTreeMap<String, ZkFileEntry>,
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| Error::Malformed("sealed envelope encoding"))
}

impl Sealed {
    /// Keyless structural checks of a sealed commit (the service's view).
    pub fn validate(&self, commit: &Commit) -> Result<(), Error> {
        if !commit.message.is_empty() {
            return Err(Error::Refused("a sealed commit carries its message sealed"));
        }
        if commit.files.len() > MAX_SEALED_FILES {
            return Err(Error::Limit("sealed commit files"));
        }
        if commit
            .files
            .iter()
            .any(|(key, file)| *key != file.document.0.hyphenated().to_string())
        {
            return Err(Error::Malformed(
                "sealed commit file keys must be document UUIDs",
            ));
        }
        if self.epoch == 0 {
            return Err(Error::Malformed("sealed commit epoch"));
        }
        super::unhex::<32>(&self.membership_head, "membership head")?;
        for envelope in [&self.message, &self.paths] {
            let (header, _) = seal::Header::parse(&decode(envelope)?)?;
            if header.kind != seal::Kind::Meta || header.epoch > self.epoch {
                return Err(Error::Malformed("sealed commit envelope"));
            }
        }
        Ok(())
    }
}

impl ZkDelta {
    /// Keyless structural checks of a v5 zero-knowledge delta commit (server and client view).
    pub fn validate(&self, commit: &Commit) -> Result<(), Error> {
        if commit.version != 5 {
            return Err(Error::Malformed("zk_delta requires commit version 5"));
        }
        if !commit.message.is_empty() {
            return Err(Error::Refused(
                "a zk_delta commit carries its message sealed",
            ));
        }
        if commit.sealed.is_some() {
            return Err(Error::Malformed(
                "zk_delta commit cannot also carry v4 sealed fields",
            ));
        }
        if self.files.len() > MAX_SEALED_FILES || commit.files.len() > MAX_SEALED_FILES {
            return Err(Error::Limit("zk_delta commit files"));
        }
        if self.files.len() != commit.files.len() {
            return Err(Error::Malformed(
                "zk_delta file map must match commit.files",
            ));
        }
        if self.epoch == 0 {
            return Err(Error::Malformed("zk_delta commit epoch"));
        }
        super::unhex::<32>(&self.membership_head, "membership head")?;
        for envelope in [&self.message, &self.paths] {
            let (header, _) = seal::Header::parse(&decode(envelope)?)?;
            if header.kind != seal::Kind::Meta || header.epoch > self.epoch {
                return Err(Error::Malformed("zk_delta commit envelope"));
            }
        }
        for (key, zk_file) in &self.files {
            if *key != zk_file.document.0.hyphenated().to_string() {
                return Err(Error::Malformed(
                    "zk_delta file keys must be document UUIDs",
                ));
            }
            if zk_file.document.0.is_nil() {
                return Err(Error::Malformed("zk_delta nil document"));
            }
            super::unhex::<32>(&zk_file.base_manifest_root, "base manifest root")?;
            super::unhex::<32>(&zk_file.post_manifest_root, "post manifest root")?;
            let expected = FileEntry {
                document: zk_file.document,
                state: zk_file.delta_object.clone(),
            };
            if commit.files.get(key) != Some(&expected) {
                return Err(Error::Malformed(
                    "zk_delta file entry must match commit.files",
                ));
            }
        }
        Ok(())
    }
}
