//! Semantic ULID delta diff, apply, and keyed Merkle manifest roots for `zk_delta_only`
//! closed-loop mode.
//!
//! Original base documents remain strictly local. Only compressed, bucket-padded, AEAD-sealed
//! [`DocumentDelta`] objects (`DYNOSEAL` `Kind::Delta`) traverse the server. Every node is
//! hashed with `HMAC-SHA-256(K_ledger_block, ...)` so an observer without `K_ledger_block`
//! cannot perform dictionary attacks against block hashes, while local clients cryptographically
//! prove they started from the exact same base (`base_manifest_root`) and converged to the exact
//! same resulting state (`post_manifest_root`).
//!
//! Pure Rust (`sha2` only for HMAC-SHA-256), so the diff, apply, and keyed manifest root
//! algorithms compile identically on native targets and `wasm32-unknown-unknown`.

use super::{hex, unhex, Error};
use crate::hashing::canonical_json;
use crate::materializer::{CommentState, DocumentState, MaterializedNode, SuggestionState};
use engine_shared::NodeId;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const DELTA_VERSION: u8 = 1;
pub const MAX_DELTA_OPS: usize = 65_536;
const MANIFEST_EMPTY_DOMAIN: &[u8] = b"dynodoc.zk-manifest-empty\0v1\0";

/// Pure-Rust RFC 2104 HMAC-SHA-256 over `parts` using a 32-byte key (`K_ledger_block`).
/// Works identically in both native and `--no-default-features` WebAssembly builds.
pub fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Keyed Merkle root over a [`DocumentState`] in canonical ULID order using `K_ledger_block`.
///
/// - Each node leaf: `HMAC-SHA-256(K_ledger_block, 0x00 || canonical_json(node))`
/// - Tail metadata leaf (when comments/suggestions/removed_choices are non-empty):
///   `HMAC-SHA-256(K_ledger_block, 0x02 || canonical_json({comments, suggestions, removed_choices}))`
/// - Inner node: `HMAC-SHA-256(K_ledger_block, 0x01 || left || right)` (odd level padded with 32 zero bytes)
/// - Empty document: `HMAC-SHA-256(K_ledger_block, MANIFEST_EMPTY_DOMAIN)`
pub fn manifest_root(
    ledger_block_key: &[u8; 32],
    state: &DocumentState,
) -> Result<[u8; 32], Error> {
    let has_meta = !state.comments.is_empty()
        || !state.suggestions.is_empty()
        || !state.removed_choices.is_empty();
    if state.nodes.is_empty() && !has_meta {
        return Ok(hmac_sha256(ledger_block_key, &[MANIFEST_EMPTY_DOMAIN]));
    }
    let mut layer = Vec::with_capacity(state.nodes.len() + usize::from(has_meta));
    for node in state.nodes.values() {
        let value = serde_json::to_value(node).map_err(|_| Error::Malformed("document node"))?;
        let canonical = canonical_json(&value);
        layer.push(hmac_sha256(ledger_block_key, &[&[0x00], &canonical]));
    }
    if has_meta {
        let meta = json!({
            "comments": &state.comments,
            "removed_choices": &state.removed_choices,
            "suggestions": &state.suggestions,
        });
        let canonical = canonical_json(&meta);
        layer.push(hmac_sha256(ledger_block_key, &[&[0x02], &canonical]));
    }
    while layer.len() > 1 {
        if layer.len() % 2 == 1 {
            layer.push([0u8; 32]);
        }
        layer = layer
            .chunks_exact(2)
            .map(|pair| hmac_sha256(ledger_block_key, &[&[0x01], &pair[0], &pair[1]]))
            .collect();
    }
    Ok(layer[0])
}

fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// Minimal semantic delta operation addressed by stable ULID `NodeId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeltaOp {
    /// Insert a newly created node (ULID absent from base).
    NodeUpsert { node: MaterializedNode },
    /// Remove an existing node completely from the state map.
    NodeRemove { node_id: NodeId },
    /// Patch only changed attributes and JSON field entries of an existing ULID node.
    NodePatch {
        node_id: NodeId,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_some"
        )]
        parent_id: Option<Option<NodeId>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pos: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_some"
        )]
        var_name: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deleted: Option<bool>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        fields_set: BTreeMap<String, Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fields_remove: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fields_replace: Option<Value>,
    },
    /// Replace comments list when changed.
    CommentsSet { comments: Vec<CommentState> },
    /// Insert or update a single suggestion entry.
    SuggestionUpsert {
        id: String,
        suggestion: SuggestionState,
    },
    /// Remove a single suggestion entry.
    SuggestionRemove { id: String },
    /// Replace removed_choices set when changed.
    RemovedChoicesSet { removed_choices: BTreeSet<NodeId> },
}

/// A minimal semantic delta transforming a base state (`base_manifest_root`) into a new state
/// (`post_manifest_root`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentDelta {
    pub version: u8,
    pub base_manifest_root: String,
    pub post_manifest_root: String,
    pub ops: Vec<DeltaOp>,
}

impl DocumentDelta {
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != DELTA_VERSION {
            return Err(Error::Unsupported("delta version"));
        }
        unhex::<32>(&self.base_manifest_root, "base manifest root")?;
        unhex::<32>(&self.post_manifest_root, "post manifest root")?;
        if self.ops.len() > MAX_DELTA_OPS {
            return Err(Error::Limit("delta operations"));
        }
        Ok(())
    }
}

/// Compute a minimal semantic ULID [`DocumentDelta`] from `base` to `next`, binding keyed
/// manifest roots computed under `ledger_block_key`.
pub fn diff(
    ledger_block_key: &[u8; 32],
    base: &DocumentState,
    next: &DocumentState,
) -> Result<DocumentDelta, Error> {
    let base_manifest_root = hex(&manifest_root(ledger_block_key, base)?);
    let post_manifest_root = hex(&manifest_root(ledger_block_key, next)?);
    let mut ops = Vec::new();

    for id in base.nodes.keys() {
        if !next.nodes.contains_key(id) {
            ops.push(DeltaOp::NodeRemove {
                node_id: id.clone(),
            });
        }
    }
    for (id, next_node) in &next.nodes {
        match base.nodes.get(id) {
            None => ops.push(DeltaOp::NodeUpsert {
                node: next_node.clone(),
            }),
            Some(base_node) if base_node == next_node => {}
            Some(base_node) => {
                let parent_id = (base_node.parent_id != next_node.parent_id)
                    .then(|| next_node.parent_id.clone());
                let node_type = (base_node.node_type != next_node.node_type)
                    .then(|| next_node.node_type.clone());
                let pos = (base_node.pos != next_node.pos).then(|| next_node.pos.clone());
                let var_name =
                    (base_node.var_name != next_node.var_name).then(|| next_node.var_name.clone());
                let deleted = (base_node.deleted != next_node.deleted).then_some(next_node.deleted);
                let mut fields_set = BTreeMap::new();
                let mut fields_remove = Vec::new();
                let mut fields_replace = None;
                if base_node.current_fields != next_node.current_fields {
                    match (&base_node.current_fields, &next_node.current_fields) {
                        (Value::Object(old_map), Value::Object(new_map)) => {
                            for k in old_map.keys() {
                                if !new_map.contains_key(k) {
                                    fields_remove.push(k.clone());
                                }
                            }
                            fields_remove.sort();
                            for (k, v) in new_map {
                                if old_map.get(k) != Some(v) {
                                    fields_set.insert(k.clone(), v.clone());
                                }
                            }
                        }
                        _ => {
                            fields_replace = Some(next_node.current_fields.clone());
                        }
                    }
                }
                ops.push(DeltaOp::NodePatch {
                    node_id: id.clone(),
                    parent_id,
                    node_type,
                    pos,
                    var_name,
                    deleted,
                    fields_set,
                    fields_remove,
                    fields_replace,
                });
            }
        }
    }

    if base.comments != next.comments {
        ops.push(DeltaOp::CommentsSet {
            comments: next.comments.clone(),
        });
    }
    for id in base.suggestions.keys() {
        if !next.suggestions.contains_key(id) {
            ops.push(DeltaOp::SuggestionRemove { id: id.clone() });
        }
    }
    for (id, suggestion) in &next.suggestions {
        if base.suggestions.get(id) != Some(suggestion) {
            ops.push(DeltaOp::SuggestionUpsert {
                id: id.clone(),
                suggestion: suggestion.clone(),
            });
        }
    }
    if base.removed_choices != next.removed_choices {
        ops.push(DeltaOp::RemovedChoicesSet {
            removed_choices: next.removed_choices.clone(),
        });
    }

    if ops.len() > MAX_DELTA_OPS {
        return Err(Error::Limit("delta operations"));
    }
    Ok(DocumentDelta {
        version: DELTA_VERSION,
        base_manifest_root,
        post_manifest_root,
        ops,
    })
}

/// Apply `delta` deterministically onto `base`, failing closed if either `base_manifest_root`
/// before application or `post_manifest_root` after application does not match `ledger_block_key`.
pub fn apply(
    ledger_block_key: &[u8; 32],
    base: &DocumentState,
    delta: &DocumentDelta,
) -> Result<DocumentState, Error> {
    delta.validate_shape()?;
    let actual_base = hex(&manifest_root(ledger_block_key, base)?);
    if actual_base != delta.base_manifest_root {
        return Err(Error::Refused("delta base_manifest_root mismatch"));
    }

    let mut state = base.clone();
    for op in &delta.ops {
        match op {
            DeltaOp::NodeUpsert { node } => {
                state.nodes.insert(node.id.clone(), node.clone());
            }
            DeltaOp::NodeRemove { node_id } => {
                if state.nodes.remove(node_id).is_none() {
                    return Err(Error::Refused("delta removes missing node"));
                }
            }
            DeltaOp::NodePatch {
                node_id,
                parent_id,
                node_type,
                pos,
                var_name,
                deleted,
                fields_set,
                fields_remove,
                fields_replace,
            } => {
                let node = state
                    .nodes
                    .get_mut(node_id)
                    .ok_or(Error::Refused("delta patches missing node"))?;
                if let Some(p) = parent_id {
                    node.parent_id = p.clone();
                }
                if let Some(t) = node_type {
                    node.node_type = t.clone();
                }
                if let Some(p) = pos {
                    node.pos = p.clone();
                }
                if let Some(v) = var_name {
                    node.var_name = v.clone();
                }
                if let Some(d) = deleted {
                    node.deleted = *d;
                }
                if let Some(replacement) = fields_replace {
                    node.current_fields = replacement.clone();
                } else if !fields_set.is_empty() || !fields_remove.is_empty() {
                    let map = node
                        .current_fields
                        .as_object_mut()
                        .ok_or(Error::Malformed("node fields patch on non-object"))?;
                    for k in fields_remove {
                        map.remove(k);
                    }
                    for (k, v) in fields_set {
                        map.insert(k.clone(), v.clone());
                    }
                }
            }
            DeltaOp::CommentsSet { comments } => {
                state.comments = comments.clone();
            }
            DeltaOp::SuggestionUpsert { id, suggestion } => {
                state.suggestions.insert(id.clone(), suggestion.clone());
            }
            DeltaOp::SuggestionRemove { id } => {
                if state.suggestions.remove(id).is_none() {
                    return Err(Error::Refused("delta removes missing suggestion"));
                }
            }
            DeltaOp::RemovedChoicesSet { removed_choices } => {
                state.removed_choices = removed_choices.clone();
            }
        }
    }

    let actual_post = hex(&manifest_root(ledger_block_key, &state)?);
    if actual_post != delta.post_manifest_root {
        return Err(Error::Refused("delta post_manifest_root mismatch"));
    }
    Ok(state)
}

/// Seal a [`DocumentDelta`] into a `DYNOSEAL` `Kind::Delta` object (compressed -> bucket-padded
/// -> AEAD according to `options`) and return its content address and raw container bytes.
#[cfg(feature = "local")]
#[allow(clippy::too_many_arguments)]
pub fn seal_delta(
    doc_key: &super::keys::Key,
    key_id: [u8; 8],
    cid_key: &super::keys::Key,
    project: uuid::Uuid,
    document: uuid::Uuid,
    epoch: u32,
    revision: u64,
    delta: &DocumentDelta,
    options: super::seal::SealOptions,
) -> Result<(crate::shared_checkpoint::Address, Vec<u8>), Error> {
    delta.validate_shape()?;
    let value = serde_json::to_value(delta).map_err(|_| Error::Malformed("delta"))?;
    let ctx = super::seal::Context {
        project,
        document: Some(document),
        node: "delta",
        kind: super::seal::Kind::Delta,
        epoch,
        revision,
    };
    let bytes =
        super::seal::seal_with_options(doc_key, key_id, cid_key, &ctx, &[], &value, options)?;
    let addr = super::seal::address(&bytes)?;
    Ok((addr, bytes))
}

/// Open and validate a `DYNOSEAL` `Kind::Delta` container back into a [`DocumentDelta`].
#[cfg(feature = "local")]
#[allow(clippy::too_many_arguments)]
pub fn open_delta(
    doc_key: &super::keys::Key,
    key_id: [u8; 8],
    cid_key: &super::keys::Key,
    project: uuid::Uuid,
    document: uuid::Uuid,
    epoch: u32,
    revision: u64,
    bytes: &[u8],
) -> Result<DocumentDelta, Error> {
    let ctx = super::seal::Context {
        project,
        document: Some(document),
        node: "delta",
        kind: super::seal::Kind::Delta,
        epoch,
        revision,
    };
    let value = super::seal::open(doc_key, key_id, cid_key, &ctx, bytes)?;
    let delta: DocumentDelta =
        serde_json::from_value(value).map_err(|_| Error::Malformed("delta body"))?;
    delta.validate_shape()?;
    Ok(delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::materializer::SuggestionState;

    fn node(id: &str, parent: Option<&str>, pos: &str, text: &str) -> MaterializedNode {
        MaterializedNode {
            id: NodeId(id.into()),
            parent_id: parent.map(|p| NodeId(p.into())),
            node_type: if parent.is_some() {
                "paragraph".into()
            } else {
                "form".into()
            },
            pos: pos.into(),
            current_fields: json!({"label": text, "style": "body"}),
            var_name: None,
            deleted: false,
        }
    }

    #[cfg(feature = "local")]
    #[test]
    fn pure_hmac_matches_ring_hmac_bit_for_bit() {
        let key = [0xab; 32];
        let msg = b"dynodoc-zk-manifest-root-vector";
        let pure = hmac_sha256(&key, &[&[0x00], msg]);
        let ring_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
        let mut ctx = ring::hmac::Context::with_key(&ring_key);
        ctx.update(&[0x00]);
        ctx.update(msg);
        assert_eq!(pure.as_slice(), ctx.sign().as_ref());
    }

    #[test]
    fn semantic_delta_round_trips_patch_move_add_delete_and_metadata() {
        let key = [0x33; 32];
        let mut base = DocumentState::default();
        for n in [
            node("01J00000000000000000000000", None, "a0", "Root"),
            node(
                "01J00000000000000000000001",
                Some("01J00000000000000000000000"),
                "a1",
                "Clause 1",
            ),
            node(
                "01J00000000000000000000002",
                Some("01J00000000000000000000000"),
                "a2",
                "Clause 2",
            ),
            node(
                "01J00000000000000000000003",
                Some("01J00000000000000000000000"),
                "a3",
                "Clause 3",
            ),
        ] {
            base.nodes.insert(n.id.clone(), n);
        }

        let mut next = base.clone();
        // Edit one node's field and move its pos
        let n1 = next
            .nodes
            .get_mut(&NodeId("01J00000000000000000000001".into()))
            .unwrap();
        n1.current_fields = json!({"label": "Clause 1 revised", "style": "body"});
        n1.pos = "a1V".into();
        // Delete node 2
        next.nodes
            .remove(&NodeId("01J00000000000000000000002".into()));
        // Insert node 4
        let n4 = node(
            "01J00000000000000000000004",
            Some("01J00000000000000000000000"),
            "a4",
            "New Clause 4",
        );
        next.nodes.insert(n4.id.clone(), n4);
        next.comments.push(CommentState {
            node_id: Some(NodeId("01J00000000000000000000001".into())),
            body: "Checked by legal".into(),
        });
        next.suggestions.insert(
            "sug-1".into(),
            SuggestionState {
                target_node_id: Some(NodeId("01J00000000000000000000001".into())),
                detail: json!({"field": "label", "proposed": "Alternative wording"}),
                accepted: false,
                rejected_reason: None,
            },
        );
        next.removed_choices
            .insert(NodeId("01J00000000000000000000002".into()));

        let delta = diff(&key, &base, &next).unwrap();
        // Unchanged nodes (Root and Clause 3) must not appear in delta ops.
        let delta_json = serde_json::to_string(&delta).unwrap();
        assert!(!delta_json.contains("01J00000000000000000000003"));
        assert!(!delta_json.contains("Clause 3"));
        // Style field on Clause 1 didn't change, so its NodePatch must only emit `label`.
        let n1_patch = delta
            .ops
            .iter()
            .find_map(|op| match op {
                DeltaOp::NodePatch {
                    node_id,
                    fields_set,
                    ..
                } if node_id.0 == "01J00000000000000000000001" => Some(fields_set),
                _ => None,
            })
            .expect("node 1 patch");
        assert!(n1_patch.contains_key("label"));
        assert!(!n1_patch.contains_key("style"));

        let applied = apply(&key, &base, &delta).unwrap();
        assert_eq!(applied, next);

        // Fail closed on wrong local base.
        let mut wrong_base = base.clone();
        wrong_base
            .nodes
            .get_mut(&NodeId("01J00000000000000000000003".into()))
            .unwrap()
            .current_fields = json!({"label": "Different local original"});
        assert_eq!(
            apply(&key, &wrong_base, &delta).unwrap_err(),
            Error::Refused("delta base_manifest_root mismatch")
        );

        // Fail closed on wrong ledger key.
        assert_eq!(
            apply(&[0x44; 32], &base, &delta).unwrap_err(),
            Error::Refused("delta base_manifest_root mismatch")
        );

        // Fail closed on tampered post_manifest_root.
        let mut tampered = delta.clone();
        tampered.post_manifest_root = "ff".repeat(32);
        assert_eq!(
            apply(&key, &base, &tampered).unwrap_err(),
            Error::Refused("delta post_manifest_root mismatch")
        );
    }

    #[test]
    fn node_patch_clearing_parent_id_and_var_name_round_trips_through_json() {
        let key = [0x99; 32];
        let mut base = DocumentState::default();
        let mut child = node(
            "01J00000000000000000000001",
            Some("01J00000000000000000000000"),
            "a1",
            "Bound clause",
        );
        child.var_name = Some("clause_alpha".into());
        base.nodes.insert(
            NodeId("01J00000000000000000000000".into()),
            node("01J00000000000000000000000", None, "a0", "Root"),
        );
        base.nodes.insert(child.id.clone(), child);

        let mut next = base.clone();
        let edited = next
            .nodes
            .get_mut(&NodeId("01J00000000000000000000001".into()))
            .unwrap();
        edited.parent_id = None;
        edited.var_name = None;

        let delta = diff(&key, &base, &next).unwrap();
        let json_str = serde_json::to_string(&delta).unwrap();
        assert!(json_str.contains(r#""parent_id":null"#), "{json_str}");
        assert!(json_str.contains(r#""var_name":null"#), "{json_str}");

        let deserialized: DocumentDelta = serde_json::from_str(&json_str).unwrap();
        assert_eq!(deserialized, delta);

        let applied = apply(&key, &base, &deserialized).unwrap();
        assert_eq!(applied, next);
        let applied_node = &applied.nodes[&NodeId("01J00000000000000000000001".into())];
        assert_eq!(applied_node.parent_id, None);
        assert_eq!(applied_node.var_name, None);
    }

    #[cfg(feature = "local")]
    #[test]
    fn five_megabyte_document_with_three_sentence_edit_produces_tiny_sealed_bucketed_delta() {
        let project = uuid::Uuid::from_u128(10);
        let document = uuid::Uuid::from_u128(20);
        let root_key = super::super::keys::Key::from_bytes([0x5a; 32]);
        let doc_key = super::super::keys::doc_key(&root_key, project, document).unwrap();
        let cid_key = super::super::keys::cid_key(&root_key).unwrap();
        let ledger_key = super::super::keys::ledger_block_key(&doc_key).unwrap();
        let key_id = super::super::keys::key_id(1, &root_key);

        // Build ~5 MB document (500 paragraphs x ~10 KiB each).
        let mut base = DocumentState::default();
        let root_id = NodeId("01J00000000000000000000000".into());
        base.nodes.insert(
            root_id.clone(),
            node("01J00000000000000000000000", None, "a0", "Master Agreement"),
        );
        let para_body = "Confidential enterprise covenant paragraph text. ".repeat(210);
        for i in 1..=500u32 {
            let id = format!("01J000000000000000000{:05}", i);
            let n = node(
                &id,
                Some("01J00000000000000000000000"),
                &format!("p{i:05}"),
                &format!("Section {i}: {para_body}"),
            );
            base.nodes.insert(n.id.clone(), n);
        }
        let base_serialized_len = serde_json::to_vec(&base).unwrap().len();
        assert!(
            base_serialized_len > 4_800_000,
            "base size={base_serialized_len}"
        );

        // Make a 3-sentence edit across 3 paragraphs.
        let mut edited = base.clone();
        for (idx, text) in [
            (17, "SUPER-SECRET-SENTENCE-ONE revised valuation $42M."),
            (
                211,
                "SUPER-SECRET-SENTENCE-TWO board ratification date updated.",
            ),
            (
                489,
                "SUPER-SECRET-SENTENCE-THREE closing conditions satisfied.",
            ),
        ] {
            let id = NodeId(format!("01J000000000000000000{:05}", idx));
            edited.nodes.get_mut(&id).unwrap().current_fields =
                json!({"label": text, "style": "body"});
        }

        let delta = diff(ledger_key.as_bytes(), &base, &edited).unwrap();
        assert_eq!(delta.ops.len(), 3);

        let (addr, sealed_bytes) = seal_delta(
            &doc_key,
            key_id,
            &cid_key,
            project,
            document,
            1,
            1,
            &delta,
            super::super::seal::SealOptions::compressed(),
        )
        .unwrap();

        // Exit gate: < 4 KiB total sealed wire object, power-of-two bucket, zero plaintext leak.
        assert!(
            sealed_bytes.len() < 4096,
            "sealed delta must be < 4 KiB, got {} bytes",
            sealed_bytes.len()
        );
        let hdr = super::super::seal::validate(&addr, &sealed_bytes).unwrap();
        assert_eq!(hdr.kind, super::super::seal::Kind::Delta);
        assert!(hdr.is_deflated());
        assert!(hdr.is_delta_encoded());
        let wire_lossy = String::from_utf8_lossy(&sealed_bytes);
        assert!(!wire_lossy.contains("SUPER-SECRET"));
        assert!(!wire_lossy.contains("Confidential"));

        // Recipient opens and applies onto their local 5 MB base.
        let opened = open_delta(
            &doc_key,
            key_id,
            &cid_key,
            project,
            document,
            1,
            1,
            &sealed_bytes,
        )
        .unwrap();
        let reconstructed = apply(ledger_key.as_bytes(), &base, &opened).unwrap();
        assert_eq!(reconstructed, edited);
    }
}
