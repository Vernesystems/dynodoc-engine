//! Reproduces `fixtures/conformance-v1.json`, the wire vectors other engines pin
//! (docs/CONSUMER-CONTRACT.md). The fixture is written by
//! `fixtures/gen_conformance_vectors.py`, an independent pure-Python implementation;
//! never regenerate it to make one of these checks pass.
use engine_core::hashing::{canonical_json, chain_hash, content_hash, hex, merkle_root};
use engine_core::materializer::{DocumentState, MaterializedNode};
use engine_core::richtext::fingerprint;
use serde_json::Value;
use uuid::Uuid;

fn vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/conformance-v1.json")).unwrap()
}

#[test]
fn canonical_json_and_fingerprints() {
    let v = vectors();
    for case in v["canonical_json"].as_array().unwrap() {
        let name = &case["name"];
        let canonical = String::from_utf8(canonical_json(&case["input"])).unwrap();
        assert_eq!(canonical, case["canonical"].as_str().unwrap(), "{name}");
        assert_eq!(
            fingerprint(&case["input"]),
            case["fingerprint"].as_str().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn event_content_and_chain_hashes() {
    let v = vectors();
    let mut prev = [0u8; 32];
    for (seq, e) in v["event_chain"].as_array().unwrap().iter().enumerate() {
        assert_eq!(hex(&prev), e["prev_chain_hash"].as_str().unwrap(), "{seq}");
        let payload = canonical_json(&e["payload"]);
        assert_eq!(payload, e["canonical_payload"].as_str().unwrap().as_bytes());
        let content = content_hash(
            e["event_type"].as_str().unwrap(),
            e["target_node_id"].as_str(),
            &payload,
            &Uuid::parse_str(e["actor_id"].as_str().unwrap()).unwrap(),
        );
        assert_eq!(hex(&content), e["content_hash"].as_str().unwrap(), "{seq}");
        prev = chain_hash(&content, &prev);
        assert_eq!(hex(&prev), e["chain_hash"].as_str().unwrap(), "{seq}");
    }
}

#[test]
fn state_merkle_roots() {
    let v = vectors();
    for case in v["merkle_root"].as_array().unwrap() {
        let mut state = DocumentState::default();
        for node in case["nodes"].as_array().unwrap() {
            let node: MaterializedNode = serde_json::from_value(node.clone()).unwrap();
            state.nodes.insert(node.id.clone(), node);
        }
        assert_eq!(
            hex(&merkle_root(&state).unwrap()),
            case["root"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn rich_text_patches_make_and_apply() {
    let cases: Value =
        serde_json::from_str(include_str!("fixtures/richtext-fixtures.json")).unwrap();
    for (i, case) in cases.as_array().unwrap().iter().enumerate() {
        let made = engine_core::richtext::make_patch(&case["before"], &case["after"]).unwrap();
        assert_eq!(serde_json::to_value(&made).unwrap(), case["patch"], "{i}");
    }
}

#[test]
fn range_anchors_move_through_text_ops() {
    let v = vectors();
    for case in v["range_anchor"].as_array().unwrap() {
        let ops: Vec<engine_shared::richtext::TextOp> =
            serde_json::from_value(case["ops"].clone()).unwrap();
        let (start, end) = (
            case["start"].as_u64().unwrap() as u32,
            case["end"].as_u64().unwrap() as u32,
        );
        let expected: Option<(u32, u32)> = serde_json::from_value(case["mapped"].clone()).unwrap();
        assert_eq!(
            engine_core::anchor::map_ops(&ops, start, end),
            expected,
            "{}",
            case["name"]
        );
    }
}

#[test]
fn project_revision_ids() {
    let v: Value =
        serde_json::from_str(include_str!("fixtures/project-revision-v1.json")).unwrap();
    let uuid = |value: &Value| Uuid::parse_str(value.as_str().unwrap()).unwrap();
    for case in v["revisions"].as_array().unwrap() {
        let heads: Vec<engine_core::project_revision::Head> = case["heads"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| engine_core::project_revision::Head {
                document: uuid(&h["document"]),
                seq: h["seq"].as_u64().unwrap(),
                chain_hash: ::hex::decode(h["chain_hash"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            })
            .collect();
        let id = engine_core::project_revision::id(uuid(&case["project"]), &heads).unwrap();
        assert_eq!(hex(&id), case["id"].as_str().unwrap(), "{}", case["name"]);
    }
}
