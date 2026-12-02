#!/usr/bin/env python3
"""Independent generator for conformance-v1.json and project-revision-v1.json (Python
standard library only).

Run:  python -I gen_conformance_vectors.py      (rewrites both files next to this file; the output is deterministic, so a clean `git diff` afterwards shows the
committed file is reproduced.)

These are the wire-level vectors other engines pin (docs/CONSUMER-CONTRACT.md). Nothing
here shares code with crates/engine-core/src/hashing.rs. It implements the documented
rules:

  * canonical JSON: object keys sorted by code point, compact separators, strings with
    only the escapes JSON requires (control characters below U+0020, `"` and `\\`),
    non-ASCII left as UTF-8; integers as written. Floats are not used here: their
    spelling follows serde_json's shortest round trip, which Python does not promise;
  * fingerprint: lowercase hex SHA-256 of the canonical JSON bytes;
  * content hash: SHA-256 over four fields, each preceded by its u64 big-endian byte
    length: the event type (UTF-8), the target node id (UTF-8, empty when absent), the
    canonical payload and the actor's 16 UUID bytes;
  * chain hash: SHA-256(content_hash || prev_chain_hash); the genesis predecessor is
    32 zero bytes;
  * Merkle root over a state's nodes in id order: leaf SHA-256(0x00 || canonical node
    JSON), inner SHA-256(0x01 || left || right), an odd level padded with 32 zero
    bytes; an empty state is 32 zero bytes;
  * range anchors (crates/engine-core/src/anchor.rs): a half-open range of Unicode
    scalars moves through a text edit's ops. Text inserted exactly at a boundary stays
    outside, text inserted strictly inside extends it; a deletion that overlaps the range,
    or that holds an empty range strictly inside it, leaves it unresolved (null). An
    empty range stays before text inserted at it;
  * project revision id (in project-revision-v1.json, so conformance-v1.json stays as
    tagged): SHA-256 over "dynodoc.project-revision\\0v1\\0", the project's 16 UUID bytes,
    then for each document head in document-UUID byte order the document's 16 UUID
    bytes, its seq as u64 big-endian and its 32-byte chain hash. A document without
    events is seq 0 with the zero hash.

Both this script and the Rust code were written from the same rules; the vectors catch
an implementation drift between them, not a misreading both share.
"""

import hashlib
import json
import os
import struct
import uuid

ZERO = bytes(32)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def content_hash(event_type, target, payload, actor):
    h = hashlib.sha256()
    for field in (event_type.encode("utf-8"), (target or "").encode("utf-8"), canonical(payload), uuid.UUID(actor).bytes):
        h.update(struct.pack(">Q", len(field)))
        h.update(field)
    return h.digest()


def merkle_root(nodes):
    if not nodes:
        return ZERO
    layer = [sha256(b"\x00", canonical(n)) for n in sorted(nodes, key=lambda n: n["id"])]
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(ZERO)
        layer = [sha256(b"\x01", layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


CANONICAL = [
    ("scalars", {"t": True, "f": False, "n": None, "i": 0, "neg": -42, "big": 18446744073709551615}),
    ("empty containers", {"o": {}, "a": [], "s": ""}),
    ("nested keys sort at every level", {"b": [1, {"z": None, "a": "x"}], "a": {"d": 1, "c": [{"y": 2, "x": 1}]}}),
    ("escapes", {"s": "\u0000\u001f\"\\/\b\f\n\r\t\u007f"}),
    ("keys by code point, not UTF-16", {"\U0001F600": 1, "～": 2, "a": 3, "Z": 4}),
    ("non-ASCII text stays UTF-8", {"text": "বাংলা é 👩🏽‍🔬 العربية"}),
    ("rich-text paragraph", {"type": "paragraph", "content": [{"type": "text", "text": "Hello ", "marks": [{"type": "bold"}]}, {"type": "hardBreak"}]}),
]

ACTOR = "0000000a-0000-4000-8000-00000000a001"
EVENTS = [
    ("NodeCreated", "01JA0000000000000000000001", {"node_id": "01JA0000000000000000000001", "node_type": "form", "parent_id": None, "pos": "a0", "fields": {"title": "Conformance"}}, ACTOR),
    ("FieldEdited", "01JA0000000000000000000001", {"node_id": "01JA0000000000000000000001", "field": "title", "value": "Conformance – v1"}, ACTOR),
    ("CommentAdded", None, {"body": "যাচাই", "node_id": None}, "0000000a-0000-4000-8000-00000000a002"),
]


def node(id_, parent, pos, fields, deleted=False, var=None, type_="paragraph"):
    return {"id": id_, "parent_id": parent, "type": type_, "pos": pos, "current_fields": fields, "var_name": var, "deleted": deleted}


ROOT = "01JA0000000000000000000001"
N2 = "01JA0000000000000000000002"
N3 = "01JA0000000000000000000003"
STATES = [
    ("empty", []),
    ("one node", [node(ROOT, None, "a0", {"title": "Doc"}, type_="form")]),
    ("two nodes", [node(ROOT, None, "a0", {"title": "Doc"}, type_="form"), node(N2, ROOT, "a0", {"content": {"type": "paragraph"}})]),
    (
        "three nodes, odd level, one tombstone, given out of id order",
        [
            node(N3, ROOT, "a1", {"content": "x"}, deleted=True),
            node(ROOT, None, "a0", {"title": "Doc"}, type_="form"),
            node(N2, ROOT, "a0", {"content": "বাংলা"}, var="intro"),
        ],
    ),
]


def map_range(ops, start, end):
    """Tag each old scalar with its index, replay the ops, read the range back."""
    tags, old = [], 0
    for op in ops:
        if op["kind"] == "retain":
            tags += [old + i for i in range(op["count"])]
            old += op["count"]
        elif op["kind"] == "delete":
            lo, hi = old, old + op["count"]
            if (lo < start < hi) if start == end else (lo < end and start < hi):
                return None
            old = hi
        else:
            tags += [None] * len(op["text"])
    tags += list(range(old, max(old, end, start)))
    kept_before = lambda limit: max([i + 1 for i, t in enumerate(tags) if t is not None and t < limit], default=0)
    if start == end:
        return [kept_before(start)] * 2
    first = min([i for i, t in enumerate(tags) if t is not None and t >= start], default=len(tags))
    return [first, max(first, kept_before(end))]


R, D, I = (lambda n: {"kind": "retain", "count": n}), (lambda n: {"kind": "delete", "count": n}), (lambda t: {"kind": "insert", "text": t, "style": 0})
# "hello world" (11 scalars); the anchor is "world" = 6..11 unless stated.
ANCHORS = [
    ("insert before", [R(6), I("big "), R(5)], 6, 11),
    ("insert at the start boundary", [R(6), I("X"), R(5)], 6, 11),
    ("insert at the end boundary", [R(11), I("!")], 6, 11),
    ("insert strictly inside", [R(8), I("-"), R(3)], 6, 11),
    ("delete before", [D(6), R(5)], 6, 11),
    ("delete overlapping the start", [R(5), D(2), R(4)], 6, 11),
    ("delete inside", [R(7), D(2), R(2)], 6, 11),
    ("delete after the end", [R(11), D(0)], 6, 8),
    ("delete adjacent after", [R(8), D(3)], 6, 8),
    ("implicit retain after the last op", [I("> ")], 6, 11),
    ("empty range, insert at it", [R(1), I("X"), R(10)], 1, 1),
    ("empty range, delete around it", [D(2), R(9)], 1, 1),
    ("empty range, delete ending at it", [D(1), R(10)], 1, 1),
    ("multi-byte inserts count scalars", [R(6), I("👩🏽‍🔬"), R(5)], 6, 11),
]


def project_revision(project, heads):
    out = b"dynodoc.project-revision\0v1\0" + uuid.UUID(project).bytes
    for h in sorted(heads, key=lambda h: uuid.UUID(h["document"]).bytes):
        out += uuid.UUID(h["document"]).bytes + struct.pack(">Q", h["seq"]) + bytes.fromhex(h["chain_hash"])
    return sha256(out)


def revision_cases(chain):
    project = "0190f2c4-7d3e-7a10-9c55-0123456789ab"
    a = {"document": "ffffffff-0000-4000-8000-000000000001", "seq": len(chain), "chain_hash": chain[-1]["chain_hash"]}
    b = {"document": "00000000-0000-4000-8000-000000000002", "seq": 1, "chain_hash": chain[0]["chain_hash"]}
    empty = {"document": "7fffffff-0000-4000-8000-000000000003", "seq": 0, "chain_hash": ZERO.hex()}
    return [
        ("project without documents", project, []),
        ("one document without events", project, [empty]),
        ("three documents, listed out of byte order", project, [a, empty, b]),
        ("the same heads in another project", "0190f2c4-7d3e-7a10-9c55-0123456789ac", [a, empty, b]),
    ]


def main():
    chain, prev = [], ZERO
    for event_type, target, payload, actor in EVENTS:
        c = content_hash(event_type, target, payload, actor)
        h = sha256(c, prev)
        chain.append(
            {
                "event_type": event_type,
                "target_node_id": target,
                "payload": payload,
                "actor_id": actor,
                "canonical_payload": canonical(payload).decode("utf-8"),
                "prev_chain_hash": prev.hex(),
                "content_hash": c.hex(),
                "chain_hash": h.hex(),
            }
        )
        prev = h
    doc = {
        "schema": "dynodoc.engine.conformance.v1",
        "description": "Independent Python hashlib/struct vectors (gen_conformance_vectors.py); never regenerate to hide codec drift.",
        "canonical_json": [
            {"name": n, "input": v, "canonical": canonical(v).decode("utf-8"), "fingerprint": sha256(canonical(v)).hex()}
            for n, v in CANONICAL
        ],
        "event_chain": chain,
        "merkle_root": [{"name": n, "nodes": nodes, "root": merkle_root(nodes).hex()} for n, nodes in STATES],
        "range_anchor": [{"name": n, "ops": ops, "start": a, "end": b, "mapped": map_range(ops, a, b)} for n, ops, a, b in ANCHORS],
    }
    revisions = {
        "schema": "dynodoc.engine.project-revision.v1",
        "description": "Independent Python hashlib/struct vectors (gen_conformance_vectors.py); never regenerate to hide codec drift.",
        "revisions": [
            {"name": n, "project": p, "heads": heads, "id": project_revision(p, heads).hex()}
            for n, p, heads in revision_cases(chain)
        ],
    }
    here = os.path.dirname(os.path.abspath(__file__))
    for name, value in (("conformance-v1.json", doc), ("project-revision-v1.json", revisions)):
        with open(os.path.join(here, name), "w", encoding="utf-8", newline="\n") as f:
            json.dump(value, f, ensure_ascii=False, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
