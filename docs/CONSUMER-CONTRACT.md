# Versions and conformance vectors for engine consumers

For other engines and applications that build on dynodoc-engine, or must agree with it
on the wire. Asten's `asten-blocks` is the first such consumer.

## Versions

- All workspace crates share one version, `[workspace.package] version` in `Cargo.toml`.
- A release is a git tag `engine-vX.Y.Z` on a `main` merge commit, with a matching
  `## engine-vX.Y.Z` section in `CHANGELOG.md`. There is no crates.io package; pin
  the tag:

  ```toml
  engine-core = { git = "https://github.com/Vernesystems/dynodoc-engine", tag = "engine-v0.2.0", default-features = false, features = ["local"] }
  ```

- While the version is `0.x`, a minor bump may break the Rust API or a wire format, and
  a patch bump changes neither. From `1.0` normal semantic versioning applies.
- The HTTP API is versioned separately, by `info.version` in `openapi.yaml`.

## What the version covers

- **Rust API:** `engine-shared`, and `engine-core` built with `default-features = false`
  (the pure modules) or with `features = ["local"]` (adds the SQLite project repository,
  relocation, lineage and transparency, without the PostgreSQL driver). The
  `persistence` feature and the server crates (`engine-api`, `engine-admin`, `engine-mcp`)
  are covered only as far as their changelog entries say.
- **Wire formats,** pinned by the vectors below: canonical JSON, fingerprints, event
  content and chain hashes, the state Merkle root, project revision ids, rich-text patches
  and merge results.
  A change to any of them is breaking. It gets a new vector file (`-v2`) beside the old
  one, which is never edited, and a changelog entry.

## Vectors

All files are in `crates/engine-core/tests/fixtures/`. Pin them by tag, for example
`https://raw.githubusercontent.com/Vernesystems/dynodoc-engine/engine-v0.2.0/crates/engine-core/tests/fixtures/conformance-v1.json`.

| File | Covers | Checked by |
|---|---|---|
| `conformance-v1.json` | canonical JSON and fingerprints, event content and chain hashes, state Merkle roots, range-anchor mapping through text ops. Written by the independent `gen_conformance_vectors.py`, whose docstring states the rules. | `tests/conformance_vectors_test.rs` |
| `richtext-fixtures.json` | `RichTextPatch`: `make_patch(before, after)` and `apply_patch(before, patch)` | `tests/richtext_test.rs` |
| `wasm-parity-v1.json` | canonical JSON lexemes, a 22-event log with its chain and replayed state hash, workspace merges and text merges | `crates/engine-wasm/tests/parity.rs` |
| `merge-policy-v1.json` | merge-policy canonical form and hash | `tests/merge_policy_vectors_test.rs` |
| `content-v1.json` | chunked byte-content leaf and root hashes | `shared_checkpoint::content` tests |
| `project-revision-v1.json` | project revision ids over document event-chain heads (`engine_core::project_revision`, docs/PROJECT-REVISION.md). Written by the same independent generator. | `tests/conformance_vectors_test.rs` |

**Actors.** The content hash frames the actor's 16 UUID bytes. The engine does not
define how string actor ids map to UUIDs. A consumer with string actors chooses that
mapping as part of its own contract and must keep it stable.

## Copies of the engine

The hosted application keeps its own copy of these crates and ports engine releases into
it. At `engine-v0.2.0` that copy adds the `dynodoctl` crate and differs from this
repository in 11 files under `crates/`. Nine are its own additions: crate metadata in
seven `Cargo.toml` files, two rich-text node types in `richtext.rs`, and a vendored-SDK
parity test. The other two are CLI names in operator-facing strings. Its migrations are
identical. Each port PR in the application records the engine tag it matches.
