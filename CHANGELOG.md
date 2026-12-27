# Changelog

## Unreleased

### Event hashes cover numbers as JSONB stores them - 2026-12-27

- An event whose payload held a number that JSONB respells (`1e16`, `-0.0`) failed chain
  verification permanently. Its numbers are now converted before hashing and storing. Hash
  formulas and stored events are unchanged; an event already stored this way still fails.

### Dependencies - 2026-12-03

- `hpke` 0.12.0 to 0.15.2 (#195, key grants migrated to `hpke` 0.15).
- `thiserror` 2.0.18 to 2.0.21 (#194), `clap` 4.6.7 to 4.6.10 (#197), `regex` 1.13.1 to 1.13.2 (#196), `uuid` 1.28.0 to 1.29.3 (#193).

## engine-v0.3.0 - 2026-12-02

Tagged at `09157b1` (PRs #198, #200, #201; decision drafts 047, 048, 049; additive migration 0146).

### Terminal-client reads, `events:read` and the key-class re-check (decision 045) - 2026-12-02

- `GET /projects/{id}/change-requests` and `/drafts` accept a `project:read` device session,
  read as the same person.
- `GET /projects/{id}/documents/{document}/verify` (`project:read`) and `.../events` (the new
  person scope `events:read`), for a live file inside the token's project. `events:read`
  reads the file's whole content history, so a key's `all` mode never covers it; only an
  explicit grant gives it, and only to a person's key. Migration 0146 widens the scope
  checks (additive).
- `key_reaches` checks the key's class on every request: an AI agent's key reaches only
  `content:*`, a person's key never does. `all` mode is refused for an agent key (400).
- Ported from Vernesystems/dynodoc #35, #36 and #38.

### Project change feed (backlog B5) - 2026-12-02

- `GET /projects/{id}/stream` (SSE, account logins of project members): every live file's
  events in one feed, resumable from a cursor token (the per-file seq vector) given as
  `?since=` or `Last-Event-ID`. Gaps and lagging channels are read from storage; files that
  join or leave are picked up every 60 seconds (docs/PROJECT-REVISION.md). A 250-file
  replay, resume and live-push test. No migration, event or change to existing responses.
- Not built: MCP `resources.subscribe` (needs a decision on agent access to project heads).

### Project revision vector (backlog B3) - 2026-12-02

- `GET /projects/{id}/revision` (`project:read`): every live, readable file's event-chain
  head `(head_seq, chain_hash)`, the checkpoint state root at that head when one exists,
  and a content-addressed revision id, read in one snapshot so a transaction that writes
  several files moves the vector whole (docs/PROJECT-REVISION.md).
- `engine_core::project_revision::id` (pure): the id from heads alone, so a synced client
  or another engine computes the same id. Vectors in `project-revision-v1.json`, written by
  the independent generator; `conformance-v1.json` is unchanged.
- No migration, event, stored row or change to existing responses.

## engine-v0.2.0 - 2026-12-01

The first release under the [consumer contract](docs/CONSUMER-CONTRACT.md). Everything
below down to `0.1.0` shipped since 2026-09-22; the `engine-v0.1.0` tag (`bb007d6`,
2026-11-28) marked the engine-admin split without a changelog section of its own.

### Versions, conformance vectors, pull requests #153 to #190 and backlog B1, B4, B9, B12 - 2026-12-01

- Versioning policy and published wire vectors for other engines
  (`docs/CONSUMER-CONTRACT.md`, `tests/fixtures/conformance-v1.json`).
- `engine-core` feature `local`: the SQLite project repository, relocation, lineage,
  transparency and encrypted projects without the PostgreSQL driver.
  `persistence` = `local` + PostgreSQL. `cargo tree -e features,no-dev -p engine-core
  --no-default-features --features local` shows no `sqlx-postgres`.
- Range anchors (`engine_core::anchor`, docs/COMMENT-RANGE-ANCHOR-PROPOSAL.md): check a
  scalar range against a node's content hash and quote, move it through verified
  rich-text patches (boundary inserts stay outside; overlapping deletes and structural
  edits leave it unresolved), and suggest a new range from the quote and context.
  Pure, with vectors in `conformance-v1.json`. Ported from Asten's `asten-blocks`,
  whose spans expand at boundaries and shrink at deletions instead. No event, API or
  stored-format change: nothing records anchors yet.
- Browser-assisted CLI login endpoints (#154) and operator CLI fixes (#153).
- Dependencies: url 2.5.9 (#147), thiserror 2 (#149), getrandom 0.4.3 (#148),
  zeroize 1.9.2 (#150).
- Engine core: diff3-grapheme keeps text that starts with U+FFFC (#173), DOCX import
  ignores tab-stop definitions (#174), SheetShift merges cells beyond `columns` (#175),
  formula rewrites keep a reversed range's orientation (#185), the OOXML reader refuses
  signed character references (#186).
- API: export tokens map the nodes of the requested revision (#176); an empty or
  over-long `Idempotency-Key` is a 400 (#177). `engine-admin openapi --out -` writes
  to standard output (#187).
- Agent protocol: fitting tries the complete response first (#178), half word
  boundaries for whole-word find (#179), bounded `detail=text` for long changed runs
  (#182) and large added blocks (#188), displayed titles and sheet names match (#183),
  no `sum=inf` in the column profile (#184).
- `.github/CODEOWNERS` removed (#190).
- Agent `read` (`blocks`, `blocks:read`, `cells`, `slides`, MCP `read`) accepts
  `max_bytes` up to 512,000, so one block at the 100,000-character write limit, even in
  four-byte characters, is read whole (#189). Other tools keep 64,000. The MCP
  backend's response cap follows the read cap; discovery reports `read_max_bytes`.
- A written expression field (`relevance`, `constraint`, `calculation`,
  `required_expression`) may not name an empty variable `${}` (#159). Replay and
  integrity accept stored expressions unchanged.
- Node lineage across documents (decision 044, backlog B4): pure
  `relocation::origin`/`derived` (WebAssembly `relocationOrigin`/`relocationDerived`),
  a `lineage` walk over any `History`, and `GET /projects/{id}/nodes/{node}/lineage`.
  Recomputed from signed records and states; nothing stored, no migration.
- The SSE test asserts that a write pushes its event (within 2 s, no polling) instead
  of 100 ms of wall clock; it runs and blocks on every platform again.


### vsss-rs 6 for the escrow ceremony - 2026-11-29

`vsss-rs` 5.4.0 to 6.0.1 (Dependabot #151), which removes `crypto-bigint` 0.5.5 and 0.6.1
from `Cargo.lock` and clears RUSTSEC-2026-0387 from `cargo audit`. vsss-rs 6 takes a
`rand_core` 0.10 generator, so `escrow::split` now draws from `getrandom::SysRng` (getrandom
0.4, already in the lockfile, now with `sys_rng`). `hpke` keeps `rand_core` 0.6. The escrow
share format is unchanged: shares written with vsss-rs 5.4 combine under 6.0.1 (checked by
recovering four 3-of-5 subsets of a 5.4 ceremony). An OS generator failure while splitting
now panics instead of returning `Error::Random`. No migration, event format or API change.
Still reported: `rsa` 0.9.10 (RUSTSEC-2023-0071), in `Cargo.lock` only and not built.

### Open pull requests #126 to #141 integrated - 2026-11-22

- Incremental history archive import, offline recovery preflight, historical file diff
  and signed state-export attestations (#126 to #129); the diff's line search stops
  after 2 s and attestation trust anchors are validated (review patches).
- Multi-codec historical reader with bounded fallback past corrupt periodic checkpoints,
  a read-only retention report that also pins staged commits, compact v3 named and
  deployed snapshots (migration **0143**, renumbered from the contributor's 0056) and a
  read-only `shared-reencode-check` (#130 to #134).
- The PR-73 compact node id measurement: no change; the prototype stays with its
  benchmark, not in `engine-shared` (#135).
- serde_json 1.0.154, unicode-normalization 0.1.26, zeroize 1.9.1, sha2 0.11.1 and
  utoipa 6.0 (`openapi.yaml` regenerated, order of nullable `oneOf` entries only).

### Dependency security advisories - 2026-11-09

Lockfile-only updates, found by `cargo audit`: `orion` 0.18.0 to 0.18.1 (RUSTSEC-2026-0426,
RUSTSEC-2026-0428; used through `pasetors`) and `webpki-roots` 1.0.7 to 1.0.11
(RUSTSEC-2026-0381, distrusted emSign intermediates; used through `reqwest`). No source,
migration, event format or API change. Still reported and not fixed here: `crypto-bigint`
0.5.5 through `vsss-rs`/`elliptic-curve` (RUSTSEC-2026-0387; the fix needs a major upgrade
upstream), and `crypto-bigint` 0.6.1 and `rsa` 0.9.10 (RUSTSEC-2023-0071), which are in
`Cargo.lock` only and are not built by any workspace crate.

### Windows private files inside private directories - 2026-11-09

Private files and directories created inside a directory that is already private no longer
fail with "cannot restrict ... to the current user" when the process's default access list
holds a logon session entry (`NT AUTHORITY\LogonSessionId_X_Y`, read/execute). That entry
is now removed by SID with SYSTEM and Administrators; the SID comes from the system
`whoami /logonid`, is accepted only as `S-1-5-5-<digits>-<digits>` and is asked once per
process. Verification is unchanged and still refuses any other entry. This affected
archive import and verification and state export on such hosts. No format or API change.

### Application engine at 4f0e7a3 (decisions 024 to 043) - 2026-11-08

Synchronized `engine-shared`, `engine-core`, `engine-agent`, `engine-mcp`, `engine-api`,
`engine-cli`, migrations 0056 to 0142 and `openapi.yaml` from application `4f0e7a3`, and
added `engine-wasm` (`dynodoc-engine-wasm`). The incremental history archive export (#122,
#123) and the engine's own richtext fixture are kept. New in source, none of it deployed:

- Agent sessions, agent blame and project memory with MCP memory tools (026); MCP writes
  held for a person's confirmation, sealed agent authorship and organisation agent-client
  policy (029, 038); OAuth 2.1 for remote MCP clients and MCP over HTTP sessions.
- Ledger mode beside repository mode, storage manifests, relay, block states and partial
  rebase (025, 028, 040).
- Directory primitives for enterprise identity: sign-in by `(issuer, subject)`, scoped
  `/internal/directory/*` routes, source-tagged membership reconciliation and organisation
  sign-in settings (031); identity protocols themselves are not part of the engine.
- History horizons, shared object collection and a transparency log with a separate
  witness binary, `dynodoc-witness` (032).
- Automatic node resolution and cross-document merge (033); merge policies, history holds
  and structural merge (042).
- Resumable uploads, import jobs and shared object budgets for large files (034); object
  storage on the filesystem or S3 with a deletion queue (037, 043).
- Encrypted projects (HPKE key grants, Shamir escrow), at-rest data keys with Vault, AWS,
  Google Cloud and Azure key providers, device key rotation and legacy plaintext erasure
  (035, 041); PKCS#11 hardware device keys in `engine-cli` (039).
- Sessions, roles and service accounts, a mail outbox, event fan-out over `NOTIFY`,
  re-authentication for sensitive actions and metrics (037, 043).
- A pure build of `engine-core` and `engine-shared` without PostgreSQL, tokio or ring, and
  its WebAssembly exports with frozen parity vectors (036).

### Opt-in shared checkpoints - 2026-10-10

Added versioned full-state content objects, stable-key radix maps, document-scoped
memory/PostgreSQL stores, verified atomic checkpoint publication/load and an
operator CLI. Migration 0025 is additive; legacy snapshots/events and the HTTP
schema are unchanged. Admin erasure previews/receipts count the new data and audited
document erasure removes it. New codec/property/DB regressions and a synthetic
storage-growth benchmark cover the first part-2 slice. Default-path adoption,
large text/assets and portable commits remain open. See the evolution handoff for
source synchronization, exact checks and CI. Pinned SQL checkouts to LF to prevent
Windows line-ending conversion from changing SQLx migration checksums.


### Repository foundations and bounded replay - 2026-10-10

Synchronized from application `667ecb6`. Local lint, 204 tests, documentation and
unchanged generated OpenAPI checks passed. Centralized historical reconstruction in a core nearest-checkpoint reader with a
streamed suffix, revision/gap rejection and replay accounting. Historical batches
and draft bases reuse it. Chain verification streams rows, and snapshot cadence
reads sequence metadata only. Added checkpoint-boundary/replay-equivalence/scope
and cross-node validation dependency regressions. No migrations, event format or
HTTP schema changes. Shared content storage/offline commit exchange remain planned;
new product/status/handoff documents establish their acceptance gates.


### Date-only application contract documentation - 2026-10-06

Documented application 8c7461d date-only Excel/Sheets observations, native calendar
round-trip/timezone checks, merged-cell preflight and retained retry/recovery IDs.
Client code remains in the application. No Rust, migration, event or OpenAPI
changes; engine source remains synchronized at d6666a2. Native-host acceptance,
structural/formatting sync and marketplace distribution remain open.

### Historical checkpoints and recovery support - 2026-10-06

Synchronized from application a286aee276dff03f01c529485566115cc7024658. Both checkpoint
GET endpoints accept optional through_seq and return exact canonical historical
state/hash under current membership/scoped-key checks. Reject invalid/future
revisions; omitted selector retains current-head behavior. Native connectors use
this to verify sidecar recovery before identity binding. They remain application
code. No migration/event-format changes. Local lint, four integration tests and
generated MIT OpenAPI pass; independent CI runs all 199 tests.


### Projects and portable provenance - 2026-10-06

Synchronized from application 2a289ce2fe5fc0071fc45596fdf39b66aca10af7: invite-only Projects, aggregate
files/requests/private own drafts, inherited review defaults and submission Watch.
Added anchored immutable change bundles, atomic proposals/durable retry receipts,
scoped revocable seven-day editor keys and current-access/session/expiry checks.
New migrations 0022/0023 only; historical migrations and event formats unchanged.
Three integration tests exercise privacy, policy, retries, scoping and audited
document/private-account erasure. Regenerated API and current capability docs.
Word/Google Docs clients remain application development prototypes; no production
deployment, real-host acceptance or marketplace publication is implied.

Local verification passed formatting/Clippy, all 198 tests (including SSE),
documentation (existing Rustdoc warnings) and regenerated MIT OpenAPI.

### Application synchronization - 2026-10-06

Synchronized the Rust service from application `52c2447`: change-request lifecycle,
strict unrelated-content merging, roles/review policies/approvals, content
fingerprints and copy detection, permission-aware in-app notifications and
administrative deletion updates. Added migrations `0020`/`0021` and their existing
regression tests. Historical migrations and event serialization are unchanged.
Standalone MIT packaging, Rust 1.96 and the local golden replay fixture are retained.
Regenerated OpenAPI; documented current capabilities and remaining work.

At that earlier synchronization Projects was unimplemented; invitation emails live in the
hosted web gateway. No production deployment, binary or crates.io release is
implied. Local Windows verification: formatting/Clippy passed; 194 tests passed
with the existing 100 ms SSE test filtered after it timed out both in the full
run and alone. Its code and threshold are unchanged. Documentation built (with
Rustdoc link warnings) and OpenAPI was regenerated. Linux CI runs all 195 tests.

### Earlier standalone fixes

Worksheet protection now runs through the governance gate, including structural
operations and suggestion acceptance. Authors can explicitly unprotect; discussion
and proposals remain available. This prevents accidental edits and is not password
security. Snapshot diffs apply explicit unprotection before content and protection
after content, including new worksheets. Older snapshots can clear the flag.
Idle event streams now acknowledge immediately instead of waiting for the first
heartbeat; comments do not change replay cursors. No event format or migration changes.

## 0.1.0 — 2026-09-22

Initial standalone source release from Dynodoc: four Rust crates, immutable
migrations, generated API, tests and fixtures. MIT license authorized by the owner.
Community policies, local PostgreSQL setup and independent CI added. Existing
content-event and database migration formats are unchanged. No binary or crates.io
release is implied by this entry.

## Six-editor provenance (6 October 2026)

- Sync service/tests from application 348bef9da0be3a72e1f3eeca57225d60aef71420.
- Add immutable migration 0024 for Word/Docs, Excel/Sheets and PowerPoint/Slides keys.
- Validate file kind on connection creation; retain scoped retries and revocation.
- Native adapter source and acceptance remain application responsibilities.

