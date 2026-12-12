# Project revision vector and change feed

2 December 2026, backlog item B3. A project's live documents each have their own
hash-chained event log. The revision vector names one consistent position of all of them
at once, so a consumer (Asten's diagnostics, a bisect, a reproducibility check) can record
"this result was computed from exactly these documents at exactly these heads".

No migration, no new event and no stored row: the vector is read, and its id is computed.

## `GET /projects/{id}/revision`

Project members, and device sessions with `project:read` for that project. Non-members and
unknown projects receive 403.

```json
{
  "project_id": "…",
  "revision": "<64 hex>",
  "documents": [
    {"document_id": "…", "head_seq": 12, "chain_hash": "<64 hex>", "state_root": null, "state_codec": null}
  ],
  "sealed": []
}
```

- `documents` holds every live (not trashed) file of the project that the caller can read,
  sorted by document id. A file without events has `head_seq` 0 and the zero hash.
- `state_root` and `state_codec` are the shared checkpoint's state root and codec version
  when a checkpoint exists at exactly `head_seq` (docs/SHARED-CHECKPOINTS.md), else null.
  Roots of different codecs differ for the same state. Neither is part of the id.
- The vector is the caller's view: files the caller cannot read are left out. Today every
  project member can read every file of the project, so all members see the same id.
- `sealed` lists the ids of end-to-end encrypted files. Their content is in sealed project
  commits, not in the event log, so the vector does not cover them; their project commit
  address does.
- At most 4,096 files (the project commit limit); a larger project receives 409.

## Atomicity

The vector is one SQL statement, so one database snapshot; the role functions it calls are
`STABLE` and read the same snapshot. A transaction that appends to several files (for
example a change spanning chapters) is therefore in the vector whole or not at all. The
test checks the visible behaviour: with such a transaction open the vector is unchanged,
and after it commits both heads have moved. (It cannot provoke a torn read itself; the
guarantee comes from the single statement.)

## The id

```text
SHA-256("dynodoc.project-revision\0v1\0" || project UUID (16 bytes)
        || for each head, in document-UUID byte order:
           document UUID (16) || head_seq (u64 big-endian) || chain_hash (32))
```

`engine_core::project_revision::id` computes it in the pure build (no database, also
WebAssembly-safe). It refuses two heads for one document, and a head where seq 0 and the
zero hash do not go together.

The id depends only on values every replica of the chains holds. A client that synced the
same heads, for example through `GET /documents/{id}/provenance` (`through_seq`,
`chain_hash`), computes the same id offline, and an independent implementation can check
itself against `crates/engine-core/tests/fixtures/project-revision-v1.json`. Equal heads
give equal ids on every machine; nothing about the id is a server counter or a timestamp.

Checkpoint state roots stay out of the id. A checkpoint is derived from the chain and is
created lazily, so hashing it would change the id without an edit. The chain hash already
commits to the whole history.

## Relation to project commits

The portable project history (local repository, published project commits) already binds
documents atomically: a signed commit maps each path to a state root. That is the revision
of a committed project. The vector here is the revision of the live documents between
commits. A local-first consumer with its own event chains computes the id with the same
pure function.

## Limits

- Membership is part of the vector: moving an unsealed file into or out of the project,
  trashing or restoring it changes the id, as it should.
- Sealed files are not covered: adding, removing or editing one does not change the id.
  Their revision is the sealed project commit's address.
- The vector is the current one. A past vector is not stored; a consumer that needs it
  keeps the vector it read (the response is small: 56 bytes of input per file).

## `GET /projects/{id}/stream` (backlog B5)

One Server-Sent Events feed of every live file's events in the project, for an incremental
consumer that would otherwise open one stream per file. Account logins of project members,
as for `GET /documents/{id}/stream`; non-members receive 403.

A project has no global event order: each file has its own chain. The position is therefore
the vector of per-file sequences, sent as a **cursor token**:

```text
base64url, no padding ( 0x01 || for each file with seq > 0, in UUID byte order:
                        file UUID (16 bytes) || seq as unsigned LEB128 )
```

A file absent from the token is at seq 0, so `AQ` (the empty vector) means "every file from
its first event". The token is opaque to most clients; the format is written down so a
client can build one from heads it already holds.

Frames, in order:

- `: connected` (a comment), at once.
- `removed` (`{"document_id"}`) for a file in the resume cursor that is no longer a live,
  readable, unsealed file of the project.
- Event frames, as on the file stream: `event:` the event type, `data:` the event JSON with
  `document_id` and `seq`. They carry no `id`.
- `cursor` (`{"cursor": token}`, and the token as the SSE `id`) after every ten storage
  pages of a long catch-up, at its end, and after each burst of live events. Without a resume
  position, the first frame after `connected` is the cursor of the current heads.

Resume with `?since=<token>` or the `Last-Event-ID` header (what an `EventSource` sends: the
last `cursor` frame's id). Every event after that cursor is sent, in seq order per file;
events after it may be sent again, so a client keeps the highest seq it applied per file and
skips repeats. A malformed token, or a seq past a file's head, is a 400.

Live events arrive through the per-file channels (across replicas when event fan-out is on);
a gap or a lagging channel is read from storage, so a slow reader loses nothing. Every 60
seconds the login and project role are checked again and the file set is re-read: a file
that joined is sent from its first event, a file that left gets a `removed` frame, and a file
whose head is past the cursor (a write on another replica without fan-out) is caught up.

The test `project_stream_resumes_without_loss_over_250_files` replays 250 files (1,146
events, one file longer than a storage page) from `AQ`, dropping the connection after the
first catch-up cursor and resuming from it; resumes after 50 files changed while
disconnected (exactly those 50 events); resumes by `Last-Event-ID`; receives a live push;
and checks the per-person limit. It prints the timings.

Limits:

- A cursor names each file with seq > 0: about 18 bytes per file before base64, so roughly
  6 KB for 250 files. Very large projects should resume with `?since=` from a client that
  allows long URLs, or open the stream without a cursor after reading `GET .../revision`.
- A stream holds one subscription per file, counted against the per-file limit of 100. A
  person may hold at most 4 project streams per server process; the fifth gets 429.
- Membership is re-read every 60 seconds, so a file that joins, or a lost role, takes
  effect within that time (a file stream checks on every frame).
- File metadata (titles, settings) is not in the feed; neither are drafts or change requests
  before they merge.
- Device sessions are not accepted, as for file streams. The MCP `resources.subscribe`
  capability is not built yet: an agent key holds `content:*` scopes, not `project:read`,
  so it needs an owner decision on how an agent observes project heads.
