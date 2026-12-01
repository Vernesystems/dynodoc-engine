# 044. Node lineage across documents is recomputed, not stored

Status: built in source on 1 December 2026 (engine `feat/engine-core-local-feature`, backlog
item B4). No migration.

## Question

A relocation record (decision 033, cross-document design 4.3) moves, copies, splits or joins
a subtree between documents and re-mints its node ids. Lineage asks which source node a
derived node came from, or what a source node became. The answer can be stored per derived
node, or recomputed from the records.

## Choice: recompute

A derived id is `dest_id(relocation_id, source_id)`, a SHA-256 of the signed record's id and
the source id. Given the record and the source state of the commit's parent, the subtree
under the record's roots gives every candidate, and hashing the candidates answers in both
directions. `relocation::origin` and `relocation::derived` do this as pure functions; the
WebAssembly engine exposes them as `relocationOrigin` and `relocationDerived`.
`relocation::lineage` walks first parents over any `History` (the local repository, or
published commits on the service, `GET /projects/{id}/nodes/{node}/lineage`).

| | Stored map | Recomputed |
|---|---|---|
| Storage | One row per relocated node: up to 10,000 per record, 256 records per commit. A new table, or a change to the signed commit format. | None beyond the records and states that already exist. |
| Append-only | An insert-only table fits, but it is a second copy of derivable data. A commit-format change would alter signed bytes. | Nothing new is written. Signed commits, events and snapshots are unchanged. |
| Query cost | One indexed lookup per step. | Per step: read one source state and hash its relocated subtree (at most 10,000 SHA-256). The service already reads these states to verify every v4 commit at publication. |
| Verification | A stored row must itself be checked against the record, or trusted. | The answer is derived from signed records and verified states, so it is as trustworthy as they are. Any replica gets the same answer. |
| Local-first | The local SQLite repository and Asten would need the same map and a way to sync it. | Works wherever the commits and states are: service, local repository, WebAssembly. |

## Limits

- The walk follows first parents only. A node relocated on a side branch has lineage once a
  merge brings that history to the walked head's first-parent chain.
- Each step reads the parent's source state; a commit whose states were pruned cannot be
  walked past (the service answers 404 for a missing commit).
- If lineage queries become hot, a cache keyed by record id can be added later. It would be
  derived data, rebuilt from the records, never a source of truth.
