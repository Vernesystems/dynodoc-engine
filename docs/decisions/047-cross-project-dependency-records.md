# 047. Cross-project dependency records with provenance (draft)
Status: **draft for the owner**, 2 December 2026 (backlog item B7). Nothing is built. The
number is the next free one after the application's open decisions 045 and 046; renumber if
another lands first.

## Question
One project needs to say "I use this artifact of that project, at that commit", and later
learn that the source moved on. Asten's first use is a series: book 2 imports book 1's canon
interface (A12). A second use is a document copied from one project into another, whose
lineage should survive the copy.

## What exists
- Signed project commits (`repository::Commit`, versions 1 to 4): `project`, parents, files,
  author key, message. A commit is bound to one project: an archive import refuses a commit
  of another project (`repository/archive.rs`), and refs, receipts and authority epochs are
  per project (REF-RECEIPTS.md, REF-AUTHORITY-ROTATION.md).
- Relocation records and lineage (decision 044) work inside one project only.
- Copy detection (`document_match`) finds copies after the fact, without provenance.
- `project_watch` only sets a notification level. Decision 014 rules out following people.

## Options
| | A. Record in a commit (v5 field) | B. Signed record on a ref (`deps/*`) | C. Service table only |
|---|---|---|---|
| Shape | `dependencies: [{source_project, source_ref, commit, artifact_hash, kind}]` in the signed commit that takes the import | A small signed object `{source_project, ref, commit, artifact_hash, kind, taken_at}` in the importing project's object store, named by a ref | A row per dependency in the service database |
| Signed with the change | Yes: the import and its source are one signed fact | Separately signed, by the same device key rules as refs | No |
| Works offline / local repository | Yes | Yes | No |
| Format cost | New commit version (v5): new address and signature domains, vectors, importers older than v5 refuse it | No commit change; a new object kind and ref namespace | Migration only |
| Following upstream | Compare `commit` with the source ref's head (needs read access to the source) | Same | Same, plus server push |

## Recommendation
**A**, limited to two kinds: `canon-interface` (an artifact hash, the file itself travels as a
normal project file) and `document-copy` (source document, source state address; the copy's
lineage step points across projects). It keeps the import and its provenance in one signed
fact, like relocations, and works in the local repository first. "Follow upstream" is a read:
a client with access to the source compares the recorded commit with the source ref head; the
service adds a notification only for members of both projects.

## Questions for the owner
1. Recorded in the commit (A, a commit format v5) or as a separate signed ref record (B)?
2. Who may follow an upstream: anyone with read access to the source, or only members of
   both projects? (The recorded `commit` address leaks nothing without source access.)
3. "Follow updates" on or off by default (research open question 2)?
4. Is a cross-project dependency allowed to point at a sealed (end-to-end encrypted) project?
   The artifact hash would then be the only thing the importing project can check.
5. Does a document copied across projects keep its node ids (stable lineage, decision 023)
   or get derived ids like a relocation (decision 044)? Derived ids are the safer default.
6. Is B7 needed before Asten's A12 ships, or can A12 sign its interface files with device
   keys alone and adopt B7 later?
