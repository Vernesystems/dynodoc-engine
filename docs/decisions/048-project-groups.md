# 048. Project groups: series and universes (draft)
Status: **draft for the owner**, 2 December 2026 (backlog item B8). Nothing is built.
Renumber if another decision takes 048 first.

## Question
A writer shares a series with a co-author: every book project and the canon project at once,
with one activity feed for the group. Should Dynodoc have a group of projects, and how does
access flow through it?

## What exists
- `access_space` kinds `organization`, `team`, `folder`, `project` (migration 0022). A project
  is a root: `parent_id` is null for organizations and projects only, so a project never sits
  inside another space. Folders live beneath a project.
- Roles flow down the tree: `inherited_space_role` walks ancestors. Every access check
  (`document_member_role`, project `require`, device grants) builds on it.
- Project commits, refs and receipts are per project; cross-project links do not exist (047).

## Options
| | A. `collection` as a parent of projects | B. `collection` with a membership table | C. Client-side grouping |
|---|---|---|---|
| Shape | New kind `collection`; projects may have a collection parent | New kind `collection` (a root); `collection_member(collection, project)` | A list kept by the client (Asten), no server change |
| A project in two groups | No (one parent) | Yes | Yes |
| Access | Inherited through the existing ancestor walk: one grant on the collection reaches every member project | Explicit: sharing a collection grants each member project (rows written at share time, revoked with it), or the role function learns a second path | Shared one project at a time |
| Change to access code | Small: the root rule (`parent_id` null for projects) changes, and every "project is a root" assumption must be checked | Larger if roles flow through membership; small if sharing writes ordinary project grants | None |
| Group activity feed | Union of member projects' feeds (`/projects/{id}/activity`, `/stream`) | Same | Client merges feeds |

## Recommendation
**B, with sharing as ordinary grants**: a `collection` root kind and a membership table; to
share a collection is to add the person to each member project and to the collection itself
in one transaction, and adding a project to a shared collection offers the same grants. No
change to `inherited_space_role`, so no existing access path widens. The group feed is the
union of member feeds for projects the reader can read; a universe is a collection whose
members include other collections' projects (no nesting of collections in the first step).

## Questions for the owner
1. May a project belong to more than one collection (a canon project shared by a series and
   a universe)? If not, option A is simpler.
2. Should a collection grant reach projects added to it later automatically (A does; B asks
   at add time)?
3. Who may add a project to a collection: an owner of that project only, or a collection
   owner too (which would let them pull in someone else's project)?
4. Does removing a person from a collection remove their access to every member project,
   including grants they had before the collection existed?
5. Is a collection a product surface in the web app now, or engine-only until Asten's A9
   (shared series) needs it?
6. Should series and universe canon live in canon-only projects inside the collection
   (research open question 1; recommended), or in the collection itself?
