# 049. Validator hook on project merge preview (draft)
Status: **draft for the owner**, 2 December 2026 (backlog item B6). Not built: the choice
below changes what a signed merge commit means. Renumber if another decision takes 049 first.

## Question
A consumer (Asten's multi-draft semantic check, A15) wants to look at the merged states of a
project merge before it is committed, return annotations (`code`, `severity`, `locations`),
and have policy decide whether an error blocks the merge. The B-table also asks that the
validator ids be recorded in signed commits and that an unknown id be refused "as strategies
are today".

## What exists
- The only project merge preview is local: `LocalRepository::prepare_project_merge(left,
  right, policy, choices, ..)` (`repository/xdoc.rs`). It returns `commit: None` while
  conflicts remain; otherwise it stores the merged states and returns the unsigned commit.
  The service has no project merge-preview endpoint (decision 033).
- Strategies are named by a `MergePolicy` and looked up in a `merge_policy::Registry`
  (`register` accepts any `Box<dyn Strategy>`). A v4 merge commit embeds the canonical policy
  and its hash, but only when the merge produced automatic records (`v4 = !records.is_empty()`).
- On import, `EmbeddedPolicy::load` (`repository/project.rs`) re-validates the embedded policy
  against `Registry::builtin()`. A policy naming anything outside the built-in set is refused.

## Proposed shape (if the owner agrees on the questions below)
- `trait ProjectValidator { fn id(&self) -> &'static str; fn validate(&self, files: &[(DocumentId, &str /*path*/, &DocumentState)]) -> Vec<Annotation> }`;
  `Annotation { code, severity: error | warning | info, message, locations: [{document, node?}] }`.
- `Registry::register_validator`, and a policy field `validators: [{id, on_error: block | advise}]`
  with `skip_serializing_if = "Vec::is_empty"`, so every existing policy, its canonical form,
  its hash and `merge-policy-v1.json` stay unchanged. `MergePolicy::validate` refuses an id
  the registry does not hold, exactly as for strategies.
- `prepare_project_merge` runs the named validators on the merged states after conflicts are
  resolved and before anything is stored. Annotations go into a new `report.validations`; an
  `error` from a `block` validator returns `commit: None`.
- The service variant (an HTTP or webhook validator) waits for a service merge-preview
  endpoint; sealed projects are never sent to one.

## Questions for the owner
1. **Strict or advisory provenance.** If validator ids are recorded in the embedded policy,
   import refuses the commit on any machine whose registry lacks that validator (today:
   every machine, since import uses the built-in registry). That is "as strategies are
   today", but it means a co-author without Asten could not pull a merge Asten validated.
   Choose: (a) strict, importers must hold the validator; (b) ids recorded as provenance
   only, outside the policy, so import never needs the validator; (c) not recorded in commits.
   Recommended: (b).
2. A merge with validators but no automatic records is a v1 commit today and embeds no policy.
   Should validators force a v4 commit (needs a v4 merge with zero records to be valid), or
   is (b)'s separate field enough?
3. Should annotations themselves be recorded (a hash of the report in the commit), or only
   which validators ran and that none blocked?
4. Is a service-side HTTP/webhook validator wanted before the service has a project
   merge-preview endpoint, or does B6 stay local (desktop, Asten) for now?
5. Time and size limits for a validator call (the merged states of up to 4,096 files), and
   whether a validator that fails or times out blocks or advises.
