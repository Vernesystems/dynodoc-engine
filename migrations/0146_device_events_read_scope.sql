-- Decision 045 (A2, as split by the owner on 2 December 2026): the person's device-key scope
-- `events:read`, which reads a file's full event history through
-- GET /projects/{id}/documents/{document}/events. That history is the file's content,
-- including text deleted later, so it is a scope of its own: no existing grant or key gains
-- it, and a key's `all` mode never covers it (the application's key_reaches, as for the
-- agent `content:*` scopes). Only a person's key may hold it; the application refuses it for
-- an agent key, as it refuses the content scopes for a person's key.
--
-- Additive only: both CHECKs below are the 0044 ones with `events:read` added and one more
-- element allowed, so every existing row still satisfies them. No row changes. Not
-- rollback-safe by leaving the scope unused: the API refuses a newer schema (check_schema),
-- so going back to the previous build means restoring the pre-migration dump. A schema-145
-- process that is already running keeps working: it never writes the scope, and both CHECKs
-- only widen. The grant table is locked first, in the order session issuance reads them.
alter table device_key_project_grant drop constraint device_key_project_grant_scopes_check;
alter table device_key_project_grant add constraint device_key_project_grant_scopes_check check (
    cardinality(scopes) between 1 and 8
    and scopes <@ array['project:read', 'history:read', 'history:write', 'history:review',
                        'events:read', 'content:read', 'content:propose', 'content:submit']::text[]
    and (not (scopes && array['content:propose', 'content:submit']::text[])
         or scopes @> array['content:read']::text[])
);
alter table device_session drop constraint device_session_scopes_check;
alter table device_session add constraint device_session_scopes_check check (
    cardinality(scopes) between 1 and 8
    and scopes <@ array['project:read', 'history:read', 'history:write', 'history:review',
                        'events:read', 'content:read', 'content:propose', 'content:submit']::text[]
    and (not (scopes && array['content:propose', 'content:submit']::text[])
         or scopes @> array['content:read']::text[])
);
