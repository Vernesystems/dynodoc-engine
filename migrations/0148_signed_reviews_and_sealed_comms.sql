-- Signed human review approvals and encrypted project communication threads (Phase 3).
-- Strictly additive: existing plaintext review rows remain valid with null signature columns.
-- Private projects (`sealed` / `zk_delta_only`) require verified human Ed25519 signatures
-- and store review notes, discussions, and issues strictly as opaque DYNOSEAL envelopes.

alter table project_history_review
    add column reviewer_key text
        check (reviewer_key is null or reviewer_key ~ '^[0-9a-f]{64}$'),
    add column signature text
        check (signature is null or signature ~ '^[0-9a-f]{128}$'),
    add column sealed_note bytea
        check (
            sealed_note is null
            or (
                octet_length(sealed_note) between 90 and 1048576
                and substring(sealed_note from 1 for 8) = '\x44594e4f5345414c'::bytea
            )
        ),
    add constraint project_history_review_sig_pair
        check ((reviewer_key is null) = (signature is null));

-- Encrypted discussions, inline node comments, review notes, and encrypted project issues
-- for private projects. The server stores only opaque DYNOSEAL (Kind::Comment / Kind::Meta)
-- envelopes bound to (project_id, commit_address, node_id) and never sees plaintext text.
create table project_sealed_thread (
    id             uuid        primary key default gen_random_uuid(),
    project_id     uuid        not null references project_settings (space_id),
    thread_kind    text        not null check (thread_kind in ('comment', 'issue', 'review_note')),
    commit_address text        check (commit_address is null or commit_address ~ '^[0-9a-f]{64}$'),
    document_id    uuid        references document (id) on delete cascade,
    node_id        text        check (node_id is null or length(node_id) between 1 and 64),
    author_id      uuid        not null references identity (id),
    author_key     text        not null check (author_key ~ '^[0-9a-f]{64}$'),
    epoch          integer     not null check (epoch >= 1),
    sealed_body    bytea       not null check (
        octet_length(sealed_body) between 90 and 1048576
        and substring(sealed_body from 1 for 8) = '\x44594e4f5345414c'::bytea
    ),
    created_at     timestamptz not null default now()
);
create index project_sealed_thread_project
    on project_sealed_thread (project_id, created_at, id);
create index project_sealed_thread_commit
    on project_sealed_thread (project_id, commit_address, created_at)
    where commit_address is not null;

create trigger project_sealed_thread_immutable before update or delete on project_sealed_thread
    for each row execute function event_immutable();
create trigger project_sealed_thread_no_truncate before truncate on project_sealed_thread
    for each statement execute function event_immutable();

revoke all on project_sealed_thread from public;
