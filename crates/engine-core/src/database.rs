//! Deployment-time schema/privilege contract. The HTTP server never migrates.
//!
//! A dedicated, non-member login gets an explicit allowlist in this database.
//! This constrains history rewrites/DDL, not application-level authorization or
//! malicious appends by a compromised writer. Owners remain trusted operators.

use anyhow::{bail, Context};
use sqlx::{PgConnection, PgPool};

pub mod ordering;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const HISTORY: &[&str] = &[
    "event",
    "snapshot",
    "snapshot_verification",
    "document_version",
    "draft_edit",
    "operation_audit",
    "erasure_receipt",
    "provenance_bundle",
    "checkpoint_object",
    "shared_checkpoint",
    "change_request_review",
    "device_signing_key",
    "device_key_revocation",
    "project_staged_object",
    "project_staged_commit",
    "project_published_commit",
    "project_published_object",
    "project_history_review",
    "project_ref_event",
    "project_issue_comment",
    "project_release",
    "device_key_class",
    "agent_call",
    "agent_proposal_receipt",
    "agent_memory_revision",
    "oauth_client",
    // Signed agent session heads (schema 65).
    "agent_session_seal",
    // Ledger mode (schema 61): one receipt per compacted change request.
    "ledger_compaction",
    // Ledger mode (schema 125): one receipt per rebased, partly merged change request.
    "ledger_request_rebase",
    // Shared history horizons (schema 80): written once with the authority's
    // countersignature; a release batch is a row whose trigger deletes released rows.
    "project_history_horizon",
    "project_history_skeleton",
    "project_history_released_state",
    "project_history_horizon_batch",
    // Transparency (schema 82): leaves enter in the transaction that causes them.
    "transparency_project_key",
    "transparency_outbox",
    // Merge policy history (schema 137): one row per saved revision.
    "project_merge_policy_revision",
    "organisation_merge_floor_revision",
    // Encrypted projects (schema 95): bindings, the signed membership log, epoch records.
    "device_encryption_key",
    "project_e2ee_log",
    "project_key_epoch",
    // Encrypted review threads, discussions, and issues (schema 148).
    "project_sealed_thread",
    // Blind MLS Delivery Service commits and welcomes (schema 149).
    "project_mls_commit",
    "project_mls_welcome",
];
const MUTABLE: &[&str] = &[
    // OAuth (schema 58): a grant rotates its refresh token; a revoked one is replaced.
    "oauth_grant",
    "document",
    "node",
    "identity",
    "magic_link",
    "document_access",
    "refresh_token",
    "idempotency_key",
    "workspace_draft",
    "document_upload",
    "auth_request_window",
    "web_metric",
    "access_space",
    "space_member",
    "public_document_view",
    "document_policy",
    "notification",
    "document_fingerprint",
    "document_fingerprint_band",
    "document_block_hash",
    "document_match",
    "copy_detection_baseline",
    "project_settings",
    "project_watch",
    "connector_grant",
    "device_enrollment_challenge",
    "project_label",
    // Single-use ledger: created, used up once (a trigger refuses any other edit), pruned.
    "app_handover_code",
    // Ledger mode (schema 60): the storage choice, and the member relay whose rows are
    // answered once and deleted after delivery.
    "document_storage",
    "ledger_relay",
    // Enterprise identity (schema 75): directory rows a SCIM client adds and removes.
    "organisation_member",
    // Organisation sign-in settings (schema 77): edited and removed on the settings screen.
    "organisation_domain",
    "organisation_sign_in_provider",
    "directory_group",
    "directory_group_member",
    "identity_instance_role",
    // At-rest data keys (schema 97): rewrapped and retired in place (a trigger keeps them
    // moving forward); crypto-erasure deletes them.
    "data_key",
    // Logins (schema 110): refreshed and revoked in place, pruned by retention.
    "login_session",
    // Mail outbox (schema 111): claimed, marked sent or failed (content cleared), pruned.
    "mail_outbox",
    // Remote MCP sessions shared by replicas (schema 114): seen, ended, pruned when idle.
    "mcp_http_session",
    // Resumable uploads (schema 90): offset and state move; expired sessions are pruned.
    "upload_session",
    // Server import jobs (schema 91): cursor and state move with each committed batch.
    "import_job",
    // Object-store keys an erasure left to delete (migration 0140): queued, retried, removed.
    "object_deletion",
    // Browser-assisted CLI device login (migration 0144): created, approved/denied, consumed, pruned.
    "cli_login_request",
];
/// Rows are created and pruned but never edited: a replay ledger, not a record.
const INSERT_DELETE: &[&str] = &[
    "device_session",
    "project_issue_label",
    "project_star",
    // Content-addressed images of host-native blocks: stored once, pruned when unreferenced.
    "connector_media",
    // OAuth codes (schema 58): single use, consumed by delete.
    "oauth_code",
    // Sign-in flow values accepted once (schema 76): recorded, pruned when expired.
    "auth_flow_once",
    // SCIM deactivations held by the circuit breaker (schema 110): confirmed or discarded.
    "scim_held_deactivation",
    // Ledger mode (schema 125): block states members' panes sent for agents, checked against
    // their block hashes; deleted once the agents' change requests close (decision 040).
    "ledger_block_state",
    // Staged upload chunks (schema 90): immutable, deleted once used or expired.
    "upload_chunk",
];
/// Rows the runtime login may read, end and prune but NEVER create: only the operator's owner
/// credential inserts them (operator-issued sign-in links, schema 47; a trigger lets a row be
/// ended exactly once). Having no INSERT is the point: no API route, and no bug in one, can mint a
/// sign-in link. `check_runtime` fails if the login can insert.
const CONSUME_PRUNE: &[&str] = &["operator_sign_in_link"];
/// Rows are created and edited but never deleted by the runtime login. Device key
/// access mode is edited in place; a grant row only ever moves `revoked_at` (a
/// trigger refuses any other change, so a changed scope set is revoke plus insert). The
/// agent policies hold the current value only; every change has an audit row. An agent
/// identity row is created once and only ever gains `revoked_at` (a trigger refuses the rest).
const INSERT_UPDATE: &[&str] = &[
    "project_issue",
    // Legacy plaintext erasure requests (schema 99): asked once, confirmed once.
    "legacy_erasure_request",
    "project_issue_counter",
    "device_key_access",
    "device_key_project_grant",
    // Held remote agent writes (schema 66): decided once by their person.
    "agent_held_write",
    "project_agent_policy",
    // History holds (schema 135): set by a person, released once by a person (trigger).
    "project_history_hold",
    // Merge policies and organisation floors (schema 137): current value plus revision.
    "project_merge_policy",
    "organisation_merge_floor",
    "file_agent_policy",
    "agent_identity",
    "export_node_token",
    // Agent provenance (schema 56): the capture policy holds its current value; a session
    // only gains turns and a turn only loses its text on erasure (triggers refuse the rest).
    "project_agent_capture",
    "agent_session",
    "agent_turn",
    // Shared agent memory (schema 57): the current row moves only with a recorded revision.
    "agent_memory",
    // Enterprise identity (schema 75): an organisation's policy and kill switch are edited in
    // place (audited); a provider link only records its last sign-in
    // (and goes with its organisation's provider, schema 141); a SCIM token is revoked.
    "organisation",
    "identity_external",
    "scim_token",
    // Encrypted projects (schema 95): a grant only gains superseded_at (trigger); a migration
    // row records its steps.
    "project_key_grant",
    "project_e2ee_migration",
    // MLS key packages (schema 149): only consumed_at moves once (trigger).
    "project_mls_key_package",
    // At-rest key-encryption keys (schema 97): status moves on rotation, never deleted.
    "kms_key",
];
const FUNCTIONS: &[&str] = &[
    "access_role_rank(text)",
    "member_role_order(text)",
    "inherited_space_role(uuid,uuid)",
    "effective_document_role(uuid,uuid,boolean)",
    "can_manage_document(uuid,uuid)",
    "document_member_role(uuid,uuid,boolean)",
    "document_project(uuid)",
];
const SEQUENCES: &[&str] = &[
    "draft_edit_id_seq",
    "operation_audit_id_seq",
    "project_history_review_id_seq",
    "change_request_review_seq_seq",
    "transparency_outbox_seq_seq",
    "project_key_grant_id_seq",
    "data_key_id_seq",
];
const READ_ONLY: &[&str] = &[
    "_sqlx_migrations",
    "current_documents",
    "device_authority",
    "checkpoint_storage_account",
    "checkpoint_storage_document",
    "project_staging_storage",
    "project_history_storage",
    "project_ref_authority",
    "project_ref_authority_epoch",
    "project_ref_authority_revocation",
    // Shared object collection (schema 81) is an operator act; the runtime only reads it.
    "shared_object_collection",
    // The log worker writes these with the operator credential.
    "transparency_leaf",
    "transparency_installation_key",
    "transparency_tile",
    "transparency_checkpoint",
    "transparency_cosignature",
    "transparency_event_anchor",
    "transparency_event_heads",
];

/// Read-only exact version/checksum check. Both missing and newer schemas fail.
pub async fn check_schema(pool: &PgPool) -> anyhow::Result<()> {
    let rows: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
        "select version,success,checksum from public._sqlx_migrations order by version",
    )
    .fetch_all(pool)
    .await
    .context("schema unavailable; run engine-admin migrate with separate migration credentials")?;
    if rows.len() != MIGRATOR.iter().count()
        || rows
            .iter()
            .zip(MIGRATOR.iter())
            .any(|((version, success, checksum), migration)| {
                !success
                    || *version != migration.version
                    || checksum.as_slice() != migration.checksum.as_ref()
            })
    {
        bail!("database schema differs from this binary; use a compatible build and the separate migration command");
    }
    Ok(())
}

fn ident(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

async fn check_login(connection: &mut PgConnection, role: &str) -> anyhow::Result<()> {
    let safe: bool = sqlx::query_scalar(
        "select coalesce((select rolcanlogin and not (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls)
         and not exists(select 1 from pg_catalog.pg_auth_members where member=r.oid)
         and not exists(select 1 from pg_catalog.pg_database where datdba=r.oid)
         and not exists(select 1 from pg_catalog.pg_namespace where nspowner=r.oid)
         and not exists(select 1 from pg_catalog.pg_class where relowner=r.oid)
         and not exists(select 1 from pg_catalog.pg_proc where proowner=r.oid)
         and not exists(select 1 from pg_catalog.pg_type where typowner=r.oid)
         from pg_catalog.pg_roles r where rolname=$1),false)",
    ).bind(role).fetch_one(connection).await?;
    if !safe {
        bail!("runtime database role must be an existing nonprivileged login without memberships or ownership");
    }
    Ok(())
}

/// Provision an existing dedicated login; never creates a role or accepts a password.
/// Run only with migration/operator credentials, while API traffic is stopped.
pub async fn grant_runtime(pool: &PgPool, role: &str) -> anyhow::Result<()> {
    check_schema(pool).await?;
    let mut tx = pool.begin().await?;
    check_login(&mut tx, role).await?;
    let database: String = sqlx::query_scalar("select current_database()")
        .fetch_one(&mut *tx)
        .await?;
    let name = ident(role);
    sqlx::raw_sql(&format!(
        "revoke all on database {} from {name}; grant connect on database {} to {name};
         revoke all on schema public from {name}; grant usage on schema public to {name};
         revoke all on all tables in schema public from {name};
         revoke all on all sequences in schema public from {name};
         revoke all on all functions in schema public from {name};",
        ident(&database),
        ident(&database)
    ))
    .execute(&mut *tx)
    .await?;
    for (tables, privileges) in [
        (READ_ONLY, "select"),
        (HISTORY, "select,insert"),
        (INSERT_DELETE, "select,insert,delete"),
        (INSERT_UPDATE, "select,insert,update"),
        (CONSUME_PRUNE, "select,update,delete"),
        (MUTABLE, "select,insert,update,delete"),
    ] {
        for table in tables {
            sqlx::raw_sql(&format!(
                "grant {privileges} on public.{} to {name}",
                ident(table)
            ))
            .execute(&mut *tx)
            .await?;
        }
    }
    for function in FUNCTIONS {
        sqlx::raw_sql(&format!(
            "grant execute on function public.{function} to {name}"
        ))
        .execute(&mut *tx)
        .await?;
    }
    for sequence in SEQUENCES {
        sqlx::raw_sql(&format!(
            "grant usage on sequence public.{} to {name}",
            ident(sequence)
        ))
        .execute(&mut *tx)
        .await?;
    }
    // Refuse inherited/PUBLIC or column-level privileges that table REVOKE cannot
    // remove. No partially provisioned role is committed if the contract fails.
    check_privileges(&mut tx, role).await?;
    tx.commit().await?;
    Ok(())
}

async fn check_privileges(connection: &mut PgConnection, role: &str) -> anyhow::Result<()> {
    check_login(connection, role).await?;
    let unsafe_access: bool = sqlx::query_scalar(
        "select has_database_privilege($1,current_database(),'CREATE,TEMP')
         or has_parameter_privilege($1,'session_replication_role','SET')
         or exists(select 1 from pg_catalog.pg_namespace where has_schema_privilege($1,oid,'CREATE'))
         or exists(select 1 from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
            where p.prosecdef and n.nspname not in ('pg_catalog','information_schema') and has_function_privilege($1,p.oid,'EXECUTE'))",
    ).bind(role).fetch_one(&mut *connection).await?;
    if unsafe_access {
        bail!("runtime role has DDL, temporary-object, trigger-bypass or security-definer execution privileges");
    }
    let tables: Vec<String> = sqlx::query_scalar(
        "select c.relname from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
         where n.nspname='public' and c.relkind in ('r','p','v','m','f') order by c.relname",
    ).fetch_all(&mut *connection).await?;
    if tables.len()
        != HISTORY.len()
            + MUTABLE.len()
            + READ_ONLY.len()
            + INSERT_DELETE.len()
            + INSERT_UPDATE.len()
            + CONSUME_PRUNE.len()
    {
        bail!("runtime table inventory differs from this binary");
    }
    for table in tables {
        let mutable = MUTABLE.contains(&table.as_str());
        let history = HISTORY.contains(&table.as_str());
        let prunable = INSERT_DELETE.contains(&table.as_str());
        let editable = INSERT_UPDATE.contains(&table.as_str());
        let consumable = CONSUME_PRUNE.contains(&table.as_str());
        if !mutable
            && !history
            && !prunable
            && !editable
            && !consumable
            && !READ_ONLY.contains(&table.as_str())
        {
            bail!("unexpected runtime table {table}");
        }
        let relation = format!("public.{}", ident(&table));
        let (read, insert, update, delete, column_insert, column_update, dangerous): (bool, bool, bool, bool, bool, bool, bool) = sqlx::query_as(
            "select has_table_privilege($1,$2,'SELECT'), has_table_privilege($1,$2,'INSERT'),
             has_table_privilege($1,$2,'UPDATE'), has_table_privilege($1,$2,'DELETE'),
             has_any_column_privilege($1,$2,'INSERT'), has_any_column_privilege($1,$2,'UPDATE'),
             has_table_privilege($1,$2,'TRUNCATE,TRIGGER,REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION,DELETE WITH GRANT OPTION')
             or has_any_column_privilege($1,$2,'REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION')",
        ).bind(role).bind(&relation).fetch_one(&mut *connection).await?;
        if !read
            || insert != (mutable || history || prunable || editable)
            || update != (mutable || editable || consumable)
            || delete != (mutable || prunable || consumable)
            || column_insert != (mutable || history || prunable || editable)
            || column_update != (mutable || editable || consumable)
            || dangerous
        {
            bail!("runtime privileges do not match the allowlist for {table}");
        }
    }
    for sequence in SEQUENCES {
        let safe: bool = sqlx::query_scalar(
            "select has_sequence_privilege($1,$2,'USAGE') and not has_sequence_privilege($1,$2,'UPDATE')",
        ).bind(role).bind(format!("public.{sequence}")).fetch_one(&mut *connection).await?;
        if !safe {
            bail!("runtime sequence privileges differ for {sequence}");
        }
    }
    for function in FUNCTIONS {
        let allowed: bool = sqlx::query_scalar("select has_function_privilege($1,$2,'EXECUTE')")
            .bind(role)
            .bind(format!("public.{function}"))
            .fetch_one(&mut *connection)
            .await?;
        if !allowed {
            bail!("missing runtime function permission: {function}");
        }
    }
    Ok(())
}

/// API startup gate. No migrations, grants, role switching or owner fallback.
pub async fn check_runtime(pool: &PgPool) -> anyhow::Result<()> {
    check_schema(pool).await?;
    let mut connection = pool.acquire().await?;
    let (session, current): (String, String) =
        sqlx::query_as("select session_user::text,current_user::text")
            .fetch_one(&mut *connection)
            .await?;
    if session != current || session != pool.connect_options().get_username() {
        bail!("connect as the runtime login directly; SET ROLE/SESSION AUTHORIZATION is not a credential boundary");
    }
    check_privileges(&mut connection, &current).await
}
