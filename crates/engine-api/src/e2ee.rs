//! Encrypted projects: the service side (decision 035; docs/E2EE-PROTOCOL-AND-MIGRATION.md
//! sections 4 to 6). Pre-release and not independently reviewed.
//!
//! The service stores device encryption-key bindings, the signed membership log, epoch
//! records and HPKE grants, and checks them without any key: signatures, chain links, the
//! authorization rules of `engine_core::e2ee::records::Log` (the same rules clients replay),
//! roles, and that every grant of a new epoch goes to exactly the recipients the log names.
//! It never receives an epoch root, a document key, a private key or plaintext content.
//!
//! Features that need plaintext answer `422 encrypted_project` with the feature and the
//! client-side alternative ([`refuse_sealed`], matrix in `engine_core::e2ee::features`).
use crate::{
    auth::{
        device::{HistoryRead, ProjectAuth},
        AuthContext,
    },
    devices,
    error::ApiError,
    product::audit,
    projects, AppState,
};
use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use engine_core::e2ee::{
    features,
    grant::{self, Grant, Scope},
    records::{self, Binding, EpochRecord, Log, SignedEntry},
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgConnection, Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

/// A new epoch carries at most this many grants (devices, recovery, escrow, document roots).
const MAX_GRANTS_PER_REQUEST: usize = 512;
/// Grant, log and epoch bytes per project (protocol 12.1 `E2EE_GRANT_BYTES_PER_PROJECT`).
const PROJECT_KEY_BYTES: i64 = 16 * 1024 * 1024;
const PAGE: i64 = 256;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/capabilities", get(capabilities))
        .route("/devices/{id}/encryption-key", post(register_key))
        .route("/projects/{id}/e2ee", get(status))
        .route("/projects/{id}/e2ee/directory", get(directory))
        .route("/projects/{id}/e2ee/begin", post(begin))
        .route("/projects/{id}/e2ee/log", get(log_list).post(log_append))
        .route(
            "/projects/{id}/e2ee/epochs",
            get(epochs_list).post(epoch_open),
        )
        .route(
            "/projects/{id}/e2ee/grants",
            get(grants_list).post(grants_add),
        )
        .route("/projects/{id}/e2ee/documents", post(document_create))
        .route("/projects/{id}/e2ee/complete", post(complete))
        .route("/projects/{id}/e2ee/policy", post(set_policy))
        .route(
            "/projects/{id}/e2ee/threads",
            get(threads_list).post(threads_create),
        )
        .route(
            "/projects/{id}/e2ee/mls/key-packages",
            get(mls_key_package_list).post(mls_key_package_publish),
        )
        .route(
            "/projects/{id}/e2ee/mls/commits",
            get(mls_commit_list).post(mls_commit_append),
        )
        .route("/projects/{id}/e2ee/mls/welcomes", get(mls_welcome_list))
        .route("/documents/{id}/e2ee", get(document_status))
        .route(
            "/documents/{id}/e2ee/legacy-erasure",
            post(legacy_erasure_request),
        )
        .route("/admin/e2ee/legacy-erasures", get(legacy_erasure_list))
        .route(
            "/admin/e2ee/legacy-erasures/{id}/confirm",
            post(legacy_erasure_confirm),
        )
        .route(
            "/connector/documents/{id}/e2ee/grants",
            get(connector_grants),
        )
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
}

fn bad(reason: &str) -> ApiError {
    ApiError::BadRequest {
        reason: reason.into(),
    }
}
fn coded(status: StatusCode, code: &'static str, reason: &str, details: Value) -> ApiError {
    ApiError::Coded {
        status,
        code,
        reason: reason.into(),
        details,
    }
}
fn refused(error: engine_core::e2ee::Error) -> ApiError {
    // The message names the rule, never key bytes or content.
    bad(&format!("Refused by the encrypted-project rules: {error}"))
}

/// `422 encrypted_project` for a feature that needs plaintext on the service.
pub(crate) fn encrypted_project(feature: &str) -> ApiError {
    let row = features::feature(feature);
    let alternative = row
        .map(|r| r.alternative)
        .filter(|a| !a.is_empty())
        .unwrap_or(match feature {
            "import" => "client_sealed_import",
            "download_export" => "client_sealed_export",
            "comments" => "client_sealed_comments",
            "project_issues" => "client_sealed_issues",
            _ => "client_e2ee",
        });
    coded(
        StatusCode::UNPROCESSABLE_ENTITY,
        "encrypted_project",
        "This file is in an encrypted project (pre-release, not independently reviewed): the service holds only ciphertext and cannot do this. Use the named alternative on your device.",
        json!({"feature": feature, "alternative": alternative, "phase": row.map_or("", |r| r.phase)}),
    )
}

/// Refuse `feature` for a document whose content the service cannot read: a sealed document,
/// a ledger document with keyed block hashes, or a document in an encrypted project.
pub(crate) async fn refuse_sealed(
    db: &mut PgConnection,
    document: Uuid,
    feature: &str,
) -> Result<(), ApiError> {
    if sealed_document(db, document).await? {
        return Err(encrypted_project(feature));
    }
    Ok(())
}

/// Refuse `feature` for an encrypted project (plaintext project-level features like issues,
/// agent sessions, and agent memory).
pub(crate) async fn refuse_sealed_project(
    db: &mut PgConnection,
    project: Uuid,
    feature: &str,
) -> Result<(), ApiError> {
    if sealed_project(db, project).await? {
        return Err(encrypted_project(feature));
    }
    Ok(())
}

pub(crate) async fn sealed_project(db: &mut PgConnection, project: Uuid) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "select exists(select 1 from project_settings p where p.space_id=$1 and (p.encryption_mode<>'none' or p.retention_mode='zk_delta_only'))",
    )
    .bind(project)
    .fetch_one(db)
    .await?)
}

pub(crate) async fn sealed_document(
    db: &mut PgConnection,
    document: Uuid,
) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "select exists(select 1 from document d where d.id=$1 and (d.encryption='sealed' or exists(select 1 from document_storage s where s.document_id=d.id and s.block_hash_key='keyed') or exists(select 1 from project_settings p where p.space_id=document_project(d.id) and (p.encryption_mode<>'none' or p.retention_mode='zk_delta_only'))))",
    )
    .bind(document)
    .fetch_one(db)
    .await?)
}

/// `(encryption_mode, current_epoch)` of a project.
pub(crate) async fn mode(db: &mut PgConnection, project: Uuid) -> Result<(String, i32), ApiError> {
    sqlx::query_as("select encryption_mode,current_epoch from project_settings where space_id=$1")
        .bind(project)
        .fetch_optional(db)
        .await?
        .ok_or(ApiError::NotFound)
}

/// `(retention_mode, allow_compression)` of a project.
pub(crate) async fn retention_policy(
    db: &mut PgConnection,
    project: Uuid,
) -> Result<(String, bool), ApiError> {
    sqlx::query_as(
        "select retention_mode,allow_compression from project_settings where space_id=$1",
    )
    .bind(project)
    .fetch_optional(db)
    .await?
    .ok_or(ApiError::NotFound)
}

/// Highest active key epoch of a project: strictly `project_settings.current_epoch` for
/// `hpke_v1` projects, or the maximum of `current_epoch` and the latest committed MLS epoch
/// in `project_mls_commit` when `group_key_mode = 'mls_v1'` (without clobbering
/// `project_settings.current_epoch`, which stays owned by `project_key_epoch`).
pub(crate) async fn effective_epoch(db: &mut PgConnection, project: Uuid) -> Result<i64, ApiError> {
    let (current_epoch, group_mode): (i32, String) = sqlx::query_as(
        "select current_epoch, group_key_mode from project_settings where space_id=$1",
    )
    .bind(project)
    .fetch_optional(&mut *db)
    .await?
    .ok_or(ApiError::NotFound)?;
    let mut epoch = i64::from(current_epoch);
    if group_mode == "mls_v1" {
        let mls_epoch: i64 = sqlx::query_scalar(
            "select coalesce(max(epoch), 0) from project_mls_commit where project_id=$1",
        )
        .bind(project)
        .fetch_one(&mut *db)
        .await?;
        epoch = epoch.max(mls_epoch);
    }
    Ok(epoch)
}

#[utoipa::path(get, path="/capabilities", responses((status=200, description="Encrypted-project formats and suites this server stores and checks", body=Value)))]
async fn capabilities(State(s): State<AppState>) -> Result<Json<Value>, ApiError> {
    // The installation id clients bind their encryption keys to (not secret).
    let installation: Uuid = sqlx::query_scalar("select id from device_authority where singleton")
        .fetch_one(&s.pool)
        .await?;
    Ok(Json(json!({"installation": installation, "e2ee": {
        "formats": ["seal-1", "typed-4", "commit-4", "commit-5", "delta-10"],
        "retention_modes": ["standard", "zk_delta_only"],
        "group_key_modes": ["hpke_v1", "mls_v1"],
        "suites": [engine_core::e2ee::seal::SUITE],
        "grant_suite": {"kem": 32, "kdf": 1, "aead": 2},
        "relay_encodings": ["x25519-aes256gcm-v1"],
        "create": s.e2ee_create,
        "status": "pre-release, not independently reviewed",
    }})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterKey {
    public_key: String,
    binding: Binding,
    signature: String,
}

#[utoipa::path(post, path="/devices/{id}/encryption-key", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="X25519 key bound to this active signing key of yours", body=Value),(status=400, description="Binding or signature invalid"),(status=403, description="Not your active key"),(status=409, description="This signing key already has an encryption key")))]
async fn register_key(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(key_id): Path<Uuid>,
    Json(input): Json<RegisterKey>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    let signing: Option<String> = sqlx::query_scalar("select k.public_key from device_signing_key k where k.id=$1 and k.identity_id=$2 and not exists(select 1 from device_key_revocation r where r.key_id=k.id)")
        .bind(key_id).bind(auth.identity_id).fetch_optional(&mut *tx).await?;
    let signing = signing.ok_or(ApiError::Forbidden)?;
    let authority: Uuid = sqlx::query_scalar("select id from device_authority where singleton")
        .fetch_one(&mut *tx)
        .await?;
    let b = &input.binding;
    if b.identity != auth.identity_id
        || b.authority != authority
        || b.signing_key != signing
        || b.encryption_key != input.public_key
    {
        return Err(bad("The binding must name this installation, your account, this signing key and the encryption key"));
    }
    b.verify(&input.signature).map_err(refused)?;
    let (_, digits) = records::fingerprint(&b.signing_key, &b.encryption_key).map_err(refused)?;
    // Either key of a device rotates without the other (decision 035, OQ-CR-5): a signing key
    // may bind a new encryption key (the newest is current), and a new signing key may bind the
    // encryption key it kept. Another account's encryption key is never bound.
    let id: Option<Uuid> = sqlx::query_scalar("insert into device_encryption_key(signing_key_id,identity_id,public_key,binding,signature) select $1,$2,$3,$4,$5 where not exists(select 1 from device_encryption_key o where o.public_key=$3 and (o.identity_id<>$2 or o.signing_key_id=$1)) on conflict do nothing returning id")
        .bind(key_id).bind(auth.identity_id).bind(&input.public_key).bind(json!(b)).bind(&input.signature)
        .fetch_optional(&mut *tx).await?;
    let id = id.ok_or_else(|| ApiError::Conflict {
        reason: "This encryption key is already bound to this signing key, or to another account"
            .into(),
    })?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.encryption_key_registered",
        id,
        json!({"signing_key_id": key_id}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "fingerprint": digits})),
    ))
}

async fn entries(db: &mut PgConnection, project: Uuid) -> Result<Vec<SignedEntry>, ApiError> {
    let bodies: Vec<Vec<u8>> =
        sqlx::query_scalar("select body from project_e2ee_log where project_id=$1 order by index")
            .bind(project)
            .fetch_all(db)
            .await?;
    bodies
        .iter()
        .map(|b| serde_json::from_slice(b).map_err(|e| ApiError::Internal(e.to_string())))
        .collect()
}

/// The project's membership as its stored, verified log states it.
pub(crate) async fn replay(db: &mut PgConnection, project: Uuid) -> Result<Log, ApiError> {
    Log::replay(project, &entries(db, project).await?)
        .map_err(|e| ApiError::Internal(format!("stored membership log no longer verifies: {e}")))
}

async fn insert_entry(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    signed: &SignedEntry,
    hash: [u8; 32],
) -> Result<i64, ApiError> {
    let body = serde_json::to_vec(signed).map_err(|e| ApiError::Internal(e.to_string()))?;
    let index = signed.entry.index as i64;
    sqlx::query("insert into project_e2ee_log(project_id,index,entry_hash,previous_hash,entry_type,body,signer_key) values($1,$2,$3,$4,$5,$6,$7)")
        .bind(project).bind(index).bind(hex::encode(hash)).bind(&signed.entry.previous)
        .bind(&signed.entry.entry_type).bind(body).bind(&signed.entry.signer_key)
        .execute(&mut **tx).await?;
    Ok(index)
}

/// Grant, log, epoch, MLS, and sealed-thread bytes stay within the per-project budget.
async fn budget(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    adding: usize,
) -> Result<(), ApiError> {
    let used: i64 = sqlx::query_scalar(
        "select coalesce((select sum(octet_length(body)) from project_e2ee_log where project_id=$1),0)::bigint \
         + coalesce((select sum(octet_length(record)) from project_key_epoch where project_id=$1),0)::bigint \
         + coalesce((select sum(octet_length(grant_body)) from project_key_grant where project_id=$1),0)::bigint \
         + coalesce((select sum(octet_length(body)) from project_mls_key_package where project_id=$1),0)::bigint \
         + coalesce((select sum(octet_length(body)) from project_mls_commit where project_id=$1),0)::bigint \
         + coalesce((select sum(octet_length(body)) from project_mls_welcome where project_id=$1),0)::bigint \
         + coalesce((select sum(octet_length(sealed_body)) from project_sealed_thread where project_id=$1),0)::bigint",
    )
    .bind(project)
    .fetch_one(&mut **tx)
    .await?;
    if used + adding as i64 > PROJECT_KEY_BYTES {
        return Err(ApiError::StorageLimit);
    }
    Ok(())
}

/// The caller's own active signing key, as the service knows it.
async fn own_key(tx: &mut Transaction<'_, Postgres>, me: Uuid, key: &str) -> Result<(), ApiError> {
    devices::current_key(tx, me, key).await.map(|_| ())
}

/// An active signing key of `who` whose registered encryption key is `enc`.
async fn bound(
    tx: &mut Transaction<'_, Postgres>,
    who: Uuid,
    signing: &str,
    enc: &str,
) -> Result<Uuid, ApiError> {
    sqlx::query_scalar("select e.id from device_encryption_key e join device_signing_key k on k.id=e.signing_key_id where e.identity_id=$1 and k.identity_id=$1 and k.public_key=$2 and e.public_key=$3 and not exists(select 1 from device_key_revocation r where r.key_id=k.id) and not exists(select 1 from device_encryption_key n where n.signing_key_id=e.signing_key_id and n.registered_at>e.registered_at)")
        .bind(who).bind(signing).bind(enc).fetch_optional(&mut **tx).await?
        .ok_or_else(|| bad("That device is not an active, registered device of that member"))
}

async fn server_role(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    who: Uuid,
) -> Result<Option<String>, ApiError> {
    Ok(
        sqlx::query_scalar::<_, Option<String>>("select inherited_space_role($1,$2)")
            .bind(project)
            .bind(who)
            .fetch_one(&mut **tx)
            .await?,
    )
}

#[utoipa::path(get, path="/projects/{id}/e2ee", params(("id"=Uuid,Path)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Mode, epoch, log head and policy flags; no secrets", body=Value)))]
async fn status(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    let row: (String, i32, bool, bool, String, bool, String, bool, String) = sqlx::query_as("select encryption_mode,current_epoch,sealed_name,escrow_required,agent_delegation,rotation_pending,retention_mode,allow_compression,group_key_mode from project_settings where space_id=$1")
        .bind(id).fetch_one(&mut *db).await?;
    let head: Option<(i64, String)> = sqlx::query_as("select index,entry_hash from project_e2ee_log where project_id=$1 order by index desc limit 1")
        .bind(id).fetch_optional(&mut *db).await?;
    let legacy: i64 = sqlx::query_scalar("select count(*) from document d where document_project(d.id)=$1 and d.deleted_at is null and d.encryption='none' and not exists(select 1 from document_storage s where s.document_id=d.id and s.block_hash_key='keyed')")
        .bind(id).fetch_one(&mut *db).await?;
    let mls_epoch: i64 = sqlx::query_scalar(
        "select coalesce(max(epoch), 0) from project_mls_commit where project_id=$1",
    )
    .bind(id)
    .fetch_one(&mut *db)
    .await?;
    Ok(Json(json!({
        "mode": row.0, "current_epoch": row.1, "mls_epoch": mls_epoch, "sealed_name": row.2, "escrow_required": row.3,
        "agent_delegation": row.4, "rotation_pending": row.5,
        "retention_mode": row.6, "allow_compression": row.7, "group_key_mode": row.8,
        "log_head": head.map(|(i, h)| json!({"index": i, "hash": h})),
        "legacy_plaintext_files": if row.0 == "none" { 0 } else { legacy },
        "label": if row.6 == "zk_delta_only" {
            "Private project (original files stay on your computer only)"
        } else {
            "Encrypted project (pre-release, not independently reviewed)"
        },
    })))
}

#[utoipa::path(get, path="/projects/{id}/e2ee/directory", params(("id"=Uuid,Path)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Members' active device encryption keys with bindings and fingerprints; clients verify them against the signed log", body=Value)))]
async fn directory(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    let rows: Vec<(Uuid, Uuid, String, Value, String, Option<String>)> = sqlx::query_as("select e.id,e.identity_id,e.public_key,e.binding,e.signature,inherited_space_role($1,e.identity_id) from device_encryption_key e join device_signing_key k on k.id=e.signing_key_id where not exists(select 1 from device_key_revocation r where r.key_id=k.id) and not exists(select 1 from device_encryption_key n where n.signing_key_id=e.signing_key_id and n.registered_at>e.registered_at) and inherited_space_role($1,e.identity_id) is not null order by e.identity_id,e.registered_at limit 2000")
        .bind(id).fetch_all(&mut *db).await?;
    let devices: Vec<Value> = rows
        .into_iter()
        .map(|(device, identity, key, binding, signature, role)| {
            let digits = binding["signing_key"]
                .as_str()
                .and_then(|sk| records::fingerprint(sk, &key).ok())
                .map(|(_, d)| d);
            json!({"device": device, "identity": identity, "role": role, "encryption_key": key, "binding": binding, "signature": signature, "fingerprint": digits})
        })
        .collect();
    Ok(Json(json!({"devices": devices})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    genesis: SignedEntry,
}

#[utoipa::path(post, path="/projects/{id}/e2ee/begin", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="Mode migrating; the signed genesis entry stored", body=Value),(status=403, description="Owners only, or creation not enabled on this server"),(status=409, description="Already encrypted or migrating")))]
async fn begin(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<Begin>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !s.e2ee_create {
        return Err(ApiError::Denied {
            reason: "Encrypted projects (pre-release) are not enabled on this server".into(),
        });
    }
    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    if projects::lock(&mut tx, id, auth.identity_id).await? != "owner" {
        return Err(ApiError::Forbidden);
    }
    let (current, _) = mode(&mut tx, id).await?;
    if current != "none" {
        return Err(ApiError::Conflict {
            reason: "This project is already encrypted or migrating".into(),
        });
    }
    let g = &input.genesis.entry;
    let body = &g.body;
    if g.entry_type != "genesis" || body["identity"].as_str() != Some(&auth.identity_id.to_string())
    {
        return Err(bad("The genesis entry names its owner, the caller"));
    }
    own_key(&mut tx, auth.identity_id, &g.signer_key).await?;
    bound(
        &mut tx,
        auth.identity_id,
        &g.signer_key,
        body["encryption_key"].as_str().unwrap_or_default(),
    )
    .await?;
    let mut log = Log::new(id);
    let hash = log.append(&input.genesis).map_err(refused)?;
    budget(&mut tx, id, 0).await?;
    insert_entry(&mut tx, id, &input.genesis, hash).await?;
    sqlx::query("update project_settings set encryption_mode='migrating' where space_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "insert into project_e2ee_migration(project_id,direction,started_by) values($1,'seal',$2)",
    )
    .bind(id)
    .bind(auth.identity_id)
    .execute(&mut *tx)
    .await?;
    audit(&mut tx, auth.identity_id, "e2ee.begun", id, json!({})).await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"mode": "migrating", "log_index": 0})),
    ))
}

#[derive(Deserialize)]
struct After {
    after: Option<i64>,
}

#[utoipa::path(get, path="/projects/{id}/e2ee/log", params(("id"=Uuid,Path),("after"=Option<i64>,Query)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Signed membership log entries in order, at most 256", body=Value)))]
async fn log_list(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(q): Query<After>,
) -> Result<Json<Value>, ApiError> {
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    let bodies: Vec<(i64, Vec<u8>)> = sqlx::query_as("select index,body from project_e2ee_log where project_id=$1 and index>$2 order by index limit $3")
        .bind(id).bind(q.after.unwrap_or(-1)).bind(PAGE).fetch_all(&mut *db).await?;
    let more = bodies.len() as i64 == PAGE;
    let entries: Vec<Value> = bodies
        .iter()
        .map(|(_, b)| serde_json::from_slice(b).unwrap_or(Value::Null))
        .collect();
    Ok(Json(json!({"entries": entries, "more": more})))
}

/// The entry types appended by [`log_append`]; the others have their own atomic routes.
const APPENDABLE: [&str; 13] = [
    "member_add",
    "role_change",
    "device_add",
    "device_revoke",
    "recovery_set",
    "escrow_set",
    "escrow_clear",
    "escrow_backfill",
    "escrow_recover",
    "policy_change",
    "agent_grant",
    "agent_revoke",
    "owner_transfer",
];

/// Server-side checks of an entry against the service's own records (roles, keys), after the
/// log's rules accepted it.
async fn mirror(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    me: Uuid,
    log: &Log,
    signed: &SignedEntry,
) -> Result<(), ApiError> {
    let e = &signed.entry;
    let recovery_signer = log
        .recovery
        .get(&e.signer_key)
        .is_some_and(|(who, _)| *who == me);
    if !recovery_signer {
        own_key(tx, me, &e.signer_key).await?;
    }
    let who = || -> Result<Uuid, ApiError> {
        e.body["identity"]
            .as_str()
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| bad("identity"))
    };
    match e.entry_type.as_str() {
        "member_add" | "role_change" => {
            let who = who()?;
            if server_role(tx, project, who).await?.as_deref() != e.body["role"].as_str() {
                return Err(bad("The entry's role must be the member's role in this project: add or change the member first"));
            }
            for d in e.body["devices"].as_array().into_iter().flatten() {
                bound(
                    tx,
                    who,
                    d["signing_key"].as_str().unwrap_or_default(),
                    d["encryption_key"].as_str().unwrap_or_default(),
                )
                .await?;
            }
        }
        "device_add" => {
            bound(
                tx,
                who()?,
                e.body["signing_key"].as_str().unwrap_or_default(),
                e.body["encryption_key"].as_str().unwrap_or_default(),
            )
            .await?;
        }
        "device_revoke" => {
            sqlx::query("update project_settings set rotation_pending=true where space_id=$1")
                .bind(project)
                .execute(&mut **tx)
                .await?;
        }
        "agent_grant" => {
            let policy: String = sqlx::query_scalar(
                "select agent_delegation from project_settings where space_id=$1",
            )
            .bind(project)
            .fetch_one(&mut **tx)
            .await?;
            if policy == "none" {
                return Err(ApiError::Denied {
                    reason: "This project's policy does not allow delegating keys to agents".into(),
                });
            }
        }
        "policy_change" => {
            if let Some(p) = e.body["agent_delegation"].as_str() {
                if !["none", "local_only", "export_allowed"].contains(&p) {
                    return Err(bad("agent_delegation"));
                }
                sqlx::query("update project_settings set agent_delegation=$2 where space_id=$1")
                    .bind(project)
                    .bind(p)
                    .execute(&mut **tx)
                    .await?;
            }
        }
        "owner_transfer" if server_role(tx, project, who()?).await?.as_deref() != Some("owner") => {
            return Err(bad("Make the new owner an owner of the project first"));
        }
        _ => {}
    }
    Ok(())
}

#[utoipa::path(post, path="/projects/{id}/e2ee/log", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="Entry verified by the log's rules and the service's records, then stored", body=Value),(status=400, description="Refused by a rule"),(status=409, description="The log moved; fetch and re-sign")))]
async fn log_append(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(signed): Json<SignedEntry>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !APPENDABLE.contains(&signed.entry.entry_type.as_str()) {
        return Err(bad(
            "This entry type has its own route (begin, epochs, complete)",
        ));
    }
    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    projects::lock(&mut tx, id, auth.identity_id).await?;
    if mode(&mut tx, id).await?.0 == "none" {
        return Err(bad("This project is not encrypted"));
    }
    let mut log = replay(&mut tx, id).await?;
    if signed.entry.index != log.length {
        return Err(ApiError::Conflict {
            reason: "The membership log moved; fetch it and sign again".into(),
        });
    }
    let hash = log.append(&signed).map_err(refused)?;
    mirror(&mut tx, id, auth.identity_id, &log, &signed).await?;
    budget(&mut tx, id, 0).await?;
    let index = insert_entry(&mut tx, id, &signed, hash).await?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.log_appended",
        id,
        json!({"type": signed.entry.entry_type, "index": index}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"index": index, "hash": hex::encode(hash)})),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenEpoch {
    record: EpochRecord,
    signature: String,
    log_entry: SignedEntry,
    grants: Vec<Grant>,
    /// A signed `member_remove` or `device_revoke`, applied in the same transaction so a
    /// removed party never receives the new epoch (clients document 10.3).
    #[serde(default)]
    removal: Option<SignedEntry>,
}

async fn stored_grant(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    g: &Grant,
) -> Result<(), ApiError> {
    let body = serde_json::to_vec(g).map_err(|e| ApiError::Internal(e.to_string()))?;
    let document = match &g.scope {
        Scope::Project => None,
        Scope::Document { document } => Some(*document),
    };
    let inserted = sqlx::query("insert into project_key_grant(project_id,epoch,scope_document,recipient_kind,recipient_key,recipient_device,grant_body,created_by_key) values($1,$2,$3,$4,$5,$6,$7,$8) on conflict do nothing")
        .bind(project).bind(g.epoch as i32).bind(document).bind(&g.recipient_kind).bind(&g.recipient_key)
        .bind(g.recipient_device).bind(body).bind(&g.created_by_key)
        .execute(&mut **tx).await?.rows_affected();
    if inserted == 0 {
        return Err(ApiError::Conflict {
            reason: "A grant for that recipient, epoch and scope already exists".into(),
        });
    }
    Ok(())
}

/// Checks every grant shares: shape, creator signature, project, epoch and record.
fn check_grant(
    g: &Grant,
    project: Uuid,
    epoch: u32,
    record_hash: &str,
    creator: &str,
) -> Result<(), ApiError> {
    g.verify(creator).map_err(refused)?;
    if g.project != project || g.epoch != epoch || g.epoch_record != record_hash {
        return Err(bad("A grant names another project, epoch or epoch record"));
    }
    Ok(())
}

/// A device grant goes to a registered, non-revoked key of a current member, and the
/// recipient device row matches the key.
async fn device_recipient(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    g: &Grant,
) -> Result<Uuid, ApiError> {
    let who: Option<Uuid> = sqlx::query_scalar("select e.identity_id from device_encryption_key e join device_signing_key k on k.id=e.signing_key_id where e.id=$1 and e.public_key=$2 and not exists(select 1 from device_key_revocation r where r.key_id=k.id) and inherited_space_role($3,e.identity_id) is not null")
        .bind(g.recipient_device).bind(&g.recipient_key).bind(project).fetch_optional(&mut **tx).await?;
    who.ok_or_else(|| bad("A device grant must go to an active device of a current member"))
}

#[utoipa::path(post, path="/projects/{id}/e2ee/epochs", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="Epoch e+1 with its record, log entry and grants stored atomically; with `removal`, the member or device is removed in the same transaction", body=Value),(status=409, description="epoch_conflict: not exactly current + 1"),(status=422, description="recipient_set_mismatch")))]
async fn epoch_open(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<OpenEpoch>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if input.grants.is_empty() || input.grants.len() > MAX_GRANTS_PER_REQUEST {
        return Err(bad("An epoch carries 1 to 512 grants"));
    }
    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    let role = projects::lock(&mut tx, id, auth.identity_id).await?;
    if !matches!(role.as_str(), "owner" | "manager") {
        return Err(ApiError::Forbidden);
    }
    let (current_mode, current) = mode(&mut tx, id).await?;
    if current_mode == "none" {
        return Err(bad("Begin encryption first"));
    }
    let r = &input.record;
    if r.epoch as i64 != current as i64 + 1 {
        return Err(coded(
            StatusCode::CONFLICT,
            "epoch_conflict",
            "Open exactly the next epoch",
            json!({"current": current}),
        ));
    }
    r.verify(&input.signature).map_err(refused)?;
    own_key(&mut tx, auth.identity_id, &r.created_by_key).await?;
    let previous: Option<String> = sqlx::query_scalar(
        "select record_hash from project_key_epoch where project_id=$1 and epoch=$2",
    )
    .bind(id)
    .bind(current)
    .fetch_optional(&mut *tx)
    .await?;
    if r.project != id || r.previous_epoch_record != previous {
        return Err(bad(
            "The record names another project or previous epoch record",
        ));
    }
    let mut log = replay(&mut tx, id).await?;
    let mut appended = Vec::new();
    let mut removed: Option<Uuid> = None;
    if let Some(removal) = &input.removal {
        if !matches!(
            removal.entry.entry_type.as_str(),
            "member_remove" | "device_revoke"
        ) {
            return Err(bad("A removal is a member_remove or device_revoke entry"));
        }
        own_key(&mut tx, auth.identity_id, &removal.entry.signer_key).await?;
        if removal.entry.entry_type == "member_remove" {
            removed = removal.entry.body["identity"]
                .as_str()
                .and_then(|v| v.parse().ok());
        }
        appended.push((removal.clone(), log.append(removal).map_err(refused)?));
    }
    // The record binds the membership the author saw, which must be the latest.
    if Some(r.membership_head.as_str()) != log.head.map(hex::encode).as_deref() {
        return Err(ApiError::Conflict {
            reason: "The membership log moved; rebuild the recipient set and sign again".into(),
        });
    }
    let e = &input.log_entry;
    let record_hash = hex::encode(r.hash().map_err(refused)?);
    if e.entry.entry_type != "epoch_open"
        || e.entry.signer_key != r.created_by_key
        || e.entry.body["record_hash"].as_str() != Some(&record_hash)
    {
        return Err(bad(
            "The epoch_open entry names this record and is signed by its author",
        ));
    }
    let epoch_entry_hash = log.append(e).map_err(refused)?;
    appended.push((e.clone(), epoch_entry_hash));
    // Grants: signed by the record's author, for this epoch and record, and the project-scope
    // recipients are exactly the log's recipient set (devices, recovery, escrow).
    let mut recipients = BTreeSet::new();
    for g in &input.grants {
        check_grant(g, id, r.epoch, &record_hash, &r.created_by_key)?;
        if g.delegation.is_some() {
            return Err(bad(
                "Delegations are added to an existing epoch, not with it",
            ));
        }
        if matches!(g.scope, Scope::Project) && !recipients.insert(g.recipient_key.clone()) {
            return Err(bad("Two project grants for one recipient"));
        }
        if g.recipient_kind == "device" {
            let who = device_recipient(&mut tx, id, g).await?;
            if Some(who) == removed {
                return Err(bad("A removed member receives no grant"));
            }
        }
    }
    let digest = grant::recipients_digest(&input.grants).map_err(refused)?;
    let expected = log.recipients();
    if digest != r.recipients_digest || recipients != expected {
        return Err(coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "recipient_set_mismatch",
            "The grants must go to exactly the devices, recovery keys and escrow the membership log names",
            json!({"expected": expected.len(), "supplied": recipients.len()}),
        ));
    }
    let bytes: usize = input
        .grants
        .iter()
        .map(|g| serde_json::to_vec(g).map(|b| b.len()).unwrap_or(0))
        .sum();
    budget(&mut tx, id, bytes + 8192).await?;
    let mut epoch_index = 0;
    for (entry, hash) in &appended {
        epoch_index = insert_entry(&mut tx, id, entry, *hash).await?;
    }
    let record = serde_json::to_vec(r).map_err(|e| ApiError::Internal(e.to_string()))?;
    sqlx::query("insert into project_key_epoch(project_id,epoch,record_hash,record,signature,created_by_key,log_index) values($1,$2,$3,$4,$5,$6,$7)")
        .bind(id).bind(r.epoch as i32).bind(&record_hash).bind(record).bind(&input.signature).bind(&r.created_by_key).bind(epoch_index)
        .execute(&mut *tx).await?;
    for g in &input.grants {
        stored_grant(&mut tx, id, g).await?;
    }
    if let Some(who) = removed {
        // Access ends at the service in the same transaction as the rotation.
        sqlx::query("delete from space_member where space_id=$1 and identity_id=$2")
            .bind(id)
            .bind(who)
            .execute(&mut *tx)
            .await?;
        sqlx::query("update device_key_project_grant set revoked_at=now() where project_id=$1 and revoked_at is null and key_id in (select id from device_signing_key where identity_id=$2)")
            .bind(id).bind(who).execute(&mut *tx).await?;
        sqlx::query("delete from device_session where project_id=$1 and identity_id=$2")
            .bind(id)
            .bind(who)
            .execute(&mut *tx)
            .await?;
        if server_role(&mut tx, id, who).await?.is_some() {
            return Err(bad(
                "That member keeps access through a parent space; remove them there first",
            ));
        }
    }
    sqlx::query(
        "update project_settings set current_epoch=$2, rotation_pending=false where space_id=$1",
    )
    .bind(id)
    .bind(r.epoch as i32)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.epoch_opened",
        id,
        json!({"epoch": r.epoch, "reason": r.reason}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"epoch": r.epoch, "grants": input.grants.len(), "log_index": epoch_index})),
    ))
}

#[derive(Deserialize)]
struct AfterEpoch {
    after: Option<i32>,
}

#[utoipa::path(get, path="/projects/{id}/e2ee/epochs", params(("id"=Uuid,Path),("after"=Option<i32>,Query)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Signed epoch records in order", body=Value)))]
async fn epochs_list(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(q): Query<AfterEpoch>,
) -> Result<Json<Value>, ApiError> {
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    let rows: Vec<(Vec<u8>, String)> = sqlx::query_as("select record,signature from project_key_epoch where project_id=$1 and epoch>$2 order by epoch limit $3")
        .bind(id).bind(q.after.unwrap_or(0)).bind(PAGE).fetch_all(&mut *db).await?;
    let records: Vec<Value> = rows
        .iter()
        .map(|(r, sig)| json!({"record": serde_json::from_slice::<Value>(r).unwrap_or(Value::Null), "signature": sig}))
        .collect();
    Ok(Json(json!({"epochs": records})))
}

#[derive(Deserialize)]
struct GrantQuery {
    recipient_key: String,
    epoch: Option<i32>,
}

/// Grants addressed to `key`: device grants only to the caller's own device; other kinds
/// (recovery, escrow, invitee, agent, add-in) to any current member who names the exact
/// public key. A grant opens only with the private key, so naming the key reveals nothing;
/// a former member is no longer a member and gets nothing.
async fn grants_for(
    db: &mut PgConnection,
    project: Uuid,
    me: Uuid,
    key: &str,
    epoch: Option<i32>,
    document: Option<Uuid>,
) -> Result<Vec<Value>, ApiError> {
    let bodies: Vec<Vec<u8>> = sqlx::query_scalar("select g.grant_body from project_key_grant g where g.project_id=$1 and g.recipient_key=$2 and g.superseded_at is null and ($3::int is null or g.epoch=$3) and ($5::uuid is null or g.scope_document=$5) and (g.recipient_kind<>'device' or exists(select 1 from device_encryption_key e where e.id=g.recipient_device and e.identity_id=$4)) order by g.epoch, g.id limit 1024")
        .bind(project).bind(key).bind(epoch).bind(me).bind(document).fetch_all(db).await?;
    Ok(bodies
        .iter()
        .map(|b| serde_json::from_slice(b).unwrap_or(Value::Null))
        .collect())
}

#[utoipa::path(get, path="/projects/{id}/e2ee/grants", params(("id"=Uuid,Path),("recipient_key"=String,Query),("epoch"=Option<i32>,Query)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Sealed grants addressed to this key; the service cannot open them", body=Value)))]
async fn grants_list(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(q): Query<GrantQuery>,
) -> Result<Json<Value>, ApiError> {
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    let grants = grants_for(
        &mut db,
        id,
        auth.identity_id,
        &q.recipient_key,
        q.epoch,
        None,
    )
    .await?;
    Ok(Json(json!({"grants": grants})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddGrants {
    grants: Vec<Grant>,
}

#[utoipa::path(post, path="/projects/{id}/e2ee/grants", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="Grants to existing epochs: a new device of a member, recovery, escrow, an invitee or a delegation", body=Value)))]
async fn grants_add(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<AddGrants>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if input.grants.is_empty() || input.grants.len() > MAX_GRANTS_PER_REQUEST {
        return Err(bad("Add 1 to 512 grants"));
    }
    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    let role = projects::lock(&mut tx, id, auth.identity_id).await?;
    let log = replay(&mut tx, id).await?;
    let manages = matches!(role.as_str(), "owner" | "manager");
    for g in &input.grants {
        own_key(&mut tx, auth.identity_id, &g.created_by_key).await?;
        if log.signer(&g.created_by_key).is_none() {
            return Err(bad(
                "The grant's creator key is not an active key in the membership log",
            ));
        }
        let hash: Option<String> = sqlx::query_scalar(
            "select record_hash from project_key_epoch where project_id=$1 and epoch=$2",
        )
        .bind(id)
        .bind(g.epoch as i32)
        .fetch_optional(&mut *tx)
        .await?;
        let hash = hash.ok_or_else(|| bad("No such epoch"))?;
        check_grant(g, id, g.epoch, &hash, &g.created_by_key)?;
        if let Scope::Document { document } = &g.scope {
            let here: bool = sqlx::query_scalar("select document_project($1)=$2")
                .bind(document)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
            if !here {
                return Err(bad("The grant's document is not in this project"));
            }
        }
        match g.recipient_kind.as_str() {
            "device" => {
                let who = device_recipient(&mut tx, id, g).await?;
                if !log.encryption_keys.contains_key(&g.recipient_key) {
                    return Err(bad("Add the device to the membership log first"));
                }
                if who != auth.identity_id && !manages {
                    return Err(ApiError::Forbidden);
                }
            }
            "recovery" if !log.recovery.values().any(|(_, r)| *r == g.recipient_key) => {
                return Err(bad("Register the recovery key in the membership log first"));
            }
            "escrow" if log.escrow.as_deref() != Some(g.recipient_key.as_str()) => {
                return Err(bad("That is not the project's escrow recipient"));
            }
            "invitee" if !manages => return Err(ApiError::Forbidden),
            "agent" | "addin" => {
                let policy: String = sqlx::query_scalar(
                    "select agent_delegation from project_settings where space_id=$1",
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                if policy == "none" || !matches!(role.as_str(), "owner" | "manager" | "editor") {
                    return Err(ApiError::Denied { reason: "Delegating keys to an agent or add-in needs an editor role and a project policy that allows it".into() });
                }
            }
            _ => {}
        }
    }
    let bytes: usize = input
        .grants
        .iter()
        .map(|g| serde_json::to_vec(g).map(|b| b.len()).unwrap_or(0))
        .sum();
    budget(&mut tx, id, bytes).await?;
    for g in &input.grants {
        stored_grant(&mut tx, id, g).await?;
    }
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.grants_added",
        id,
        json!({"count": input.grants.len()}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"grants": input.grants.len()})),
    ))
}

#[utoipa::path(post, path="/projects/{id}/e2ee/documents", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="A sealed file in this project; its title is a placeholder, the real name is sealed in commits", body=Value)))]
async fn document_create(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    let role = projects::lock(&mut tx, id, auth.identity_id).await?;
    if !matches!(role.as_str(), "owner" | "manager" | "editor") {
        return Err(ApiError::Forbidden);
    }
    if mode(&mut tx, id).await?.0 == "none" {
        return Err(bad("This project is not encrypted"));
    }
    let doc: Uuid = sqlx::query_scalar("insert into document(title,created_by,space_id,encryption) values('Encrypted file',$1,$2,'sealed') returning id")
        .bind(auth.identity_id).bind(id).fetch_one(&mut *tx).await?;
    sqlx::query("insert into document_access(document_id,identity_id,role) values($1,$2,'author')")
        .bind(doc)
        .bind(auth.identity_id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.document_created",
        doc,
        json!({"project": id}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": doc, "encryption": "sealed"})),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    entry: SignedEntry,
    /// The project name, typed, when no recovery path beyond one device exists.
    #[serde(default)]
    acknowledge_unrecoverable: Option<String>,
}

#[utoipa::path(post, path="/projects/{id}/e2ee/complete", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=200, description="Mode sealed; legacy plaintext files are archived and labelled", body=Value),(status=409, description="No epoch yet, or live plaintext files remain"),(status=422, description="recovery_required")))]
async fn complete(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<Complete>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    if projects::lock(&mut tx, id, auth.identity_id).await? != "owner" {
        return Err(ApiError::Forbidden);
    }
    let (current_mode, epoch) = mode(&mut tx, id).await?;
    if current_mode != "migrating" || epoch < 1 {
        return Err(ApiError::Conflict {
            reason: "Open the first epoch before completing".into(),
        });
    }
    if input.entry.entry.entry_type != "migration_complete" {
        return Err(bad("Sign a migration_complete entry"));
    }
    own_key(&mut tx, auth.identity_id, &input.entry.entry.signer_key).await?;
    let mut log = replay(&mut tx, id).await?;
    let hash = log.append(&input.entry).map_err(refused)?;
    // Crypto design 11.5: a sole member with one device and no recovery or escrow types the
    // project name to accept that nobody, including the service, can recover the content.
    let one_path = log.recovery.is_empty() && log.escrow.is_none() && log.encryption_keys.len() < 2;
    if one_path {
        let name: String = sqlx::query_scalar("select name from access_space where id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        if input.acknowledge_unrecoverable.as_deref() != Some(name.as_str()) {
            return Err(coded(StatusCode::UNPROCESSABLE_ENTITY, "recovery_required", "Add a recovery key, a second device or another member, or type the project name to accept that the content cannot be recovered", json!({})));
        }
    }
    let live: i64 = sqlx::query_scalar("select count(*) from document d where document_project(d.id)=$1 and d.deleted_at is null and d.status<>'archived' and d.encryption='none' and not exists(select 1 from document_storage s where s.document_id=d.id and s.block_hash_key='keyed')")
        .bind(id).fetch_one(&mut *tx).await?;
    if live > 0 {
        return Err(coded(
            StatusCode::CONFLICT,
            "legacy_plaintext",
            "Seal or archive every plaintext file first (successor documents)",
            json!({"files": live}),
        ));
    }
    insert_entry(&mut tx, id, &input.entry, hash).await?;
    sqlx::query("update project_settings set encryption_mode='sealed' where space_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("update project_e2ee_migration set step='completed', completed_at=now() where project_id=$1 and completed_at is null").bind(id).execute(&mut *tx).await?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.completed",
        id,
        json!({"epoch": epoch}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"mode": "sealed", "epoch": epoch})))
}

// --- Erasing legacy plaintext (OQ-PR-4; owner decision of 6 November 2026) ----------------

/// A person's own login, never an agent's. Connector keys, OAuth access tokens and device
/// sessions are not logins, so the extractor has already refused them.
async fn person(db: &mut PgConnection, auth: &AuthContext) -> Result<(), ApiError> {
    if auth.device.is_some() || crate::agent::identity::is_agent(db, auth.identity_id).await? {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

/// The project of `document` when it is a legacy plaintext file of a project that completed
/// its move to encryption; otherwise `409 not_legacy_plaintext`.
async fn legacy_project(db: &mut PgConnection, document: Uuid) -> Result<Uuid, ApiError> {
    let project: Option<Uuid> = sqlx::query_scalar("select p.space_id from document d join project_settings p on p.space_id=document_project(d.id) where d.id=$1 and d.encryption='none' and p.encryption_mode='sealed'")
        .bind(document).fetch_optional(db).await?;
    project.ok_or_else(|| {
        coded(
            StatusCode::CONFLICT,
            "not_legacy_plaintext",
            "Only a plaintext file of a project that completed its move to encryption can be erased this way",
            json!({}),
        )
    })
}

#[utoipa::path(post, path="/documents/{id}/e2ee/legacy-erasure", params(("id"=Uuid,Path)), security(("paseto"=[])), responses((status=201, description="Erasure asked for; it waits for an administrator other than you", body=Value),(status=403, description="Not the file's owner, or an agent"),(status=404, description="No such file"),(status=409, description="Not legacy plaintext of an encrypted project, or already asked for")))]
async fn legacy_erasure_request(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let mut tx = s.pool.begin().await?;
    person(&mut tx, &auth).await?;
    // The file's owner: its creator or the project's owner or administrator (0015).
    let access: Option<(Option<String>, bool)> = sqlx::query_as(
        "select effective_document_role(id,$2,true),can_manage_document(id,$2) from document where id=$1 for update",
    )
    .bind(id)
    .bind(auth.identity_id)
    .fetch_optional(&mut *tx)
    .await?;
    match access {
        None | Some((None, _)) => return Err(ApiError::NotFound),
        Some((Some(_), false)) => return Err(ApiError::Forbidden),
        Some((Some(_), true)) => {}
    }
    let project = legacy_project(&mut tx, id).await?;
    let request: Option<Uuid> = sqlx::query_scalar("insert into legacy_erasure_request(document_id,project_id,requested_by) values($1,$2,$3) on conflict do nothing returning id")
        .bind(id).bind(project).bind(auth.identity_id).fetch_optional(&mut *tx).await?;
    let request = request.ok_or_else(|| ApiError::Conflict {
        reason: "An erasure of this file is already waiting for an administrator".into(),
    })?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.legacy_erasure_requested",
        id,
        json!({"request": request, "project": project}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": request, "status": "waiting_for_administrator"})),
    ))
}

#[utoipa::path(get, path="/admin/e2ee/legacy-erasures", security(("paseto"=[])), responses((status=200, description="Erasures of legacy plaintext waiting for an administrator", body=Value),(status=403, description="Administrators only")))]
async fn legacy_erasure_list(
    State(s): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    crate::admin::require_admin(&s, &auth).await?;
    let items: Vec<Value> = sqlx::query_scalar("select jsonb_build_object('id',r.id,'document',r.document_id,'project',r.project_id,'title',d.title,'requested_by',r.requested_by,'requested_at',r.requested_at) from legacy_erasure_request r join document d on d.id=r.document_id where r.confirmed_at is null order by r.requested_at,r.id limit 200")
        .fetch_all(&s.pool).await?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct ConfirmErasure {
    /// The file's title, typed.
    confirmation: String,
    acknowledge_backups: bool,
}

#[utoipa::path(post, path="/admin/e2ee/legacy-erasures/{id}/confirm", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=200, description="The file's plaintext rows and stored objects are erased through the audited whole-document erasure, with its receipt", body=Value),(status=400, description="Confirmation missing"),(status=403, description="Not an administrator, an agent, or the person who asked"),(status=404, description="No waiting request"),(status=409, description="No longer legacy plaintext")))]
async fn legacy_erasure_confirm(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<ConfirmErasure>,
) -> Result<Json<Value>, ApiError> {
    crate::admin::require_admin(&s, &auth).await?;
    let mut tx = s.pool.begin().await?;
    person(&mut tx, &auth).await?;
    let row: Option<(Uuid, Uuid, String)> = sqlx::query_as("select r.document_id,r.requested_by,d.title from legacy_erasure_request r join document d on d.id=r.document_id where r.id=$1 and r.confirmed_at is null for update of r")
        .bind(id).fetch_optional(&mut *tx).await?;
    let (document, requested_by, title) = row.ok_or(ApiError::NotFound)?;
    // Two people: the owner who asked and a different administrator (also a table check).
    if requested_by == auth.identity_id {
        return Err(ApiError::Forbidden);
    }
    if !input.acknowledge_backups || input.confirmation != title {
        return Err(bad(
            "Type the file's title and acknowledge the backup retention policy",
        ));
    }
    legacy_project(&mut tx, document).await?;
    let target = crate::admin_controls::Target {
        kind: "documents".into(),
        id: document,
    };
    let objects = crate::admin_controls::erase_in(
        &mut tx,
        &s,
        auth.identity_id,
        &target,
        "owner_request",
        None,
    )
    .await?;
    sqlx::query("update legacy_erasure_request set confirmed_by=$2,confirmed_at=now() where id=$1")
        .bind(id)
        .bind(auth.identity_id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.legacy_erasure_confirmed",
        document,
        json!({"request": id, "requested_by": requested_by}),
    )
    .await?;
    tx.commit().await?;
    crate::admin_controls::purge(&s, &target, &objects).await;
    Ok(Json(json!({"erased": document, "receipt_id": document})))
}

#[utoipa::path(get, path="/connector/documents/{id}/e2ee/grants", params(("id"=Uuid,Path),("recipient_key"=String,Query)), security(("connector_key"=[])), responses((status=200, description="Add-in delegation grants for this file and the pane's one-time key", body=Value)))]
async fn connector_grants(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    c: crate::provenance::Connector,
    Query(q): Query<GrantQuery>,
) -> Result<Json<Value>, ApiError> {
    if c.document != id {
        return Err(ApiError::Forbidden);
    }
    let mut db = s.pool.acquire().await?;
    let project: Option<Uuid> = sqlx::query_scalar("select document_project($1)")
        .bind(id)
        .fetch_one(&mut *db)
        .await?;
    let project = project.ok_or(ApiError::NotFound)?;
    projects::require(&mut db, project, c.auth.identity_id).await?;
    let mut grants = grants_for(
        &mut db,
        project,
        c.auth.identity_id,
        &q.recipient_key,
        None,
        Some(id),
    )
    .await?;
    grants.retain(|g| g["recipient_kind"] == "addin");
    // The project lets the pane open the approval page before any grant exists.
    Ok(Json(json!({"project": project, "grants": grants})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyUpdate {
    retention_mode: Option<String>,
    allow_compression: Option<bool>,
    group_key_mode: Option<String>,
}

#[utoipa::path(post, path="/projects/{id}/e2ee/policy", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=200, description="Updated private project storage and group key policy", body=Value),(status=400, description="Invalid policy value"),(status=403, description="Owners and managers only"),(status=422, description="Private storage mode requires an encrypted project")))]
async fn set_policy(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<PolicyUpdate>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    let role = projects::lock(&mut tx, id, auth.identity_id).await?;
    if !matches!(role.as_str(), "owner" | "manager") {
        return Err(ApiError::Forbidden);
    }
    let (enc_mode, _) = mode(&mut tx, id).await?;
    let (mut retention, mut allow_comp) = retention_policy(&mut tx, id).await?;
    let mut group_mode: String =
        sqlx::query_scalar("select group_key_mode from project_settings where space_id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if let Some(rm) = input.retention_mode {
        if !matches!(rm.as_str(), "standard" | "zk_delta_only") {
            return Err(bad("Choose standard or local-only private storage mode"));
        }
        if retention == "zk_delta_only" && rm == "standard" {
            return Err(coded(
                StatusCode::CONFLICT,
                "policy_downgrade_refused",
                "Local-only original file storage cannot be downgraded back to standard mode.",
                json!({"retention_mode": retention}),
            ));
        }
        if rm == "zk_delta_only" && enc_mode == "none" {
            return Err(coded(
                StatusCode::UNPROCESSABLE_ENTITY,
                "mode_mismatch",
                "Turn on project encryption before enabling local-only original file storage.",
                json!({"mode": enc_mode}),
            ));
        }
        if rm == "zk_delta_only" && retention != "zk_delta_only" {
            let plaintext_docs: i64 = sqlx::query_scalar(
                "select count(*) from document d where document_project(d.id)=$1 and d.deleted_at is null and d.encryption='none' and not exists(select 1 from document_storage s where s.document_id=d.id and s.block_hash_key='keyed')",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if plaintext_docs > 0 {
                return Err(coded(
                    StatusCode::CONFLICT,
                    "legacy_plaintext",
                    "Seal or remove all unencrypted files before enabling local-only private storage.",
                    json!({"files": plaintext_docs}),
                ));
            }
        }
        retention = rm;
    }
    if let Some(ac) = input.allow_compression {
        allow_comp = ac;
    }
    if let Some(gm) = input.group_key_mode {
        if !matches!(gm.as_str(), "hpke_v1" | "mls_v1") {
            return Err(bad("Choose a supported team key management mode"));
        }
        if gm == "mls_v1" && enc_mode == "none" {
            return Err(coded(
                StatusCode::UNPROCESSABLE_ENTITY,
                "mode_mismatch",
                "Turn on project encryption before enabling large-team group key management.",
                json!({"mode": enc_mode}),
            ));
        }
        group_mode = gm;
    }
    sqlx::query("update project_settings set retention_mode=$2, allow_compression=$3, group_key_mode=$4 where space_id=$1")
        .bind(id)
        .bind(&retention)
        .bind(allow_comp)
        .bind(&group_mode)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.policy_updated",
        id,
        json!({"retention_mode": retention, "allow_compression": allow_comp, "group_key_mode": group_mode}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "retention_mode": retention,
        "allow_compression": allow_comp,
        "group_key_mode": group_mode,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSealedThread {
    thread_kind: String,
    commit_address: Option<String>,
    document_id: Option<Uuid>,
    node_id: Option<String>,
    author_key: String,
    /// Base64-encoded encrypted envelope (`Kind::Comment` or `Kind::Meta`).
    sealed_body: String,
}

#[derive(Deserialize)]
struct ThreadQuery {
    thread_kind: Option<String>,
    commit_address: Option<String>,
    document_id: Option<Uuid>,
    node_id: Option<String>,
    limit: Option<i64>,
}

#[utoipa::path(post, path="/projects/{id}/e2ee/threads", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="Encrypted comment, issue, or review note stored; no plaintext", body=Value),(status=400, description="Invalid encrypted envelope"),(status=403, description="Active project contributor required")))]
async fn threads_create(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<NewSealedThread>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    if !matches!(
        input.thread_kind.as_str(),
        "comment" | "issue" | "review_note"
    ) {
        return Err(bad("Choose comment, issue, or review_note"));
    }
    if let Some(addr) = &input.commit_address {
        engine_core::shared_checkpoint::Address::try_from(addr.clone())
            .map_err(|_| bad("Invalid version reference"))?;
    }
    if let Some(node) = &input.node_id {
        if node.is_empty() || node.len() > 64 || node.chars().any(char::is_control) {
            return Err(bad("Invalid item reference"));
        }
    }
    let body_bytes = STANDARD
        .decode(&input.sealed_body)
        .map_err(|_| bad("Invalid encrypted note encoding"))?;
    let (header, _) = engine_core::e2ee::seal::Header::parse(&body_bytes)
        .map_err(|_| bad("Invalid encrypted note"))?;
    if !matches!(
        header.kind,
        engine_core::e2ee::seal::Kind::Comment | engine_core::e2ee::seal::Kind::Meta
    ) {
        return Err(bad(
            "Private project discussions must be sent as encrypted notes.",
        ));
    }

    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    let role = projects::require(&mut tx, id, auth.identity_id).await?;
    if role == "viewer" {
        return Err(ApiError::Forbidden);
    }
    let (enc_mode, _) = mode(&mut tx, id).await?;
    let current_epoch = effective_epoch(&mut tx, id).await?;
    let (_, allow_compression) = retention_policy(&mut tx, id).await?;
    if enc_mode == "none" {
        return Err(coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "mode_mismatch",
            "Private discussion threads are only available in private projects.",
            json!({"mode": enc_mode}),
        ));
    }
    if header.epoch as i64 > current_epoch {
        return Err(bad(
            "This note uses an access key version that has not been opened yet.",
        ));
    }
    if !allow_compression && header.is_deflated() {
        return Err(coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "compression_disabled",
            "Compression is turned off for this private project.",
            json!({"allow_compression": false}),
        ));
    }
    own_key(&mut tx, auth.identity_id, &input.author_key).await?;
    let log = replay(&mut tx, id).await?;
    if !matches!(log.signer(&input.author_key), Some((who, _)) if who == auth.identity_id) {
        return Err(ApiError::Forbidden);
    }
    if let Some(doc_id) = input.document_id {
        let belongs: bool = sqlx::query_scalar(
            "select exists(select 1 from document where id=$1 and deleted_at is null and document_project(id)=$2)",
        )
        .bind(doc_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if !belongs {
            return Err(bad("That file does not belong to this project"));
        }
    }
    budget(&mut tx, id, body_bytes.len()).await?;
    let thread_id: Uuid = sqlx::query_scalar(
        "insert into project_sealed_thread(project_id,thread_kind,commit_address,document_id,node_id,author_id,author_key,epoch,sealed_body) values($1,$2,$3,$4,$5,$6,$7,$8,$9) returning id",
    )
    .bind(id)
    .bind(&input.thread_kind)
    .bind(&input.commit_address)
    .bind(input.document_id)
    .bind(&input.node_id)
    .bind(auth.identity_id)
    .bind(&input.author_key)
    .bind(header.epoch as i32)
    .bind(&body_bytes)
    .fetch_one(&mut *tx)
    .await?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.thread_created",
        id,
        json!({"thread": thread_id, "kind": input.thread_kind}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": thread_id, "thread_kind": input.thread_kind, "epoch": header.epoch})),
    ))
}

#[utoipa::path(get, path="/projects/{id}/e2ee/threads", params(("id"=Uuid,Path),("thread_kind"=Option<String>,Query),("commit_address"=Option<String>,Query),("document_id"=Option<Uuid>,Query),("node_id"=Option<String>,Query),("limit"=Option<i64>,Query)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Encrypted discussions, issues, and review notes; opaque ciphertext only", body=Value)))]
async fn threads_list(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(q): Query<ThreadQuery>,
) -> Result<Json<Value>, ApiError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let limit = q.limit.unwrap_or(100).clamp(1, PAGE);
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        Uuid,
        String,
        Option<String>,
        Option<Uuid>,
        Option<String>,
        Uuid,
        String,
        i32,
        Vec<u8>,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "select id,thread_kind,commit_address,document_id,node_id,author_id,author_key,epoch,sealed_body,created_at \
         from project_sealed_thread \
         where project_id=$1 \
           and ($2::text is null or thread_kind=$2) \
           and ($3::text is null or commit_address=$3) \
           and ($4::uuid is null or document_id=$4) \
           and ($5::text is null or node_id=$5) \
         order by created_at asc, id asc limit $6",
    )
    .bind(id)
    .bind(&q.thread_kind)
    .bind(&q.commit_address)
    .bind(q.document_id)
    .bind(&q.node_id)
    .bind(limit)
    .fetch_all(&mut *db)
    .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(
            |(tid, kind, commit_addr, doc_id, node_id, author_id, author_key, epoch, body, at)| {
                json!({
                    "id": tid,
                    "thread_kind": kind,
                    "commit_address": commit_addr,
                    "document_id": doc_id,
                    "node_id": node_id,
                    "author_id": author_id,
                    "author_key": author_key,
                    "epoch": epoch,
                    "sealed_body": STANDARD.encode(body),
                    "created_at": at,
                })
            },
        )
        .collect();
    Ok(Json(json!({"items": items})))
}

// --- Blind MLS Delivery Service (RFC 9420 TreeKEM, Phase 4) ------------------------------
// The service verifies Ed25519 signer membership and strictly monotonic epoch ordering;
// it never sees any group key, path secret, or Welcome plaintext.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishKeyPackage {
    key_package: engine_core::e2ee::mls::KeyPackage,
}

#[utoipa::path(post, path="/projects/{id}/e2ee/mls/key-packages", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="Signed member key package stored for asynchronous team invitations", body=Value),(status=400, description="Invalid key package or signature"),(status=403, description="Active project member required")))]
async fn mls_key_package_publish(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<PublishKeyPackage>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let kp = &input.key_package;
    if kp.project != id || kp.identity != auth.identity_id {
        return Err(bad(
            "This key package does not match your account or project.",
        ));
    }
    kp.verify().map_err(refused)?;
    let pkg_hash = hex::encode(kp.hash().map_err(refused)?);
    let body = serde_json::to_vec(kp).map_err(|e| ApiError::Internal(e.to_string()))?;

    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    projects::require(&mut tx, id, auth.identity_id).await?;
    let (enc_mode, _) = mode(&mut tx, id).await?;
    if enc_mode == "none" {
        return Err(coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "mode_mismatch",
            "Group key delivery is only available for private projects.",
            json!({"mode": enc_mode}),
        ));
    }
    own_key(&mut tx, auth.identity_id, &kp.signing_key).await?;
    let log = replay(&mut tx, id).await?;
    if !matches!(log.signer(&kp.signing_key), Some((who, _)) if who == auth.identity_id) {
        return Err(ApiError::Forbidden);
    }
    budget(&mut tx, id, body.len()).await?;
    let pkg_id: Option<Uuid> = sqlx::query_scalar(
        "insert into project_mls_key_package(project_id,identity_id,signing_key,init_key,package_hash,body) values($1,$2,$3,$4,$5,$6) on conflict do nothing returning id",
    )
    .bind(id)
    .bind(auth.identity_id)
    .bind(&kp.signing_key)
    .bind(&kp.init_key)
    .bind(&pkg_hash)
    .bind(&body)
    .fetch_optional(&mut *tx)
    .await?;
    let pkg_id = pkg_id.ok_or_else(|| ApiError::Conflict {
        reason: "This key package was already uploaded.".into(),
    })?;
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.mls_key_package_published",
        id,
        json!({"package_id": pkg_id}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": pkg_id, "package_hash": pkg_hash})),
    ))
}

#[derive(Deserialize)]
struct MlsKeyPackageQuery {
    identity_id: Option<Uuid>,
    limit: Option<i64>,
}

#[utoipa::path(get, path="/projects/{id}/e2ee/mls/key-packages", params(("id"=Uuid,Path),("identity_id"=Option<Uuid>,Query),("limit"=Option<i64>,Query)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Available unconsumed member key packages", body=Value)))]
async fn mls_key_package_list(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(q): Query<MlsKeyPackageQuery>,
) -> Result<Json<Value>, ApiError> {
    let limit = q.limit.unwrap_or(100).clamp(1, PAGE);
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    type MlsKeyPackageRow = (Uuid, Uuid, String, Vec<u8>, chrono::DateTime<chrono::Utc>);
    let rows: Vec<MlsKeyPackageRow> = sqlx::query_as(
        "select id,identity_id,package_hash,body,created_at from project_mls_key_package \
         where project_id=$1 and consumed_at is null and ($2::uuid is null or identity_id=$2) \
         order by created_at asc, id asc limit $3",
    )
    .bind(id)
    .bind(q.identity_id)
    .bind(limit)
    .fetch_all(&mut *db)
    .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(pid, ident, hash, body, at)| {
            json!({
                "id": pid,
                "identity_id": ident,
                "package_hash": hash,
                "key_package": serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
                "created_at": at,
            })
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendMlsCommit {
    commit: engine_core::e2ee::mls::MlsCommit,
    #[serde(default)]
    welcomes: Vec<engine_core::e2ee::mls::MlsWelcome>,
}

#[utoipa::path(post, path="/projects/{id}/e2ee/mls/commits", params(("id"=Uuid,Path)), request_body=Value, security(("paseto"=[])), responses((status=201, description="Signed group key update stored in strict order; no secrets seen", body=Value),(status=400, description="Invalid commit or welcome"),(status=403, description="Active member required"),(status=409, description="Out-of-order group key update")))]
async fn mls_commit_append(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
    Json(input): Json<AppendMlsCommit>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let commit = &input.commit;
    if commit.project != id {
        return Err(bad("This group key update belongs to another project."));
    }
    commit.verify().map_err(refused)?;
    let commit_hash = hex::encode(commit.hash().map_err(refused)?);
    if input.welcomes.len() > MAX_GRANTS_PER_REQUEST {
        return Err(bad("Too many member invitations in one update."));
    }
    let mut consumed_init_keys = Vec::new();
    let mut seen_init_keys = BTreeSet::new();
    for p in &commit.proposals {
        if let engine_core::e2ee::mls::Proposal::Add { key_package } = p {
            if key_package.project != id {
                return Err(bad("Added member key package belongs to another project."));
            }
            if !seen_init_keys.insert(key_package.init_key.clone()) {
                return Err(bad("Duplicate key package in group key update."));
            }
            consumed_init_keys.push(key_package.init_key.clone());
        }
    }
    for w in &input.welcomes {
        w.verify().map_err(refused)?;
        if w.project != id
            || w.group_id != commit.group_id
            || w.epoch != commit.epoch
            || w.sender_key != commit.signer_key
        {
            return Err(bad(
                "Member invitation does not match this group key update.",
            ));
        }
    }

    let mut tx = s.pool.begin().await?;
    devices::account_lock(&mut tx, &auth).await?;
    let role = projects::lock(&mut tx, id, auth.identity_id).await?;
    if !matches!(role.as_str(), "owner" | "manager") {
        return Err(ApiError::Forbidden);
    }
    let (enc_mode, _) = mode(&mut tx, id).await?;
    if enc_mode == "none" {
        return Err(coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "mode_mismatch",
            "Group key updates are only available for private projects.",
            json!({"mode": enc_mode}),
        ));
    }
    let group_key_mode: String =
        sqlx::query_scalar("select group_key_mode from project_settings where space_id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if group_key_mode != "mls_v1" {
        return Err(coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "mode_mismatch",
            "Enable large-team group key management in project policy before committing group key updates.",
            json!({"group_key_mode": group_key_mode}),
        ));
    }
    own_key(&mut tx, auth.identity_id, &commit.signer_key).await?;
    let log = replay(&mut tx, id).await?;
    if !matches!(log.signer(&commit.signer_key), Some((who, r)) if who == auth.identity_id && matches!(r, "owner" | "manager"))
    {
        return Err(ApiError::Forbidden);
    }
    for w in &input.welcomes {
        if !log.members.contains_key(&w.recipient_identity)
            || server_role(&mut tx, id, w.recipient_identity)
                .await?
                .is_none()
        {
            return Err(bad(
                "Member invitation recipient is not an active member of this project.",
            ));
        }
    }

    // Strict monotonic epoch, group_id, and previous commit hash check before DB trigger.
    let latest: Option<(i64, String, Uuid)> = sqlx::query_as(
        "select epoch,commit_hash,group_id from project_mls_commit where project_id=$1 order by epoch desc limit 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let expected_epoch = latest.as_ref().map_or(1u64, |(e, _, _)| *e as u64 + 1);
    let expected_prev = latest.as_ref().map(|(_, h, _)| h.as_str());
    if let Some((_, _, existing_group_id)) = &latest {
        if commit.group_id != *existing_group_id {
            return Err(bad(
                "This group key update targets a different group than the active project group.",
            ));
        }
    }
    if commit.epoch != expected_epoch || commit.prev_commit_hash.as_deref() != expected_prev {
        return Err(coded(
            StatusCode::CONFLICT,
            "mls_epoch_conflict",
            "Another team member updated the group keys first. Refresh and try again.",
            json!({"expected_epoch": expected_epoch, "expected_prev_commit_hash": expected_prev}),
        ));
    }

    let commit_body = serde_json::to_vec(commit).map_err(|e| ApiError::Internal(e.to_string()))?;
    let mut welcome_bodies = Vec::with_capacity(input.welcomes.len());
    let mut adding_bytes = commit_body.len();
    for w in &input.welcomes {
        let w_body = serde_json::to_vec(w).map_err(|e| ApiError::Internal(e.to_string()))?;
        adding_bytes = adding_bytes.saturating_add(w_body.len());
        welcome_bodies.push(w_body);
    }
    budget(&mut tx, id, adding_bytes).await?;

    sqlx::query(
        "insert into project_mls_commit(project_id,group_id,epoch,commit_hash,prev_commit_hash,signer_key,body) values($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(commit.group_id)
    .bind(commit.epoch as i64)
    .bind(&commit_hash)
    .bind(&commit.prev_commit_hash)
    .bind(&commit.signer_key)
    .bind(&commit_body)
    .execute(&mut *tx)
    .await?;

    for (w, w_body) in input.welcomes.iter().zip(welcome_bodies.iter()) {
        sqlx::query(
            "insert into project_mls_welcome(project_id,epoch,recipient_identity,recipient_key,sender_key,body) values($1,$2,$3,$4,$5,$6)",
        )
        .bind(id)
        .bind(w.epoch as i64)
        .bind(w.recipient_identity)
        .bind(&w.recipient_key)
        .bind(&w.sender_key)
        .bind(w_body)
        .execute(&mut *tx)
        .await?;
    }
    if !consumed_init_keys.is_empty() {
        let res = sqlx::query(
            "update project_mls_key_package set consumed_at=now() where project_id=$1 and init_key=any($2) and consumed_at is null",
        )
        .bind(id)
        .bind(&consumed_init_keys)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != consumed_init_keys.len() as u64 {
            return Err(coded(
                StatusCode::CONFLICT,
                "mls_key_package_unavailable",
                "One or more member key packages were already used or do not exist. Fetch fresh key packages and try again.",
                json!({"expected": consumed_init_keys.len(), "consumed": res.rows_affected()}),
            ));
        }
    }
    audit(
        &mut tx,
        auth.identity_id,
        "e2ee.mls_commit_appended",
        id,
        json!({"epoch": commit.epoch, "commit_hash": commit_hash, "welcomes": input.welcomes.len()}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"epoch": commit.epoch, "commit_hash": commit_hash, "welcomes": input.welcomes.len()}),
        ),
    ))
}

#[derive(Deserialize)]
struct MlsCommitQuery {
    after_epoch: Option<i64>,
    limit: Option<i64>,
}

#[utoipa::path(get, path="/projects/{id}/e2ee/mls/commits", params(("id"=Uuid,Path),("after_epoch"=Option<i64>,Query),("limit"=Option<i64>,Query)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Ordered group key updates", body=Value)))]
async fn mls_commit_list(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(q): Query<MlsCommitQuery>,
) -> Result<Json<Value>, ApiError> {
    let limit = q.limit.unwrap_or(64).clamp(1, PAGE);
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    let rows: Vec<(i64, String, Vec<u8>, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "select epoch,commit_hash,body,created_at from project_mls_commit \
         where project_id=$1 and epoch>$2 order by epoch asc limit $3",
    )
    .bind(id)
    .bind(q.after_epoch.unwrap_or(0))
    .bind(limit)
    .fetch_all(&mut *db)
    .await?;
    let more = rows.len() as i64 == limit;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(epoch, hash, body, at)| {
            json!({
                "epoch": epoch,
                "commit_hash": hash,
                "commit": serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
                "created_at": at,
            })
        })
        .collect();
    Ok(Json(json!({"items": items, "more": more})))
}

#[derive(Deserialize)]
struct MlsWelcomeQuery {
    recipient_key: Option<String>,
    after_epoch: Option<i64>,
    limit: Option<i64>,
}

#[utoipa::path(get, path="/projects/{id}/e2ee/mls/welcomes", params(("id"=Uuid,Path),("recipient_key"=Option<String>,Query),("after_epoch"=Option<i64>,Query),("limit"=Option<i64>,Query)), security(("paseto"=[]),("device_session"=["history:read"])), responses((status=200, description="Encrypted group invitations addressed to the caller", body=Value)))]
async fn mls_welcome_list(
    State(s): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(q): Query<MlsWelcomeQuery>,
) -> Result<Json<Value>, ApiError> {
    let limit = q.limit.unwrap_or(64).clamp(1, PAGE);
    let mut db = s.pool.acquire().await?;
    projects::require(&mut db, id, auth.identity_id).await?;
    type MlsWelcomeRow = (Uuid, i64, String, Vec<u8>, chrono::DateTime<chrono::Utc>);
    let rows: Vec<MlsWelcomeRow> = sqlx::query_as(
        "select id,epoch,recipient_key,body,created_at from project_mls_welcome \
         where project_id=$1 and recipient_identity=$2 \
           and ($3::text is null or recipient_key=$3) \
           and epoch>$4 \
         order by epoch asc, created_at asc limit $5",
    )
    .bind(id)
    .bind(auth.identity_id)
    .bind(&q.recipient_key)
    .bind(q.after_epoch.unwrap_or(0))
    .bind(limit)
    .fetch_all(&mut *db)
    .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(wid, epoch, rk, body, at)| {
            json!({
                "id": wid,
                "epoch": epoch,
                "recipient_key": rk,
                "welcome": serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
                "created_at": at,
            })
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

#[utoipa::path(get, path="/documents/{id}/e2ee", params(("id"=Uuid,Path)), security(("paseto"=[])), responses((status=200, description="Document encryption status, keyed-ledger status and owning project mode; no content", body=Value)))]
async fn document_status(
    State(s): State<AppState>,
    auth: AuthContext,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let mut db = s.pool.acquire().await?;
    crate::access::require_member(&mut db, id, auth.identity_id).await?;
    type DocumentStatusRow = (String, bool, Option<Uuid>, Option<String>, Option<String>);
    let row: Option<DocumentStatusRow> = sqlx::query_as(
        "select d.encryption, exists(select 1 from document_storage ds where ds.document_id=d.id and ds.block_hash_key='keyed'), document_project(d.id), (select p.encryption_mode from project_settings p where p.space_id=document_project(d.id)), (select p.retention_mode from project_settings p where p.space_id=document_project(d.id)) from document d where d.id=$1 and d.deleted_at is null",
    )
    .bind(id)
    .fetch_optional(&mut *db)
    .await?;
    let (encryption, keyed_ledger, project_id, project_mode, retention_mode) =
        row.ok_or(ApiError::NotFound)?;
    let encrypted = encryption == "sealed"
        || keyed_ledger
        || project_mode.as_deref().is_some_and(|m| m != "none")
        || retention_mode.as_deref() == Some("zk_delta_only");
    Ok(Json(json!({
        "document": id,
        "encryption": encryption,
        "keyed_ledger": keyed_ledger,
        "project_id": project_id,
        "project_encryption_mode": project_mode.unwrap_or_else(|| "none".into()),
        "retention_mode": retention_mode.unwrap_or_else(|| "standard".into()),
        "encrypted": encrypted,
    })))
}

#[derive(utoipa::OpenApi)]
#[openapi(paths(
    capabilities,
    register_key,
    status,
    directory,
    begin,
    log_list,
    log_append,
    epoch_open,
    epochs_list,
    grants_list,
    grants_add,
    document_create,
    complete,
    set_policy,
    threads_create,
    threads_list,
    mls_key_package_publish,
    mls_key_package_list,
    mls_commit_append,
    mls_commit_list,
    mls_welcome_list,
    document_status,
    legacy_erasure_request,
    legacy_erasure_list,
    legacy_erasure_confirm,
    connector_grants
))]
pub struct E2eeApi;

/// Verified encryption mode of a staged or published project commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitKind {
    Plaintext,
    SealedV4,
    ZkDeltaV5 { epoch: u32, allow_compression: bool },
}

/// The mode rules of a staged or published commit (protocol 4.3, 4.7 and v5 delta-only).
/// A plaintext project refuses encrypted commits; an encrypted project refuses plaintext
/// commits; a local-only private project accepts only v5 encrypted delta commits.
pub(crate) async fn check_commit(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    commit: &engine_core::repository::Commit,
) -> Result<CommitKind, ApiError> {
    let (current_mode, epoch) = mode(tx, project).await?;
    let (retention, allow_compression) = retention_policy(tx, project).await?;
    let mismatch = |reason: &str| {
        coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "mode_mismatch",
            reason,
            json!({"mode": current_mode, "retention_mode": retention}),
        )
    };
    if let Some(zk) = commit.zk_delta.as_deref() {
        if current_mode == "none" {
            return Err(mismatch(
                "This project is not private and does not accept encrypted change commits.",
            ));
        }
        let max_epoch = effective_epoch(tx, project).await?;
        if zk.epoch as i64 > max_epoch {
            return Err(bad(
                "This commit uses an access key version that has not been opened yet.",
            ));
        }
        let known: bool = sqlx::query_scalar(
            "select exists(select 1 from project_e2ee_log where project_id=$1 and entry_hash=$2)",
        )
        .bind(project)
        .bind(&zk.membership_head)
        .fetch_one(&mut **tx)
        .await?;
        if !known {
            return Err(bad(
                "This commit references a membership record that is not in this project.",
            ));
        }
        let docs: Vec<Uuid> = commit.files.values().map(|f| f.document.0).collect();
        let all: i64 = sqlx::query_scalar(
            "select count(*) from document where id=any($1) and encryption='sealed'",
        )
        .bind(&docs)
        .fetch_one(&mut **tx)
        .await?;
        if all != docs.len() as i64 {
            return Err(mismatch(
                "Every file in a private project commit must be marked private.",
            ));
        }
        return Ok(CommitKind::ZkDeltaV5 {
            epoch: zk.epoch,
            allow_compression,
        });
    }
    if retention == "zk_delta_only" {
        return Err(mismatch(
            "Original files stay on your computer only in this private project; only encrypted change commits are accepted.",
        ));
    }
    let Some(sealed) = commit.sealed.as_deref() else {
        // A migrating project still reads its legacy plaintext files; new writes are sealed.
        if current_mode == "sealed" {
            return Err(mismatch(
                "This private project accepts only encrypted commits.",
            ));
        }
        let docs: Vec<Uuid> = commit.files.values().map(|f| f.document.0).collect();
        let any_sealed: bool = sqlx::query_scalar(
            "select exists(select 1 from document where id=any($1) and encryption='sealed')",
        )
        .bind(&docs)
        .fetch_one(&mut **tx)
        .await?;
        return if any_sealed {
            Err(mismatch(
                "A private file cannot be updated by a standard unencrypted commit.",
            ))
        } else {
            Ok(CommitKind::Plaintext)
        };
    };
    if current_mode == "none" {
        return Err(mismatch(
            "This project is not private and does not accept encrypted commits.",
        ));
    }
    if sealed.epoch as i64 > epoch as i64 {
        return Err(bad(
            "This commit uses an access key version that has not been opened yet.",
        ));
    }
    let known: bool = sqlx::query_scalar(
        "select exists(select 1 from project_e2ee_log where project_id=$1 and entry_hash=$2)",
    )
    .bind(project)
    .bind(&sealed.membership_head)
    .fetch_one(&mut **tx)
    .await?;
    if !known {
        return Err(bad(
            "This commit references a membership record that is not in this project.",
        ));
    }
    let docs: Vec<Uuid> = commit.files.values().map(|f| f.document.0).collect();
    let all: i64 = sqlx::query_scalar(
        "select count(*) from document where id=any($1) and encryption='sealed'",
    )
    .bind(&docs)
    .fetch_one(&mut **tx)
    .await?;
    if all != docs.len() as i64 {
        return Err(mismatch(
            "Every file in a private project commit must be marked private.",
        ));
    }
    Ok(CommitKind::SealedV4)
}

/// The matrix feature a document route needs plaintext for, by the path after
/// `/documents/{id}` (or `/connector/documents/{id}`); `None` for routes that work on sealed
/// files (members, metadata, people, policy, owner, storage, e2ee, verify, relay, manifest).
fn feature_for(connector: bool, method: &axum::http::Method, rest: &str) -> Option<&'static str> {
    let first = rest.split('/').nth(1).unwrap_or("");
    if connector {
        return (!matches!(first, "e2ee" | "storage" | "relay" | "manifest"))
            .then_some("office_google_addins");
    }
    if first.is_empty() {
        return (*method == axum::http::Method::GET).then_some("server_diff");
    }
    Some(match first {
        "ops" | "batch" | "proposals" | "deploy" | "conflicts" => "web_block_edit",
        "drafts" if rest.ends_with("/sync") => "server_merge",
        "drafts" | "draft" => "drafts_autosave",
        "structure" | "state" | "history-points" | "compare" | "node" | "events"
        | "checkpoints" | "snapshot" => "server_diff",
        "change-requests" => "server_review_rendering",
        "versions" | "history-recovery" => "server_restore",
        "uploads" | "imports" => "import",
        "export.docx" => "download_export",
        "discussions" => "comments",
        "copies" | "similarity" => "similarity",
        "public" | "public-view" | "publish" => "public_links",
        "provenance" | "nodes" => "office_google_addins",
        _ => return None,
    })
}

/// The matrix feature a project-scoped route needs plaintext for, by the path after
/// `/projects/{id}`; `None` for routes that operate on ciphertext or identifiers only.
fn project_feature_for(rest: &str) -> Option<&'static str> {
    let mut parts = rest.split('/');
    let first = parts.nth(1).unwrap_or("");
    match first {
        "issues" | "labels" => Some("project_issues"),
        "agent-memory" | "agent-sessions" => Some("agent_reads"),
        "agent" if matches!(parts.next(), Some("sessions" | "memory")) => Some("agent_reads"),
        _ => None,
    }
}

fn has_auth_credentials(headers: &axum::http::HeaderMap) -> bool {
    let has_auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    let has_cookie = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    has_auth || has_cookie
}

/// Middleware: a request to a plaintext-only route of a sealed file, keyed-ledger file, or
/// encrypted project gets `422 encrypted_project` with the feature and the alternative,
/// before any handler runs. Unauthenticated requests pass through so normal auth middleware
/// returns `401` without leaking project/document existence or encryption status.
pub(crate) async fn guard(
    State(pool): State<sqlx::PgPool>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !has_auth_credentials(request.headers()) {
        return next.run(request).await;
    }
    let method = request.method().clone();
    let path = request.uri().path();
    if let Some(tail) = path.strip_prefix("/projects/") {
        let (id, rest) = tail.split_at(tail.find('/').unwrap_or(tail.len()));
        if id.contains('%') {
            return bad("A project id is never percent-encoded").into_response();
        }
        let (Ok(id), Some(feature)) = (id.parse::<Uuid>(), project_feature_for(rest)) else {
            return next.run(request).await;
        };
        match sqlx::query_scalar::<_, bool>(
            "select encryption_mode<>'none' or retention_mode='zk_delta_only' from project_settings where space_id=$1",
        )
        .bind(id)
        .fetch_optional(&pool)
        .await
        {
            Ok(Some(true)) => return encrypted_project(feature).into_response(),
            Ok(_) => return next.run(request).await,
            Err(e) => return ApiError::from(e).into_response(),
        }
    }
    let (connector, tail) = match path.strip_prefix("/connector/documents/") {
        Some(t) => (true, t),
        None => match path.strip_prefix("/documents/") {
            Some(t) => (false, t),
            None => return next.run(request).await,
        },
    };
    let (id, rest) = tail.split_at(tail.find('/').unwrap_or(tail.len()));
    // The router decodes `%31...` into the same id this guard would not parse; no client sends one.
    if id.contains('%') {
        return bad("A document id is never percent-encoded").into_response();
    }
    let (Ok(id), Some(feature)) = (id.parse::<Uuid>(), feature_for(connector, &method, rest))
    else {
        return next.run(request).await;
    };
    match sqlx::query_scalar::<_, bool>(
        "select d.encryption='sealed' or exists(select 1 from document_storage s where s.document_id=d.id and s.block_hash_key='keyed') or exists(select 1 from project_settings p where p.space_id=document_project(d.id) and (p.encryption_mode<>'none' or p.retention_mode='zk_delta_only')) from document d where d.id=$1",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(true)) => encrypted_project(feature).into_response(),
        Ok(_) => next.run(request).await,
        Err(e) => ApiError::from(e).into_response(),
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use axum::http::Method;

    #[test]
    fn plaintext_document_routes_are_guarded_while_sealed_metadata_routes_stay_open() {
        for (method, rest, expected) in [
            (Method::GET, "", Some("server_diff")),
            (Method::GET, "/", Some("server_diff")),
            (Method::GET, "/events", Some("server_diff")),
            (
                Method::GET,
                "/node/01JABCDEFGHJKMNPQRSTVWXYZ0",
                Some("server_diff"),
            ),
            (Method::GET, "/checkpoints/5/nodes", Some("server_diff")),
            (Method::GET, "/snapshot/abc", Some("server_diff")),
            (Method::POST, "/uploads", Some("import")),
            (Method::GET, "/uploads/123", Some("import")),
            (Method::POST, "/imports", Some("import")),
            (Method::GET, "/export.docx", Some("download_export")),
            (Method::POST, "/history-recovery", Some("server_restore")),
            (Method::GET, "/discussions", Some("comments")),
            (Method::POST, "/discussions/t1", Some("comments")),
            // Existing guarded routes preserved verbatim:
            (Method::GET, "/structure", Some("server_diff")),
            (Method::POST, "/ops/field-edit", Some("web_block_edit")),
            (Method::POST, "/batch", Some("web_block_edit")),
            (Method::GET, "/versions", Some("server_restore")),
            (Method::POST, "/drafts", Some("drafts_autosave")),
            (Method::POST, "/drafts/1/sync", Some("server_merge")),
            (
                Method::GET,
                "/change-requests",
                Some("server_review_rendering"),
            ),
            (Method::GET, "/copies", Some("similarity")),
            // Legitimate non-content / sealed routes stay open:
            (Method::GET, "/e2ee", None),
            (Method::POST, "/e2ee/legacy-erasure", None),
            (Method::GET, "/storage", None),
            (Method::POST, "/storage", None),
            (Method::GET, "/members", None),
            (Method::POST, "/metadata", None),
            (Method::GET, "/people", None),
            (Method::POST, "/policy", None),
            (Method::POST, "/owner", None),
            (Method::GET, "/verify", None),
            (Method::GET, "/merkle-proof/1", None),
        ] {
            assert_eq!(
                feature_for(false, &method, rest),
                expected,
                "{method} {rest}"
            );
        }
        // Connector routes preserve e2ee, storage, relay, manifest; guard everything else.
        for allowed in ["/e2ee/grants", "/storage", "/relay", "/manifest"] {
            assert_eq!(feature_for(true, &Method::GET, allowed), None, "{allowed}");
        }
        assert_eq!(
            feature_for(true, &Method::GET, "/checkpoint"),
            Some("office_google_addins")
        );
        assert_eq!(
            feature_for(true, &Method::POST, "/uploads"),
            Some("office_google_addins")
        );
    }

    #[test]
    fn plaintext_project_routes_are_guarded_without_blocking_e2ee_or_history() {
        assert_eq!(project_feature_for("/issues"), Some("project_issues"));
        assert_eq!(
            project_feature_for("/issues/1/comments"),
            Some("project_issues")
        );
        assert_eq!(project_feature_for("/labels"), Some("project_issues"));
        assert_eq!(project_feature_for("/agent/sessions"), Some("agent_reads"));
        assert_eq!(
            project_feature_for("/agent/sessions/abc/turns"),
            Some("agent_reads")
        );
        assert_eq!(project_feature_for("/agent/memory"), Some("agent_reads"));
        assert_eq!(project_feature_for("/agent-memory"), Some("agent_reads"));
        assert_eq!(
            project_feature_for("/agent-sessions/abc/verify"),
            Some("agent_reads")
        );
        for allowed in [
            "/e2ee",
            "/e2ee/epochs",
            "/staging/objects",
            "/staging/commits",
            "/history/commits",
            "/history/refs",
            "/history/reviews",
            "/star",
            "/storage",
        ] {
            assert_eq!(project_feature_for(allowed), None, "{allowed}");
        }
    }

    #[test]
    fn guard_requires_auth_credentials_before_checking_encryption_status() {
        let mut headers = axum::http::HeaderMap::new();
        assert!(!has_auth_credentials(&headers));

        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("   "),
        );
        assert!(!has_auth_credentials(&headers));

        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer token"),
        );
        assert!(has_auth_credentials(&headers));

        let mut cookie_headers = axum::http::HeaderMap::new();
        cookie_headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_static("session=abc"),
        );
        assert!(has_auth_credentials(&cookie_headers));
    }
}
