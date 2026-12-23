//! Explicit shared candidates, reachable object reads and protected portable refs.
//! Centralized document events/editors are not advanced by these separate refs.
use crate::{
    access::{self, MemberRole, Policy},
    auth::{
        device::{HistoryRead, HistoryReview, HistoryWrite, ProjectAuth},
        token::{
            mint_history_cursor, verify_history_cursor, HistoryCursorClaims,
            HISTORY_CURSOR_TTL_SECONDS,
        },
        AuthContext,
    },
    devices,
    error::ApiError,
    product::audit,
    project_staging::{
        self, authorize, bad, content_error, history_error, start, PrivateStore, Stored, READ_LIMIT,
    },
    AppState,
};
use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use engine_core::{
    repository::{
        attestation::{Receipt, Scope, SignedReceipt},
        authority_epoch::{MAX_CHAIN_PAGE, MAX_EPOCH},
        compare::{self, DiffKind, FileCompareReport, MAX_NODE_DIFF_LIMIT},
        log::{
            first_parent_log, CommitLoader, FirstParentLogOptions, LoadedEnvelope,
            DEFAULT_LOG_PAGE_LIMIT,
        },
        project, relocation, server_authority, valid_branch,
        xdoc::{self, ResolutionInputs},
        Commit, Error as RepoError, Head, SignedCommit,
    },
    shared_checkpoint::{self, typed, Address, ObjectStore},
};
use engine_shared::DocumentId;
use ring::signature::KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Installation UUID and every key that ever signed receipts, with its epoch.
/// A stored receipt must verify under one of them; only the active one may sign.
struct Authority {
    id: Uuid,
    keys: BTreeMap<String, u32>,
}
async fn authority_keys(db: &mut PgConnection) -> Result<Authority, ApiError> {
    let id: Uuid = sqlx::query_scalar("select id from device_authority where singleton")
        .fetch_one(&mut *db)
        .await?;
    Ok(Authority {
        id,
        keys: server_authority::keys(db).await?,
    })
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects/{id}/history/commits", post(publish))
        .route("/projects/{id}/history/commits/{address}", get(commit))
        .route(
            "/projects/{id}/history/commits/{address}/acknowledge",
            post(acknowledge),
        )
        .route(
            "/projects/{id}/history/commits/{address}/objects/{document}",
            get(inventory),
        )
        .route(
            "/projects/{id}/history/commits/{address}/objects/{document}/{object}",
            get(object),
        )
        .route("/projects/{id}/history/log", get(log))
        .route("/projects/{id}/nodes/{node}/lineage", get(lineage))
        .route("/projects/{id}/history/compare", get(compare))
        .route("/projects/{id}/history/compare/file", get(compare_file))
        .route("/projects/{id}/history/refs", get(refs).post(advance))
        .route(
            "/projects/{id}/history/releases",
            get(releases).post(create_release),
        )
        .route("/projects/{id}/history/releases/{name}", get(release))
        .route("/projects/{id}/history/reviews", get(reviews).post(review))
        .route("/projects/{id}/history/storage", get(storage))
        .route("/projects/{id}/history/authority", get(authority))
        .route("/projects/{id}/history/authority/rotations", get(rotations))
        .route("/projects/{id}/history/receipts", get(receipts))
        .layer(DefaultBodyLimit::max(20 * 1024))
}

pub(crate) async fn load(
    db: &mut PgConnection,
    project: Uuid,
    address: &Address,
) -> Result<Stored, ApiError> {
    let (body, scope, height): (Vec<u8>, Vec<Uuid>, i64) = sqlx::query_as(
        "select body,scope,height from project_published_commit where project_id=$1 and address=$2",
    )
    .bind(project)
    .bind(address.as_str())
    .fetch_optional(db)
    .await?
    .ok_or(ApiError::NotFound)?;
    let signed: SignedCommit =
        serde_json::from_slice(&body).map_err(|e| ApiError::Internal(e.to_string()))?;
    if signed.verify().map_err(history_error)? != *address || signed.commit.project != project {
        return Err(ApiError::Internal(
            "Published commit address/project mismatch".into(),
        ));
    }
    Ok(Stored {
        signed,
        scope,
        height,
    })
}
// Called only after document/space SHARE locks; membership/settings writers never
// take this advisory lock. Serializes shared mutations without upgrading a space
// lock (which would deadlock two contributors holding SHARE).
pub(crate) async fn serial(db: &mut PgConnection, project: Uuid) -> Result<(), ApiError> {
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1::text,367291))")
        .bind(project.to_string())
        .execute(db)
        .await?;
    Ok(())
}
/// A non-member gets 403 before any publication, receipt or review lookup can
/// answer 404/409 (no existence oracle). Lock-free on purpose: `authorize`, which
/// follows, keeps the document-then-space lock order and is the authoritative check.
async fn member(db: &mut PgConnection, auth: &AuthContext, project: Uuid) -> Result<(), ApiError> {
    crate::projects::require(db, project, auth.identity_id)
        .await
        .map(|_| ())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publish {
    address: Address,
}
#[utoipa::path(operation_id="project_history_publish",post,path="/projects/{id}/history/commits",tag="project history",params(("id"=Uuid,Path)),request_body=Value,security(("paseto"=[]),("device_session"=["history:write"])),responses((status=200,description="Explicit publication of own staged candidate and exactly its reachable objects; dependencies must already be published; no branch move",body=Value),(status=403,description="Current contributor access and active own signing key required"),(status=507,description="Project metadata budget reached")))]
async fn publish(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryWrite>,
    Path(id): Path<Uuid>,
    Json(input): Json<Publish>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    // An exact accepted retry is a read, including after device revocation.
    match load(&mut tx, id, &input.address).await {
        Ok(stored) => {
            authorize(&mut tx, &auth, id, &stored.scope, false).await?;
            tx.commit().await?;
            return Ok(Json(
                json!({"address":input.address,"visibility":"project","branch_changed":false}),
            ));
        }
        Err(ApiError::NotFound) => (),
        Err(error) => return Err(error),
    }
    let stored = project_staging::load(&mut tx, auth.identity_id, id, &input.address).await?;
    authorize(&mut tx, &auth, id, &stored.scope, true).await?;
    serial(&mut tx, id).await?;
    let _permit = state.workloads.enter(auth.identity_id, Some(id))?;
    let device =
        devices::current_key(&mut tx, auth.identity_id, &stored.signed.commit.author_key).await?;
    let mut dependencies = Vec::new();
    let mut released = false;
    for dependency in stored.signed.commit.dependencies() {
        match load(&mut tx, id, &dependency).await {
            Ok(parent) => dependencies.push(parent),
            // A parent a horizon released is published history (design 5.5).
            Err(ApiError::NotFound)
                if stored.signed.commit.parents.contains(&dependency)
                    && crate::project_horizons::skeleton_entry(&mut tx, id, &dependency)
                        .await?
                        .is_some() =>
            {
                released = true;
            }
            Err(error) => return Err(error),
        }
    }
    // Version 4 records are checked against parent content; a released parent has none.
    if !released {
        Box::pin(check_v4(&mut tx, id, &stored.signed.commit, &dependencies)).await?;
    } else if stored.signed.commit.version == 4 {
        return Err(bad(
            "A version 4 commit cannot be checked against a parent a history horizon released",
        ));
    }
    let kind = crate::e2ee::check_commit(&mut tx, id, &stored.signed.commit).await?;
    // Traverse verified typed roots, never promote an account's upload inventory.
    let mut objects = PrivateStore {
        db: &mut tx,
        actor: auth.identity_id,
        project: id,
        budget: READ_LIMIT,
        prefetched: BTreeMap::new(),
        seen: BTreeSet::new(),
    };
    let mut reachable = Vec::new();
    for file in stored.signed.commit.files.values() {
        match kind {
            crate::e2ee::CommitKind::ZkDeltaV5 {
                epoch,
                allow_compression,
            } => {
                let raw = objects
                    .get(file.document, &file.state)
                    .await
                    .map_err(content_error)?;
                let header = engine_core::e2ee::seal::validate(&file.state, &raw)
                    .map_err(|_| bad("Invalid encrypted change object"))?;
                if header.kind != engine_core::e2ee::seal::Kind::Delta || header.epoch > epoch {
                    return Err(bad("Encrypted change object does not match this commit"));
                }
                if !allow_compression && header.is_deflated() {
                    return Err(ApiError::Coded {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        code: "compression_disabled",
                        reason: "Compression is turned off for this private project.".into(),
                        details: json!({"allow_compression": false}),
                    });
                }
            }
            crate::e2ee::CommitKind::SealedV4 => {
                engine_core::e2ee::state::traverse(
                    &mut objects,
                    file.document,
                    &file.state,
                    1_000_000,
                )
                .await
                .map_err(content_error)?;
            }
            crate::e2ee::CommitKind::Plaintext => {
                typed::read_state(
                    &mut objects,
                    file.document,
                    &file.state,
                    READ_LIMIT,
                    Default::default(),
                )
                .await
                .map_err(content_error)?;
            }
        }
        reachable.extend(
            std::mem::take(&mut objects.seen)
                .into_iter()
                .map(|(doc, key)| (doc, file.state.clone(), key)),
        );
    }
    let parents: Vec<_> = stored
        .signed
        .commit
        .parents
        .iter()
        .map(Address::as_str)
        .collect();
    let body = serde_json::to_vec(&stored.signed).map_err(|e| ApiError::Internal(e.to_string()))?;
    sqlx::query("insert into project_published_commit(project_id,address,parents,body,scope,height,device_id,publisher) values($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(id).bind(input.address.as_str()).bind(parents).bind(body).bind(stored.scope).bind(stored.height).bind(device).bind(auth.identity_id).execute(&mut *tx).await?;
    // Bounded batches avoid a SQL statement/round trip for every reachable object.
    for batch in reachable.chunks(256) {
        let docs: Vec<_> = batch.iter().map(|(doc, _, _)| *doc).collect();
        let keys: Vec<_> = batch.iter().map(|(_, _, key)| key.as_str()).collect();
        let roots: Vec<_> = batch.iter().map(|(_, root, _)| root.as_str()).collect();
        sqlx::query("insert into project_published_object(project_id,state_root,document_id,address) select $1,u.r,u.d,u.a from unnest($2::text[],$3::uuid[],$4::text[]) as u(r,d,a) on conflict do nothing")
            .bind(id).bind(roots).bind(docs).bind(keys).execute(&mut *tx).await?;
    }
    audit(
        &mut tx,
        auth.identity_id,
        "project.commit_published",
        id,
        json!({"address":input.address}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"address":input.address,"visibility":"project","branch_changed":false}),
    ))
}
#[utoipa::path(operation_id="project_history_commit",get,path="/projects/{id}/history/commits/{address}",tag="project history",params(("id"=Uuid,Path),("address"=String,Path)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="Published signed envelope; entire transitive file scope requires current access",body=Value)))]
async fn commit(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path((id, address)): Path<(Uuid, Address)>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    // A released commit is unreadable from its horizon on, quarantine included.
    if let Some(entry) = crate::project_horizons::skeleton_entry(&mut tx, id, &address).await? {
        authorize(&mut tx, &auth, id, &[], false).await?;
        return Err(crate::project_horizons::pruned(&address, entry));
    }
    let stored = load(&mut tx, id, &address).await?;
    authorize(&mut tx, &auth, id, &stored.scope, false).await?;
    tx.commit().await?;
    Ok(Json(json!(stored.signed)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageQuery {
    pub document: Uuid,
    pub head: Address,
}

/// Published commits and states as the input of a lineage walk; every commit read is
/// authorized against the caller's scope, as the log does.
struct PublishedHistory<'a, 'b> {
    tx: &'a mut sqlx::Transaction<'b, sqlx::Postgres>,
    auth: &'a AuthContext,
    project: Uuid,
}

impl relocation::History for PublishedHistory<'_, '_> {
    async fn commit(&mut self, address: &Address) -> Result<Commit, RepoError> {
        let row: Option<(Vec<u8>, Vec<Uuid>)> = sqlx::query_as(
            "select body, scope from project_published_commit where project_id=$1 and address=$2",
        )
        .bind(self.project)
        .bind(address.as_str())
        .fetch_optional(&mut **self.tx)
        .await
        .map_err(|_| RepoError::Invalid("database read error"))?;
        let (body, scope) = row.ok_or_else(|| RepoError::Missing(address.clone()))?;
        authorize(self.tx, self.auth, self.project, &scope, false)
            .await
            .map_err(|_| RepoError::Invalid("unauthorized commit scope"))?;
        let signed: SignedCommit = serde_json::from_slice(&body)
            .map_err(|_| RepoError::Invalid("stored commit encoding"))?;
        Ok(signed.commit)
    }

    async fn state(
        &mut self,
        document: DocumentId,
        at: &Address,
    ) -> Result<engine_core::materializer::DocumentState, RepoError> {
        let mut store = PublishedStore {
            db: self.tx,
            project: self.project,
            state_root: at.clone(),
            budget: READ_LIMIT,
            prefetched: BTreeMap::new(),
        };
        Ok(typed::read_state(&mut store, document, at, READ_LIMIT, Default::default()).await?)
    }
}

#[utoipa::path(
    get,
    operation_id = "project_node_lineage",
    path = "/projects/{id}/nodes/{node}/lineage",
    tag = "project history",
    params(
        ("id" = Uuid, Path, description = "Project"),
        ("node" = String, Path, description = "Node id in `document` at `head`"),
        ("document" = Uuid, Query, description = "The document holding the node at `head`"),
        ("head" = String, Query, description = "Published commit address to walk back from by first parents")
    ),
    security(
        ("paseto" = []),
        ("device_session" = ["history:read"])
    ),
    responses(
        (status = 200, description = "Relocation steps, newest first: each names the commit, the record and the document and node the node came from. Derived ids are recomputed from the parent states (decision 044)", body = Value),
        (status = 400, description = "Bad request or a limit reached"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Membership or commit scope access denied"),
        (status = 404, description = "Project or commit not found")
    )
)]
async fn lineage(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path((id, node)): Path<(Uuid, String)>,
    Query(query): Query<LineageQuery>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    let steps = {
        let mut history = PublishedHistory {
            tx: &mut tx,
            auth: &auth,
            project: id,
        };
        relocation::lineage(
            &mut history,
            &query.head,
            DocumentId(query.document),
            &engine_shared::NodeId(node),
        )
        .await
    };
    let steps = match steps {
        Ok(steps) => steps,
        Err(RepoError::Invalid("unauthorized commit scope")) => return Err(ApiError::Forbidden),
        Err(RepoError::Missing(_)) => return Err(ApiError::NotFound),
        Err(RepoError::Limit(msg) | RepoError::Invalid(msg)) => return Err(bad(msg)),
        Err(other) => return Err(chain_error(other)),
    };
    tx.commit().await?;
    Ok(Json(json!({ "steps": steps })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogQuery {
    pub head: Option<Address>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct CommitLogEntryView {
    pub address: String,
    pub parents: Vec<String>,
    pub author_key: String,
    pub authored_at_ms: i64,
    pub message: Value,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ProjectHistoryLogView {
    pub project: Uuid,
    pub head: String,
    pub entries: Vec<CommitLogEntryView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub more: bool,
}

#[utoipa::path(
    operation_id = "project_history_log",
    get,
    path = "/projects/{id}/history/log",
    tag = "project history",
    params(
        ("id" = Uuid, Path, description = "Project ID"),
        ("head" = Option<String>, Query, description = "Explicit starting commit address"),
        ("limit" = Option<usize>, Query, description = "Page limit (1..=50, default 20)"),
        ("cursor" = Option<String>, Query, description = "Opaque authenticated continuation cursor")
    ),
    security(
        ("paseto" = []),
        ("device_session" = ["history:read"])
    ),
    responses(
        (status = 200, description = "Authorized paged first-parent commit log", body = ProjectHistoryLogView),
        (status = 400, description = "Bad request, missing head, or invalid/tampered cursor"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Membership or commit scope access denied"),
        (status = 404, description = "Project or starting commit not found")
    )
)]
async fn log(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(query): Query<LogQuery>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;

    let (start_address, requested_head, effective_limit) = if let Some(cursor_str) = &query.cursor {
        let claims = verify_history_cursor(&state.auth.paseto_key, cursor_str)
            .map_err(|_| bad("invalid, tampered or expired continuation cursor"))?;
        if claims.project != id {
            return Err(bad("cursor project mismatch"));
        }
        if claims.principal != auth.identity_id {
            return Err(ApiError::Forbidden);
        }
        if let Some(ref q_head) = query.head {
            if q_head != &claims.head {
                return Err(bad("cursor head mismatch"));
            }
        }
        if claims.next_address == claims.head {
            return Err(bad("cursor loop detected"));
        }
        let limit = query.limit.unwrap_or(claims.limit);
        (claims.next_address, claims.head, limit)
    } else {
        let head = query
            .head
            .ok_or_else(|| bad("head parameter is required"))?;
        let limit = query.limit.unwrap_or(DEFAULT_LOG_PAGE_LIMIT);
        (head.clone(), head, limit)
    };

    struct PublishedCommitLoader<'a, 'b> {
        tx: &'a mut sqlx::Transaction<'b, sqlx::Postgres>,
        auth: &'a AuthContext,
        project: Uuid,
    }

    impl<'a, 'b> CommitLoader for PublishedCommitLoader<'a, 'b> {
        async fn load(
            &mut self,
            address: &Address,
        ) -> Result<LoadedEnvelope, engine_core::repository::Error> {
            let row: Option<(Vec<u8>, Vec<Uuid>, i64)> = sqlx::query_as(
                "select body, scope, height from project_published_commit where project_id=$1 and address=$2",
            )
            .bind(self.project)
            .bind(address.as_str())
            .fetch_optional(&mut **self.tx)
            .await
            .map_err(|_| engine_core::repository::Error::Invalid("database read error"))?;

            let (body, scope, _height) =
                row.ok_or_else(|| engine_core::repository::Error::Missing(address.clone()))?;

            authorize(self.tx, self.auth, self.project, &scope, false)
                .await
                .map_err(|_| {
                    engine_core::repository::Error::Invalid("unauthorized commit scope")
                })?;

            let signed: SignedCommit = serde_json::from_slice(&body)
                .map_err(|_| engine_core::repository::Error::Invalid("stored commit encoding"))?;

            Ok(LoadedEnvelope::new(signed, body.len()))
        }
    }

    let page = {
        let mut loader = PublishedCommitLoader {
            tx: &mut tx,
            auth: &auth,
            project: id,
        };
        first_parent_log(
            &mut loader,
            id,
            &start_address,
            FirstParentLogOptions {
                limit: Some(effective_limit),
            },
        )
        .await
    };

    let page = match page {
        Ok(p) => p,
        Err(engine_core::repository::Error::Invalid("unauthorized commit scope")) => {
            return Err(ApiError::Forbidden);
        }
        Err(engine_core::repository::Error::Missing(_)) => {
            return Err(ApiError::NotFound);
        }
        Err(engine_core::repository::Error::Limit(msg)) => {
            return Err(bad(msg));
        }
        Err(engine_core::repository::Error::Invalid(msg)) => {
            return Err(bad(msg));
        }
        Err(other) => return Err(chain_error(other)),
    };

    let next_cursor = match page.next_address {
        Some(next_addr) => Some(
            mint_history_cursor(
                &state.auth.paseto_key,
                &HistoryCursorClaims {
                    version: 1,
                    project: id,
                    principal: auth.identity_id,
                    head: requested_head.clone(),
                    next_address: next_addr,
                    limit: effective_limit,
                },
                HISTORY_CURSOR_TTL_SECONDS,
            )
            .map_err(|e| ApiError::Internal(e.to_string()))?,
        ),
        None => None,
    };

    tx.commit().await?;

    Ok(Json(json!({
        "project": id,
        "head": requested_head,
        "entries": page.entries,
        "next_cursor": next_cursor,
        "more": page.more,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompareQuery {
    from: Address,
    to: Address,
    limit: Option<usize>,
    cursor: Option<String>,
    #[serde(default)]
    include_unchanged: bool,
}

#[utoipa::path(
    operation_id = "project_history_compare",
    get,
    path = "/projects/{id}/history/compare",
    tag = "project history",
    params(
        ("id" = Uuid, Path, description = "Project ID"),
        ("from" = String, Query, description = "Starting commit address"),
        ("to" = String, Query, description = "Ending commit address"),
        ("limit" = Option<usize>, Query, description = "Maximum number of changed paths to return (1-100, default 50)"),
        ("cursor" = Option<String>, Query, description = "Opaque continuation cursor"),
        ("include_unchanged" = Option<bool>, Query, description = "Whether to include unchanged paths")
    ),
    security(("paseto" = []), ("device_session" = ["history:read"])),
    responses(
        (status = 200, description = "Bounded two-commit diff report", body = Value),
        (status = 400, description = "Invalid commit address, cursor or query parameters"),
        (status = 403, description = "Project membership or document scope permission denied"),
        (status = 404, description = "One or both commits not published in this project")
    )
)]
async fn compare(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(query): Query<CompareQuery>,
) -> Result<Json<Value>, ApiError> {
    if let Some(limit) = query.limit {
        if !(1..=engine_core::repository::compare::MAX_DIFF_LIMIT).contains(&limit) {
            return Err(bad("Page size must be 1 to 100"));
        }
    }

    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;

    let from_stored = load(&mut tx, id, &query.from).await?;
    let to_stored = load(&mut tx, id, &query.to).await?;

    let mut combined_scope: BTreeSet<Uuid> = from_stored.scope.into_iter().collect();
    combined_scope.extend(to_stored.scope);
    let union_scope: Vec<Uuid> = combined_scope.into_iter().collect();

    authorize(&mut tx, &auth, id, &union_scope, false).await?;

    tx.commit().await?;

    let report = engine_core::repository::compare::compare_manifests(
        &from_stored.signed,
        &to_stored.signed,
        engine_core::repository::compare::DiffOptions {
            limit: query.limit,
            cursor: query.cursor.as_deref(),
            include_unchanged: query.include_unchanged,
        },
    )
    .map_err(history_error)?;

    Ok(Json(json!(report)))
}

/// 400 with a code: a merge's recorded automatic resolutions are refused.
fn refused(code: &'static str, reason: &str) -> ApiError {
    ApiError::Coded {
        status: axum::http::StatusCode::BAD_REQUEST,
        code,
        reason: reason.into(),
        details: json!({}),
    }
}

/// Published history as the inputs of a merge's recorded resolutions (decision 042).
struct PublishedInputs<'a> {
    db: &'a mut PgConnection,
    project: Uuid,
}

impl PublishedInputs<'_> {
    /// Every ancestor of `head` with its parents, through released commits' skeleton.
    async fn ancestors(
        &mut self,
        head: &Address,
    ) -> Result<BTreeMap<String, Vec<String>>, RepoError> {
        // shortcut: the whole ancestry is loaded (bounded by the height limit of 100,000);
        // walk generations from both sides at once if publication of v4 merges gets slow.
        let rows: Vec<(String, Vec<String>)> = sqlx::query_as(
            "with recursive a(address) as (select $2::text union select unnest(coalesce(c.parents,s.parents)) from a
               left join project_published_commit c on c.project_id=$1 and c.address=a.address
               left join project_history_skeleton s on s.project_id=$1 and s.address=a.address)
             select a.address,coalesce(c.parents,s.parents,'{}') from a
               left join project_published_commit c on c.project_id=$1 and c.address=a.address
               left join project_history_skeleton s on s.project_id=$1 and s.address=a.address",
        )
        .bind(self.project)
        .bind(head.as_str())
        .fetch_all(&mut *self.db)
        .await?;
        Ok(rows.into_iter().collect())
    }
}

impl ResolutionInputs for PublishedInputs<'_> {
    async fn state(
        &mut self,
        document: DocumentId,
        at: &Address,
    ) -> Result<engine_core::materializer::DocumentState, RepoError> {
        let mut store = PublishedStore {
            db: &mut *self.db,
            project: self.project,
            state_root: at.clone(),
            budget: READ_LIMIT,
            prefetched: BTreeMap::new(),
        };
        Ok(typed::read_state(&mut store, document, at, READ_LIMIT, Default::default()).await?)
    }

    async fn merge_bases(
        &mut self,
        left: &Address,
        right: &Address,
    ) -> Result<Vec<Address>, RepoError> {
        let l = self.ancestors(left).await?;
        let r = self.ancestors(right).await?;
        let common: BTreeSet<&String> = l.keys().filter(|a| r.contains_key(*a)).collect();
        // A common ancestor of another common ancestor is not a best one.
        let mut below: BTreeSet<&String> = BTreeSet::new();
        let mut queue: Vec<&String> = common.iter().flat_map(|a| l[*a].iter()).collect();
        while let Some(next) = queue.pop() {
            if below.insert(next) {
                queue.extend(l.get(next).into_iter().flatten());
            }
        }
        common
            .into_iter()
            .filter(|a| !below.contains(a))
            .map(|a| Address::try_from(a.clone()).map_err(RepoError::from))
            .collect()
    }

    async fn relocations_since(
        &mut self,
        base: &Address,
        side: &Address,
    ) -> Result<Vec<relocation::Relocation>, RepoError> {
        let known = self.ancestors(base).await?;
        let new: Vec<String> = self
            .ancestors(side)
            .await?
            .into_iter()
            .filter(|(a, p)| p.len() == 1 && !known.contains_key(a))
            .map(|(a, _)| a)
            .collect();
        let bodies: Vec<Vec<u8>> = sqlx::query_scalar(
            "select body from project_published_commit where project_id=$1 and address=any($2)",
        )
        .bind(self.project)
        .bind(&new)
        .fetch_all(&mut *self.db)
        .await?;
        let mut out = Vec::new();
        for body in bodies {
            let signed: SignedCommit = serde_json::from_slice(&body)?;
            out.extend(signed.commit.relocations);
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }
}

/// Commit format v4 at publication (decision 033). A relocation commit is
/// re-applied to its published parent's states and must give exactly its own files
/// and records (a forged lineage claim is refused); a v4 merge's records must name
/// its parents' states. Writing to every destination is the scope check
/// `authorize` already made (R8: the destinations and a join's source are in it).
///
/// Decision 042: the service also re-runs every recorded resolution (same-file v3
/// records and v4 project records) from the published inputs under the embedded
/// policy, so a forged or altered automatic resolution is refused here and not only
/// by `verify-merge`, and a v4 merge whose embedded policy is below the project's
/// effective floor (its organisation floor and its stored policy's floors) is refused.
async fn check_v4(
    db: &mut PgConnection,
    project_id: Uuid,
    commit: &Commit,
    parents: &[Stored],
) -> Result<(), ApiError> {
    if !commit.same_file_resolutions.is_empty() {
        Box::pin(xdoc::verify_same_file_records(
            commit,
            &mut PublishedInputs {
                db: &mut *db,
                project: project_id,
            },
        ))
        .await
        .map_err(|_| {
            refused(
                "resolution_not_reproduced",
                "A recorded same-file resolution does not reproduce from its inputs",
            )
        })?;
    }
    // A v4 commit without decision 033's records is a sealed commit (decision 035 section 4;
    // `Commit::validate` allows no other shape): nothing here to check against its parents.
    let records = !commit.project_resolutions.is_empty()
        || !commit.relocations.is_empty()
        || commit.merge_policy.is_some();
    if commit.version != 4 || !records {
        return Ok(());
    }
    match parents {
        [parent] => {
            let specs: Vec<_> = commit
                .relocations
                .iter()
                .map(relocation::Relocation::spec)
                .collect();
            let mut states = BTreeMap::new();
            for file in relocation::involved(&parent.signed.commit.files, &specs) {
                let mut store = PublishedStore {
                    db: &mut *db,
                    project: project_id,
                    state_root: file.state.clone(),
                    budget: READ_LIMIT,
                    prefetched: BTreeMap::new(),
                };
                let state = typed::read_state(
                    &mut store,
                    file.document,
                    &file.state,
                    READ_LIMIT,
                    Default::default(),
                )
                .await
                .map_err(content_error)?;
                states.insert(file.document.0, state);
            }
            relocation::verify_commit(&parent.signed.commit, commit, states)
                .await
                .map_err(|_| bad("Relocation records do not match the states they claim"))
        }
        [left, right] => {
            project::check_parents(commit, &left.signed.commit, &right.signed.commit)
                .map_err(|_| bad("Project resolution records do not match the merge parents"))?;
            if let Some(embedded) = &commit.merge_policy {
                let policy = embedded
                    .load()
                    .map_err(|_| bad("The embedded merge policy does not load"))?;
                let floor = crate::merge_policies::effective_floor(db, project_id).await?;
                policy.check_floor(&floor).map_err(|e| {
                    refused(
                        "below_floor",
                        &format!(
                            "The merge policy is below this project's floor: {}",
                            e.message
                        ),
                    )
                })?;
            }
            Box::pin(xdoc::verify_records(
                commit,
                &mut PublishedInputs {
                    db,
                    project: project_id,
                },
            ))
            .await
            .map(drop)
            .map_err(|_| {
                refused(
                    "resolution_not_reproduced",
                    "A recorded automatic resolution does not reproduce under its policy; the merge is refused",
                )
            })
        }
        _ => Err(bad("Invalid signed project history or recovery")),
    }
}

struct PublishedStore<'a> {
    db: &'a mut PgConnection,
    project: Uuid,
    state_root: Address,
    budget: shared_checkpoint::Limits,
    prefetched: BTreeMap<(Uuid, Address), Vec<u8>>,
}

impl ObjectStore for PublishedStore<'_> {
    async fn prefetch(
        &mut self,
        document: DocumentId,
        addresses: &[Address],
    ) -> Result<(), shared_checkpoint::Error> {
        self.prefetched.clear();
        if addresses.len() > shared_checkpoint::READ_BATCH_OBJECTS {
            return Err(shared_checkpoint::Error::Limit("read batch objects"));
        }
        if addresses.is_empty() {
            return Ok(());
        }
        let keys: Vec<_> = addresses.iter().map(Address::as_str).collect();
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "select o.address,o.bytes from project_published_object p join checkpoint_object o using(document_id,address) where p.project_id=$1 and p.state_root=$2 and p.document_id=$3 and p.address=any($4)"
        )
        .bind(self.project)
        .bind(self.state_root.as_str())
        .bind(document.0)
        .bind(&keys)
        .fetch_all(&mut *self.db)
        .await?;
        for (address, bytes) in rows {
            let bytes = engine_core::at_rest::store::open_object(
                &mut *self.db,
                document.0,
                &address,
                bytes,
            )
            .await?;
            self.prefetched
                .insert((document.0, Address::try_from(address)?), bytes);
        }
        Ok(())
    }

    async fn put(
        &mut self,
        _: DocumentId,
        _: &Address,
        _: &[u8],
    ) -> Result<bool, shared_checkpoint::Error> {
        Err(shared_checkpoint::Error::Invalid(
            "read-only published store",
        ))
    }

    async fn get(
        &mut self,
        document: DocumentId,
        address: &Address,
    ) -> Result<Vec<u8>, shared_checkpoint::Error> {
        if self.budget.max_objects == 0 {
            return Err(shared_checkpoint::Error::Limit("objects"));
        }
        let bytes = if let Some(bytes) = self.prefetched.get(&(document.0, address.clone())) {
            bytes.clone()
        } else {
            let stored = sqlx::query_scalar::<_, Vec<u8>>(
                "select o.bytes from project_published_object p join checkpoint_object o using(document_id,address) where p.project_id=$1 and p.state_root=$2 and p.document_id=$3 and p.address=$4"
            )
            .bind(self.project)
            .bind(self.state_root.as_str())
            .bind(document.0)
            .bind(address.as_str())
            .fetch_optional(&mut *self.db)
            .await?
            .ok_or_else(|| shared_checkpoint::Error::Missing(address.as_str().into()))?;
            engine_core::at_rest::store::open_object(
                &mut *self.db,
                document.0,
                address.as_str(),
                stored,
            )
            .await?
        };
        self.budget.max_objects = self
            .budget
            .max_objects
            .checked_sub(1)
            .ok_or(shared_checkpoint::Error::Limit("objects"))?;
        self.budget.max_bytes = self
            .budget
            .max_bytes
            .checked_sub(bytes.len())
            .ok_or(shared_checkpoint::Error::Limit("bytes"))?;
        shared_checkpoint::validate_stored(address, &bytes)?;
        Ok(bytes)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompareFileQuery {
    from: Address,
    to: Address,
    path: String,
    limit: Option<usize>,
    cursor: Option<String>,
    #[serde(default)]
    include_unchanged: bool,
}

#[utoipa::path(
    operation_id = "project_history_compare_file",
    get,
    path = "/projects/{id}/history/compare/file",
    tag = "project history",
    params(
        ("id" = Uuid, Path, description = "Project ID"),
        ("from" = String, Query, description = "Starting commit address"),
        ("to" = String, Query, description = "Ending commit address"),
        ("path" = String, Query, description = "Exact file path within project"),
        ("limit" = Option<usize>, Query, description = "Maximum number of changed nodes to return (1-100, default 50)"),
        ("cursor" = Option<String>, Query, description = "Opaque continuation cursor"),
        ("include_unchanged" = Option<bool>, Query, description = "Whether to include unchanged nodes")
    ),
    security(("paseto" = []), ("device_session" = ["history:read"])),
    responses(
        (status = 200, description = "Bounded file and node comparison report", body = Value),
        (status = 400, description = "Invalid commit address, path, cursor or query parameters"),
        (status = 403, description = "Project membership or document scope permission denied"),
        (status = 404, description = "One or both commits not published, or file not found in either commit")
    )
)]
async fn compare_file(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(query): Query<CompareFileQuery>,
) -> Result<Json<Value>, ApiError> {
    if !engine_core::repository::valid_path(&query.path) {
        return Err(bad("Invalid file path"));
    }
    if let Some(limit) = query.limit {
        if !(1..=MAX_NODE_DIFF_LIMIT).contains(&limit) {
            return Err(bad("Page size must be 1 to 100"));
        }
    }

    let _permit = state.workloads.enter(auth.identity_id, Some(id))?;

    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;

    let from_stored = load(&mut tx, id, &query.from).await?;
    let to_stored = load(&mut tx, id, &query.to).await?;

    let mut combined_scope: BTreeSet<Uuid> = from_stored.scope.into_iter().collect();
    combined_scope.extend(to_stored.scope);
    let union_scope: Vec<Uuid> = combined_scope.into_iter().collect();

    authorize(&mut tx, &auth, id, &union_scope, false).await?;

    let from_file = from_stored.signed.commit.files.get(&query.path).cloned();
    let to_file = to_stored.signed.commit.files.get(&query.path).cloned();

    if from_file.is_none() && to_file.is_none() {
        return Err(ApiError::NotFound);
    }

    if from_file.is_none() {
        if query.cursor.is_some() {
            return Err(bad("Cursor cannot be used for added file"));
        }
        tx.commit().await?;
        let report = FileCompareReport {
            project: id,
            from: query.from,
            to: query.to,
            path: query.path,
            kind: DiffKind::Added,
            from_file: None,
            to_file,
            document_replaced: false,
            node_diff: None,
            next_cursor: None,
            more: false,
        };
        return Ok(Json(json!(report)));
    }

    if to_file.is_none() {
        if query.cursor.is_some() {
            return Err(bad("Cursor cannot be used for removed file"));
        }
        tx.commit().await?;
        let report = FileCompareReport {
            project: id,
            from: query.from,
            to: query.to,
            path: query.path,
            kind: DiffKind::Removed,
            from_file,
            to_file: None,
            document_replaced: false,
            node_diff: None,
            next_cursor: None,
            more: false,
        };
        return Ok(Json(json!(report)));
    }

    // Both are present: the branches above returned when either was absent.
    let (Some(from_entry), Some(to_entry)) = (from_file, to_file) else {
        return Err(ApiError::Internal(
            "file comparison lost a checked file".into(),
        ));
    };

    if from_entry.document != to_entry.document {
        if query.cursor.is_some() {
            return Err(bad("Cursor cannot be used for replaced document"));
        }
        tx.commit().await?;
        let report = FileCompareReport {
            project: id,
            from: query.from,
            to: query.to,
            path: query.path,
            kind: DiffKind::Modified,
            from_file: Some(from_entry),
            to_file: Some(to_entry),
            document_replaced: true,
            node_diff: None,
            next_cursor: None,
            more: false,
        };
        return Ok(Json(json!(report)));
    }

    let doc_id = from_entry.document;
    crate::e2ee::refuse_sealed(&mut tx, doc_id.0, "server_diff").await?;
    let from_root = from_entry.state.clone();
    let to_root = to_entry.state.clone();

    let mut from_store = PublishedStore {
        db: &mut tx,
        project: id,
        state_root: from_root.clone(),
        budget: READ_LIMIT,
        prefetched: BTreeMap::new(),
    };
    let from_state = typed::read_state(
        &mut from_store,
        doc_id,
        &from_root,
        READ_LIMIT,
        Default::default(),
    )
    .await
    .map_err(content_error)?;

    let mut to_store = PublishedStore {
        db: &mut tx,
        project: id,
        state_root: to_root.clone(),
        budget: READ_LIMIT,
        prefetched: BTreeMap::new(),
    };
    let to_state = typed::read_state(
        &mut to_store,
        doc_id,
        &to_root,
        READ_LIMIT,
        Default::default(),
    )
    .await
    .map_err(content_error)?;

    tx.commit().await?;

    let node_diff = compare::compare_nodes(
        doc_id,
        &from_root,
        &to_root,
        &from_state,
        &to_state,
        compare::NodeDiffOptions {
            limit: query.limit,
            cursor: query.cursor.as_deref(),
            include_unchanged: query.include_unchanged,
        },
    )
    .map_err(history_error)?;

    let kind = if from_root == to_root && node_diff.whole_state_identical {
        DiffKind::Unchanged
    } else {
        DiffKind::Modified
    };

    let next_cursor = node_diff.next_cursor.clone();
    let more = node_diff.more;

    let report = FileCompareReport {
        project: id,
        from: query.from,
        to: query.to,
        path: query.path,
        kind,
        from_file: Some(from_entry),
        to_file: Some(to_entry),
        document_replaced: false,
        next_cursor,
        more,
        node_diff: Some(node_diff),
    };

    Ok(Json(json!(report)))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<Address>,
    limit: Option<i64>,
}
fn page_limit(limit: Option<i64>) -> Result<i64, ApiError> {
    let limit = limit.unwrap_or(64);
    if !(1..=256).contains(&limit) {
        return Err(bad("Page size must be 1 to 256"));
    }
    Ok(limit)
}
#[utoipa::path(operation_id="project_history_inventory",get,path="/projects/{id}/history/commits/{address}/objects/{document}",tag="project history",params(("id"=Uuid,Path),("address"=String,Path),("document"=Uuid,Path),("after"=Option<String>,Query),("limit"=Option<i64>,Query)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="Reachable object keys in this published file state only; maximum 256",body=Value)))]
async fn inventory(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path((id, address, document)): Path<(Uuid, Address, Uuid)>,
    Query(page): Query<Page>,
) -> Result<Json<Value>, ApiError> {
    let limit = page_limit(page.limit)?;
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    let stored = load(&mut tx, id, &address).await?;
    authorize(&mut tx, &auth, id, &stored.scope, false).await?;
    let root = stored
        .signed
        .commit
        .files
        .values()
        .find(|f| f.document.0 == document)
        .ok_or(ApiError::NotFound)?
        .state
        .as_str();
    let keys: Vec<String> = sqlx::query_scalar("select address from project_published_object where project_id=$1 and state_root=$2 and document_id=$3 and address>$4 order by address limit $5")
        .bind(id).bind(root).bind(document).bind(page.after.as_ref().map_or("",Address::as_str)).bind(limit).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"addresses":keys,"next":keys.last(),"visibility":"project"}),
    ))
}
#[utoipa::path(operation_id="project_history_object",get,path="/projects/{id}/history/commits/{address}/objects/{document}/{object}",tag="project history",params(("id"=Uuid,Path),("address"=String,Path),("document"=Uuid,Path),("object"=String,Path)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="Hash-verified base64 object reachable from this published file state",body=Value),(status=404,description="Not reachable from this publication")))]
async fn object(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path((id, address, document, object)): Path<(Uuid, Address, Uuid, Address)>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    let stored = load(&mut tx, id, &address).await?;
    authorize(&mut tx, &auth, id, &stored.scope, false).await?;
    let root = stored
        .signed
        .commit
        .files
        .values()
        .find(|f| f.document.0 == document)
        .ok_or(ApiError::NotFound)?
        .state
        .as_str();
    let bytes: Vec<u8> = sqlx::query_scalar("select o.bytes from project_published_object p join checkpoint_object o using(document_id,address) where p.project_id=$1 and p.state_root=$2 and p.document_id=$3 and p.address=$4")
        .bind(id).bind(root).bind(document).bind(object.as_str()).fetch_optional(&mut *tx).await?.ok_or(ApiError::NotFound)?;
    let bytes = engine_core::at_rest::store::open_object(&mut tx, document, object.as_str(), bytes)
        .await
        .map_err(content_error)?;
    shared_checkpoint::validate_stored(&object, &bytes).map_err(content_error)?;
    tx.commit().await?;
    Ok(Json(
        json!({"address":object,"bytes":STANDARD.encode(bytes)}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acknowledge {
    document: Uuid,
    addresses: Vec<Address>,
}
#[utoipa::path(operation_id="project_history_acknowledge",post,path="/projects/{id}/history/commits/{address}/acknowledge",tag="project history",params(("id"=Uuid,Path),("address"=String,Path)),request_body=Value,security(("paseto"=[]),("device_session"=["history:write"])),responses((status=200,description="Privately acknowledge up to 256 objects reachable from an authorized published file state, without uploading their bytes again",body=Value),(status=404,description="An object is not reachable from this publication; nothing acknowledged"),(status=507,description="Private staging quota reached; nothing acknowledged")))]
async fn acknowledge(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryWrite>,
    Path((id, address)): Path<(Uuid, Address)>,
    Json(input): Json<Acknowledge>,
) -> Result<Json<Value>, ApiError> {
    if input.addresses.is_empty() || input.addresses.len() > 256 {
        return Err(bad("Acknowledge 1 to 256 published objects"));
    }
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    let published = load(&mut tx, id, &address).await?;
    authorize(&mut tx, &auth, id, &published.scope, false).await?;
    authorize(&mut tx, &auth, id, &[input.document], true).await?;
    let root = published
        .signed
        .commit
        .files
        .values()
        .find(|f| f.document.0 == input.document)
        .ok_or(ApiError::NotFound)?
        .state
        .as_str();
    let keys: BTreeSet<_> = input.addresses.iter().map(Address::as_str).collect();
    let keys: Vec<_> = keys.into_iter().collect();
    // Immutable publication already verified these bytes. Only reached objects
    // qualify; staging and downloads still verify every content address on read.
    let rows:Vec<(String,i64)>=sqlx::query_as("select p.address,octet_length(o.bytes)::bigint from project_published_object p join checkpoint_object o using(document_id,address) where p.project_id=$1 and p.state_root=$2 and p.document_id=$3 and p.address=any($4)")
        .bind(id).bind(root).bind(input.document).bind(&keys).fetch_all(&mut *tx).await?;
    if rows.len() != keys.len() {
        return Err(ApiError::NotFound);
    }
    let addresses: Vec<_> = rows.iter().map(|r| r.0.as_str()).collect();
    let sizes: Vec<_> = rows.iter().map(|r| r.1).collect();
    sqlx::query("insert into project_staged_object(identity_id,project_id,document_id,address,charged_bytes) select $1,$2,$3,u.a,u.b from unnest($4::text[],$5::bigint[]) as u(a,b) on conflict do nothing")
        .bind(auth.identity_id).bind(id).bind(input.document).bind(addresses).bind(sizes).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"accepted":keys.len(),"published":false})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    branch: String,
    candidate: Address,
    expected: Option<Head>,
}
impl Target {
    fn validate(&self) -> Result<(), ApiError> {
        if !valid_branch(&self.branch)
            || self
                .expected
                .as_ref()
                .is_some_and(|h| h.generation < 1 || h.generation == i64::MAX)
        {
            return Err(bad("Invalid branch or expected head"));
        }
        Ok(())
    }
    fn generation(&self) -> i64 {
        self.expected.as_ref().map_or(0, |h| h.generation)
    }
    fn previous(&self) -> Option<&str> {
        self.expected.as_ref().map(|h| h.commit.as_str())
    }
}
async fn latest_receipt(
    db: &mut PgConnection,
    project: Uuid,
    branch: &str,
) -> Result<Option<SignedReceipt>, ApiError> {
    let row: Option<(String,i64,Vec<u8>,String)> = sqlx::query_as("select commit_address,generation,receipt,receipt_address from project_ref_event where project_id=$1 and branch=$2 order by generation desc limit 1")
        .bind(project).bind(branch).fetch_optional(&mut *db).await?;
    let Some(row) = row else { return Ok(None) };
    let authority = authority_keys(db).await?;
    Ok(Some(verify_receipt(project, branch, row, &authority)?))
}
fn verify_receipt(
    project: Uuid,
    branch: &str,
    row: (String, i64, Vec<u8>, String),
    authority: &Authority,
) -> Result<SignedReceipt, ApiError> {
    let signed: SignedReceipt =
        serde_json::from_slice(&row.2).map_err(|e| ApiError::Internal(e.to_string()))?;
    let address = signed
        .verify()
        .map_err(|_| ApiError::Internal("Invalid stored ref receipt".into()))?;
    if address.as_str() != row.3
        || signed.receipt.scope.project != project
        || signed.receipt.scope.branch != branch
        || signed.receipt.scope.authority != authority.id
        || !authority.keys.contains_key(&signed.receipt.issuer_key)
        || signed.receipt.head.generation != row.1
        || signed.receipt.head.commit.as_str() != row.0
    {
        return Err(ApiError::Internal(
            "Ref receipt differs from its authority or stored head".into(),
        ));
    }
    Ok(signed)
}
async fn head(
    db: &mut PgConnection,
    project: Uuid,
    branch: &str,
) -> Result<Option<Head>, ApiError> {
    Ok(latest_receipt(db, project, branch)
        .await?
        .map(|r| r.receipt.head))
}
fn stale() -> ApiError {
    ApiError::Conflict {
        reason: "Branch changed; fetch and compare before retrying".into(),
    }
}
async fn role(db: &mut PgConnection, project: Uuid, actor: Uuid) -> Result<MemberRole, ApiError> {
    let stored: Option<String> = sqlx::query_scalar("select inherited_space_role($1,$2)")
        .bind(project)
        .bind(actor)
        .fetch_one(db)
        .await?;
    match stored.as_deref() {
        Some("owner") => Ok(MemberRole::Owner),
        Some("manager") => Ok(MemberRole::Manager),
        Some("editor") => Ok(MemberRole::Editor),
        Some("approver") => Ok(MemberRole::Reviewer),
        Some("reviewer") => Ok(MemberRole::Contributor),
        Some("viewer") => Ok(MemberRole::Viewer),
        _ => Err(ApiError::Forbidden),
    }
}
async fn rules(db: &mut PgConnection, project: Uuid, scope: &[Uuid]) -> Result<Policy, ApiError> {
    let (protect_team_version,required_approvals,merge_roles): (bool,i16,String) = sqlx::query_as("select protect_team_version,required_approvals,merge_roles from project_settings where space_id=$1")
        .bind(project).fetch_one(&mut *db).await?;
    let mut result = Policy {
        protect_team_version,
        required_approvals,
        merge_roles,
    };
    for doc in scope {
        result = result.with_floor(&access::policy(db, *doc).await?);
    }
    Ok(result)
}
// At most 10,000 unique parent edges/nodes, batched. Recovery source references
// are deliberately excluded: cherry-picking history does not merge its ancestry.
async fn fast_forward(
    db: &mut PgConnection,
    project: Uuid,
    before: &Address,
    after: &Address,
) -> Result<bool, ApiError> {
    let mut pending = BTreeSet::from([after.as_str().to_owned()]);
    let mut seen = BTreeSet::new();
    while !pending.is_empty() {
        if pending.contains(before.as_str()) {
            return Ok(true);
        }
        let batch: Vec<_> = pending.iter().take(256).cloned().collect();
        for key in &batch {
            pending.remove(key);
            seen.insert(key.clone());
        }
        if seen.len() > 10_000 {
            return Err(bad("Fast-forward check exceeds 10,000 commits"));
        }
        // Released commits keep their topology in the horizon skeleton.
        let parents: Vec<Vec<String>> = sqlx::query_scalar(
            "select parents from (select address,parents from project_published_commit where project_id=$1 and address=any($2)
             union select address,parents from project_history_skeleton where project_id=$1 and address=any($2)) x",
        )
        .bind(project)
        .bind(&batch)
        .fetch_all(&mut *db)
        .await?;
        if parents.len() != batch.len() {
            return Err(ApiError::Conflict {
                reason: "Branch ancestry is unavailable after erasure".into(),
            });
        }
        for p in parents.into_iter().flatten() {
            if !seen.contains(&p) {
                pending.insert(p);
            }
        }
    }
    Ok(false)
}
async fn is_reviewer(
    db: &mut PgConnection,
    project: Uuid,
    scope: &[Uuid],
    actor: Uuid,
) -> Result<bool, ApiError> {
    // SHARE freezes disable/erasure through the final ref write. NOWAIT avoids
    // a cycle with a reviewer holding their account lock while waiting to write
    // this project. The caller retries a busy response with no ref change.
    let active: Option<bool> = sqlx::query_scalar(
        "select disabled_at is null and erased_at is null from identity where id=$1 for share nowait",
    )
    .bind(actor)
    .fetch_optional(&mut *db)
    .await.map_err(|e| {
        if matches!(&e, sqlx::Error::Database(d) if d.code().as_deref()==Some("55P03")) {
            ApiError::Busy
        } else {
            e.into()
        }
    })?;
    if active != Some(true) || !matches!(role(db,project,actor).await, Ok(r) if r.can_approve()) {
        return Ok(false);
    }
    let count: i64 = sqlx::query_scalar("select count(*) from document where id=any($1) and document_member_role(id,$2) in ('reviewer','editor','manager','owner')")
        .bind(scope).bind(actor).fetch_one(db).await?;
    Ok(count == scope.len() as i64)
}
/// The resolution-set hash an approval of `commit` must bind, when its automatic
/// resolutions ask for review (node-conflict design 6.4).
fn review_binding(commit: &Commit) -> Option<String> {
    project::needs_review(commit).then(|| project::resolution_set_hash(commit))
}

async fn latest_reviews(
    db: &mut PgConnection,
    project: Uuid,
    target: &Target,
) -> Result<Vec<(Uuid, String, Option<String>, Option<String>, Option<String>)>, ApiError> {
    Ok(sqlx::query_as("select distinct on (reviewer) reviewer,decision,resolution_set,reviewer_key,signature from project_history_review where project_id=$1 and branch=$2 and candidate=$3 and expected_generation=$4 and expected_commit is not distinct from $5 order by reviewer,id desc limit 257")
        .bind(project).bind(&target.branch).bind(target.candidate.as_str()).bind(target.generation()).bind(target.previous()).fetch_all(db).await?)
}

/// Verify that `(reviewer_key, signature)` is a valid Ed25519 signature over the canonical
/// review envelope from a non-revoked human member key in `project_e2ee_log` (hard-rejecting
/// agent identities and agent device keys).
#[allow(clippy::too_many_arguments)]
async fn verify_human_review_signature(
    db: &mut PgConnection,
    project: Uuid,
    reviewer: Uuid,
    target: &Target,
    decision: &str,
    resolution_set: Option<String>,
    reviewer_key: &str,
    signature: &str,
) -> Result<(), ApiError> {
    // Hard-reject agent identities: approvals in private projects must come from a person.
    if crate::agent::identity::is_agent(db, reviewer).await? {
        return Err(ApiError::Forbidden);
    }
    // Verify the signing key belongs to this person, is not revoked, and is NOT an agent key.
    let human_key_ok: bool = sqlx::query_scalar(
        "select exists(select 1 from device_signing_key k \
         where k.identity_id=$1 and k.public_key=$2 \
           and not exists(select 1 from device_key_revocation r where r.key_id=k.id) \
           and not exists(select 1 from device_key_class c where c.key_id=k.id and c.class='agent'))",
    )
    .bind(reviewer)
    .bind(reviewer_key)
    .fetch_one(&mut *db)
    .await?;
    if !human_key_ok {
        return Err(ApiError::Forbidden);
    }
    // Check the key is an active, non-revoked member key in the project's signed membership log.
    let log = crate::e2ee::replay(db, project).await?;
    match log.signer(reviewer_key) {
        Some((who, role)) if who == reviewer && role != "viewer" => {}
        _ => return Err(ApiError::Forbidden),
    }
    let envelope = engine_core::e2ee::review::ReviewEnvelope {
        version: engine_core::e2ee::review::REVIEW_VERSION,
        project,
        branch: target.branch.clone(),
        candidate: target.candidate.clone(),
        expected_generation: target.generation(),
        expected_commit: target.expected.as_ref().map(|h| h.commit.clone()),
        decision: decision.to_owned(),
        resolution_set,
        reviewer_key: reviewer_key.to_owned(),
    };
    let signed = engine_core::e2ee::review::SignedReview {
        review: envelope,
        signature: signature.to_owned(),
    };
    signed
        .verify()
        .map_err(|_| bad("This approval signature could not be verified."))
}
#[utoipa::path(operation_id="project_history_advance",post,path="/projects/{id}/history/refs",tag="project history",params(("id"=Uuid,Path)),request_body=Value,security(("paseto"=[]),("device_session"=["history:write"])),responses((status=200,description="Atomic fast-forward branch CAS; main enforces current project/file merge roles and approvals; no centralized document edits",body=Value),(status=409,description="Stale head, unavailable ancestry, non-fast-forward or unmet reviews")))]
async fn advance(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryWrite>,
    Path(id): Path<Uuid>,
    Json(target): Json<Target>,
) -> Result<Json<Value>, ApiError> {
    target.validate()?;
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    let candidate = load(&mut tx, id, &target.candidate).await?;
    authorize(&mut tx, &auth, id, &candidate.scope, true).await?;
    serial(&mut tx, id).await?;
    let _permit = state.workloads.enter(auth.identity_id, Some(id))?;
    let current = head(&mut tx, id, &target.branch).await?;
    if current != target.expected {
        return Err(stale());
    }
    if let Some(current) = &current {
        if current.commit == target.candidate {
            return Err(bad("Branch already points to this commit"));
        }
        load(&mut tx, id, &current.commit)
            .await
            .map_err(|e| match e {
                ApiError::NotFound => ApiError::Conflict {
                    reason: "Branch head is unavailable after erasure".into(),
                },
                other => other,
            })?;
        if !fast_forward(&mut tx, id, &current.commit, &target.candidate).await? {
            return Err(ApiError::Conflict {
                reason: "Shared branches only fast-forward; create a merge or recovery commit"
                    .into(),
            });
        }
    }
    if target.branch == "main" {
        let policy = rules(&mut tx, id, &candidate.scope).await?;
        if !policy.can_merge(role(&mut tx, id, auth.identity_id).await?) {
            return Err(ApiError::Forbidden);
        }
        for doc in &candidate.scope {
            if !policy.can_merge(access::governance_role(&mut tx, *doc, auth.identity_id).await?) {
                return Err(ApiError::Forbidden);
            }
        }
        let publisher: Uuid = sqlx::query_scalar(
            "select publisher from project_published_commit where project_id=$1 and address=$2",
        )
        .bind(id)
        .bind(target.candidate.as_str())
        .fetch_one(&mut *tx)
        .await?;
        let latest = latest_reviews(&mut tx, id, &target).await?;
        if latest.len() > 256 {
            return Err(bad("Too many reviewers"));
        }
        // Automatic resolutions under an `auto-with-review` gate need at least one
        // approval that binds the resolution set the reviewer was shown.
        let binding = review_binding(&candidate.signed.commit);
        let require_signed = crate::e2ee::sealed_project(&mut tx, id).await?;
        let mut approvals = 0;
        for (reviewer, decision, bound, reviewer_key, signature) in latest {
            if reviewer == publisher
                || !is_reviewer(&mut tx, id, &candidate.scope, reviewer).await?
            {
                continue;
            }
            if decision == "request_changes" {
                return Err(ApiError::Conflict {
                    reason: "An eligible reviewer requested changes".into(),
                });
            }
            if binding.is_some() && bound != binding {
                continue;
            }
            if require_signed {
                let (Some(rk), Some(sig)) = (reviewer_key.as_deref(), signature.as_deref()) else {
                    continue;
                };
                if verify_human_review_signature(
                    &mut tx, id, reviewer, &target, &decision, bound, rk, sig,
                )
                .await
                .is_err()
                {
                    continue;
                }
            }
            approvals += 1;
        }
        if binding.is_some() && approvals == 0 {
            return Err(ApiError::Conflict {
                reason: "This merge has automatic resolutions that need an approval bound to their resolution set".into(),
            });
        }
        if approvals < policy.required_approvals {
            return Err(ApiError::Conflict {
                reason: if require_signed {
                    format!(
                        "This change needs {} verified human approvals before it can be accepted.",
                        policy.required_approvals
                    )
                } else {
                    format!(
                        "This candidate needs {} current independent approvals",
                        policy.required_approvals
                    )
                },
            });
        }
    }
    let generation = target.generation() + 1;
    let signer=state.ref_signer.as_deref().ok_or_else(||ApiError::Denied { reason:"The operator must configure shared-branch receipt signing before branches can advance".into() })?;
    // The mounted key must belong to the newest authority epoch, which must not
    // carry a revocation marker. The database repeats both checks on insert.
    let active = server_authority::active(&mut tx).await?;
    if let Some(marker) = &active.revocation {
        return Err(ApiError::Denied {
            reason: format!(
                "The receipt authority epoch {} was revoked ({}); the operator must install a recovery epoch before branches can advance",
                active.epoch, marker.reason
            ),
        });
    }
    if active.public_key != hex::encode(signer.public_key().as_ref()) {
        return Err(ApiError::Internal(
            "Receipt signing authority mismatch".into(),
        ));
    }
    let authority = active.authority;
    let previous = latest_receipt(&mut tx, id, &target.branch)
        .await?
        .map(|r| r.verify().map_err(history_error))
        .transpose()?;
    let signed_receipt = SignedReceipt::sign(
        Receipt {
            version: 1,
            scope: Scope {
                authority,
                project: id,
                branch: target.branch.clone(),
            },
            head: Head {
                commit: target.candidate.clone(),
                generation,
            },
            previous,
            issued_at_ms: chrono::Utc::now().timestamp_millis(),
            issuer_key: String::new(),
        },
        signer,
    )
    .map_err(history_error)?;
    let receipt_address = signed_receipt.verify().map_err(history_error)?;
    let receipt =
        serde_json::to_vec(&signed_receipt).map_err(|e| ApiError::Internal(e.to_string()))?;
    sqlx::query("insert into project_ref_event(project_id,branch,generation,commit_address,previous_commit,actor,receipt,receipt_address) values($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(id).bind(&target.branch).bind(generation).bind(target.candidate.as_str()).bind(target.previous()).bind(auth.identity_id).bind(receipt).bind(receipt_address.as_str()).execute(&mut *tx).await?;
    // The receipt's transparency leaf commits in the same transaction (design 4.7).
    crate::transparency::enqueue_receipt(
        &mut tx,
        &state,
        id,
        &target.branch,
        generation,
        &receipt_address,
    )
    .await?;
    audit(
        &mut tx,
        auth.identity_id,
        "project.ref_advanced",
        id,
        json!({"branch":target.branch,"generation":generation,"commit":target.candidate}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"branch":target.branch,"head":{"commit":target.candidate,"generation":generation},"signed_receipt":signed_receipt}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefPage {
    branch: Option<String>,
    after: Option<String>,
    limit: Option<i64>,
}
#[utoipa::path(operation_id="project_history_refs",get,path="/projects/{id}/history/refs",tag="project history",params(("id"=Uuid,Path),("branch"=Option<String>,Query),("after"=Option<String>,Query),("limit"=Option<i64>,Query)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="Current published branch heads, keyset page max 256; whole page fails closed when any head scope is unavailable",body=Value)))]
async fn refs(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(page): Query<RefPage>,
) -> Result<Json<Value>, ApiError> {
    let limit = page_limit(page.limit)?;
    let mut tx = start(&state, &auth).await?;
    authorize(&mut tx, &auth, id, &[], false).await?;
    let rows: Vec<(String,String,i64,Vec<u8>,String)>=sqlx::query_as("select distinct on (branch) branch,commit_address,generation,receipt,receipt_address from project_ref_event where project_id=$1 and ($2::text is null or branch=$2) and branch>$3 order by branch,generation desc limit $4")
        .bind(id).bind(page.branch).bind(page.after.unwrap_or_default()).bind(limit).fetch_all(&mut *tx).await?;
    let mut scope = BTreeSet::new();
    let mut issued = Vec::new();
    let binding = if rows.is_empty() {
        None
    } else {
        Some(authority_keys(&mut tx).await?)
    };
    for (branch, address, generation, body, receipt_address) in &rows {
        issued.push(verify_receipt(
            id,
            branch,
            (
                address.clone(),
                *generation,
                body.clone(),
                receipt_address.clone(),
            ),
            binding.as_ref().ok_or_else(|| {
                ApiError::Internal("History rows have no authority binding".into())
            })?,
        )?);
        let address = Address::try_from(address.clone()).map_err(content_error)?;
        scope.extend(
            load(&mut tx, id, &address)
                .await
                .map_err(|e| match e {
                    ApiError::NotFound => ApiError::Conflict {
                        reason: "A branch head is unavailable after erasure".into(),
                    },
                    other => other,
                })?
                .scope,
        );
    }
    authorize(
        &mut tx,
        &auth,
        id,
        &scope.into_iter().collect::<Vec<_>>(),
        false,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"items":rows.iter().map(|(branch,commit,generation,_,_)|json!({"branch":branch,"head":{"commit":commit,"generation":generation}})).collect::<Vec<_>>(),"next":rows.last().map(|r|&r.0),"receipts":issued}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    target: Target,
    decision: String,
    /// For a merge with automatic resolutions under review: the resolution-set
    /// hash the reviewer was shown. An approval must carry the candidate's.
    #[serde(default)]
    resolution_set: Option<String>,
    /// Optional (required on private projects): reviewer's human device signing key (hex).
    #[serde(default)]
    reviewer_key: Option<String>,
    /// Optional (required on private projects): Ed25519 signature over canonical review envelope.
    #[serde(default)]
    signature: Option<String>,
    /// Optional base64-encoded encrypted review note (Kind::Comment or Kind::Meta).
    #[serde(default)]
    sealed_note: Option<String>,
}
#[utoipa::path(operation_id="project_history_review",post,path="/projects/{id}/history/reviews",tag="project history",params(("id"=Uuid,Path)),request_body=Value,security(("paseto"=[]),("device_session"=["history:review"])),responses((status=200,description="Append approve/request_changes for exact branch base generation and candidate; independent current reviewer required. A device token needs history:review (history:write does not suffice)",body=Value),(status=403,description="Not a current reviewer, the publisher, or the token/key lacks history:review"),(status=409,description="Base changed")))]
async fn review(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryReview>,
    Path(id): Path<Uuid>,
    Json(input): Json<Review>,
) -> Result<Json<Value>, ApiError> {
    input.target.validate()?;
    if !matches!(input.decision.as_str(), "approve" | "request_changes") {
        return Err(bad("Unknown review decision"));
    }
    if input.reviewer_key.is_some() != input.signature.is_some() {
        return Err(bad(
            "Provide both your signing key and approval signature together.",
        ));
    }
    let sealed_note = match &input.sealed_note {
        None => None,
        Some(b64) => {
            let bytes = STANDARD
                .decode(b64)
                .map_err(|_| bad("Invalid encrypted review note encoding"))?;
            let (hdr, _) = engine_core::e2ee::seal::Header::parse(&bytes)
                .map_err(|_| bad("Invalid encrypted review note"))?;
            if !matches!(
                hdr.kind,
                engine_core::e2ee::seal::Kind::Comment | engine_core::e2ee::seal::Kind::Meta
            ) {
                return Err(bad("Invalid encrypted review note type"));
            }
            Some((bytes, hdr))
        }
    };
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    let candidate = load(&mut tx, id, &input.target.candidate).await?;
    authorize(&mut tx, &auth, id, &candidate.scope, false).await?;
    serial(&mut tx, id).await?;
    if head(&mut tx, id, &input.target.branch).await? != input.target.expected {
        return Err(stale());
    }
    let publisher: Uuid = sqlx::query_scalar(
        "select publisher from project_published_commit where project_id=$1 and address=$2",
    )
    .bind(id)
    .bind(input.target.candidate.as_str())
    .fetch_one(&mut *tx)
    .await?;
    if publisher == auth.identity_id
        || !is_reviewer(&mut tx, id, &candidate.scope, auth.identity_id).await?
    {
        return Err(ApiError::Forbidden);
    }
    // An approval binds the automatic choices it was shown, or nothing is recorded.
    let binding = review_binding(&candidate.signed.commit);
    if input
        .resolution_set
        .as_ref()
        .is_some_and(|given| Some(given) != binding.as_ref())
        || (input.decision == "approve" && binding.is_some() && input.resolution_set != binding)
    {
        return Err(ApiError::Conflict {
            reason: "The approval must bind the candidate's resolution set; review the automatic resolutions again".into(),
        });
    }
    if let Some((_, hdr)) = &sealed_note {
        let (enc_mode, _) = crate::e2ee::mode(&mut tx, id).await?;
        if enc_mode == "none" {
            return Err(ApiError::Coded {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                code: "mode_mismatch",
                reason: "Encrypted review notes are only available in private projects.".into(),
                details: json!({"mode": enc_mode}),
            });
        }
        let max_epoch = crate::e2ee::effective_epoch(&mut tx, id).await?;
        if i64::from(hdr.epoch) > max_epoch {
            return Err(bad(
                "This review note uses an access key version that has not been opened yet.",
            ));
        }
        let (_, allow_compression) = crate::e2ee::retention_policy(&mut tx, id).await?;
        if !allow_compression && hdr.is_deflated() {
            return Err(ApiError::Coded {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                code: "compression_disabled",
                reason: "Compression is turned off for this private project.".into(),
                details: json!({"allow_compression": false}),
            });
        }
    }
    let require_signed = crate::e2ee::sealed_project(&mut tx, id).await?;
    if require_signed {
        let (Some(rk), Some(sig)) = (input.reviewer_key.as_deref(), input.signature.as_deref())
        else {
            return Err(ApiError::Coded {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                code: "signed_review_required",
                reason: "A verified human approval from your device is required in this private project.".into(),
                details: json!({}),
            });
        };
        verify_human_review_signature(
            &mut tx,
            id,
            auth.identity_id,
            &input.target,
            &input.decision,
            input.resolution_set.clone(),
            rk,
            sig,
        )
        .await?;
    } else if let (Some(rk), Some(sig)) =
        (input.reviewer_key.as_deref(), input.signature.as_deref())
    {
        // Optional signed approval on standard projects: verify the signing key belongs
        // to the caller (active, non-revoked) and verify the Ed25519 signature.
        crate::devices::current_key(&mut tx, auth.identity_id, rk).await?;
        let envelope = engine_core::e2ee::review::ReviewEnvelope {
            version: engine_core::e2ee::review::REVIEW_VERSION,
            project: id,
            branch: input.target.branch.clone(),
            candidate: input.target.candidate.clone(),
            expected_generation: input.target.generation(),
            expected_commit: input.target.expected.as_ref().map(|h| h.commit.clone()),
            decision: input.decision.clone(),
            resolution_set: input.resolution_set.clone(),
            reviewer_key: rk.to_owned(),
        };
        engine_core::e2ee::review::SignedReview {
            review: envelope,
            signature: sig.to_owned(),
        }
        .verify()
        .map_err(|_| bad("This approval signature could not be verified."))?;
    }
    let latest = latest_reviews(&mut tx, id, &input.target).await?;
    if latest.iter().any(|(who, decision, _, _, existing_sig)| {
        *who == auth.identity_id
            && decision == &input.decision
            && (existing_sig.is_some() || input.signature.is_none())
    }) {
        tx.commit().await?;
        return Ok(Json(json!({"recorded":true,"unchanged":true})));
    }
    if latest.len() >= 256
        && !latest
            .iter()
            .any(|(who, _, _, _, _)| *who == auth.identity_id)
    {
        return Err(bad("At most 256 reviewers per candidate/base"));
    }
    let sealed_note_bytes = sealed_note.map(|(b, _)| b);
    let review_id: i64=sqlx::query_scalar("insert into project_history_review(project_id,candidate,branch,expected_generation,expected_commit,reviewer,decision,resolution_set,reviewer_key,signature,sealed_note) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) returning id")
        .bind(id).bind(input.target.candidate.as_str()).bind(&input.target.branch).bind(input.target.generation()).bind(input.target.previous()).bind(auth.identity_id).bind(&input.decision).bind(&input.resolution_set).bind(&input.reviewer_key).bind(&input.signature).bind(&sealed_note_bytes).fetch_one(&mut *tx).await?;
    audit(
        &mut tx,
        auth.identity_id,
        "project.history_reviewed",
        id,
        json!({"review":review_id,"candidate":input.target.candidate,"decision":input.decision,"verified_signature":input.signature.is_some()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"recorded":true,"id":review_id})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewPage {
    candidate: Address,
    after: Option<i64>,
    limit: Option<i64>,
}
#[utoipa::path(operation_id="project_history_reviews",get,path="/projects/{id}/history/reviews",tag="project history",params(("id"=Uuid,Path),("candidate"=String,Query),("after"=Option<i64>,Query),("limit"=Option<i64>,Query)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="Bounded review history for a published candidate; no emails",body=Value)))]
async fn reviews(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(page): Query<ReviewPage>,
) -> Result<Json<Value>, ApiError> {
    let limit = page_limit(page.limit)?;
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    let candidate = load(&mut tx, id, &page.candidate).await?;
    authorize(&mut tx, &auth, id, &candidate.scope, false).await?;
    let items:Vec<Value>=sqlx::query_scalar("select jsonb_build_object('id',id,'branch',branch,'expected_generation',expected_generation,'expected_commit',expected_commit,'reviewer',reviewer,'decision',decision,'resolution_set',resolution_set,'reviewer_key',reviewer_key,'signature',signature,'sealed_note',case when sealed_note is not null then replace(encode(sealed_note,'base64'),E'\\n','') end,'created_at',created_at) from project_history_review where project_id=$1 and candidate=$2 and id>$3 order by id limit $4")
        .bind(id).bind(page.candidate.as_str()).bind(page.after.unwrap_or(0)).bind(limit).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"items":items,"next":items.last().map(|r|&r["id"])}),
    ))
}
#[utoipa::path(operation_id="project_history_storage",get,path="/projects/{id}/history/storage",tag="project history",params(("id"=Uuid,Path)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="Project published metadata budget; physical object bytes have separate document/creator limits",body=Value)))]
async fn storage(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = start(&state, &auth).await?;
    authorize(&mut tx, &auth, id, &[], false).await?;
    let usage: Option<Value> = sqlx::query_scalar(
        "select to_jsonb(s)-'project_id' from project_history_storage s where project_id=$1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(usage.unwrap_or(json!({"bytes_used":0,"rows_used":0,"branches_used":0,"byte_limit":1073741824,"row_limit":1000000,"branch_limit":4096}))))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainPage {
    from_epoch: Option<u32>,
    limit: Option<usize>,
}
impl ChainPage {
    /// `(trusted epoch, page size)`; statements after `from_epoch` (default 1).
    fn bounds(&self) -> Result<(u32, usize), ApiError> {
        let limit = self.limit.unwrap_or(MAX_CHAIN_PAGE);
        let from = self.from_epoch.unwrap_or(1);
        if !(1..=MAX_CHAIN_PAGE).contains(&limit) || !(1..=MAX_EPOCH).contains(&from) {
            return Err(bad("from_epoch must be 1 to 1024 and limit 1 to 64"));
        }
        Ok((from, limit))
    }
}
fn epoch_item(epoch: &server_authority::Epoch) -> Value {
    json!({"epoch":epoch.epoch,"kind":epoch.kind,"public_key":epoch.public_key,"installed_at_ms":epoch.installed_at_ms,"statement":epoch.statement,"revocation":epoch.revocation})
}
fn not_installed(error: sqlx::Error) -> ApiError {
    match error {
        sqlx::Error::RowNotFound => ApiError::NotFound,
        other => other.into(),
    }
}
fn chain_error(error: engine_core::repository::Error) -> ApiError {
    ApiError::Internal(error.to_string())
}
#[utoipa::path(operation_id="project_history_authority",get,path="/projects/{id}/history/authority",tag="project history",params(("id"=Uuid,Path),("from_epoch"=Option<u32>,Query),("limit"=Option<usize>,Query)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="Active receipt authority epoch, its key, revocation marker and the statement chain after from_epoch (default 1, at most 64 per page). Clients must verify the key through an independently trusted channel and verify every statement locally",body=Value)))]
async fn authority(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(page): Query<ChainPage>,
) -> Result<Json<Value>, ApiError> {
    let (from, limit) = page.bounds()?;
    let mut tx = start(&state, &auth).await?;
    authorize(&mut tx, &auth, id, &[], false).await?;
    let active = server_authority::active(&mut tx)
        .await
        .map_err(not_installed)?;
    let genesis = server_authority::epochs(&mut tx, 0, Some(1), 1)
        .await
        .map_err(chain_error)?;
    let items = server_authority::epochs(&mut tx, from, None, limit + 1)
        .await
        .map_err(chain_error)?;
    tx.commit().await?;
    let next = (items.len() > limit).then(|| items[limit - 1].epoch);
    Ok(Json(json!({
        "authority":active.authority,"public_key":active.public_key,"epoch":active.epoch,
        "revocation":active.revocation,
        "genesis":genesis.first().map(epoch_item),
        "rotations":items.iter().take(limit).map(epoch_item).collect::<Vec<_>>(),
        "next_epoch":next,
        "independent_verification_required":true
    })))
}
#[utoipa::path(operation_id="project_history_authority_rotations",get,path="/projects/{id}/history/authority/rotations",tag="project history",params(("id"=Uuid,Path),("from_epoch"=Option<u32>,Query),("limit"=Option<usize>,Query)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="Bounded page of signed authority epoch statements after from_epoch, oldest first, with each epoch's revocation marker. Statements prove succession only to a client that already trusts an earlier key",body=Value)))]
async fn rotations(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(page): Query<ChainPage>,
) -> Result<Json<Value>, ApiError> {
    let (from, limit) = page.bounds()?;
    let mut tx = start(&state, &auth).await?;
    authorize(&mut tx, &auth, id, &[], false).await?;
    let active = server_authority::active(&mut tx)
        .await
        .map_err(not_installed)?;
    let items = server_authority::epochs(&mut tx, from, None, limit + 1)
        .await
        .map_err(chain_error)?;
    tx.commit().await?;
    let next = (items.len() > limit).then(|| items[limit - 1].epoch);
    Ok(Json(json!({
        "authority":active.authority,"epoch":active.epoch,
        "items":items.iter().take(limit).map(epoch_item).collect::<Vec<_>>(),
        "next_epoch":next
    })))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptPage {
    branch: String,
    after_generation: Option<i64>,
    limit: Option<i64>,
    from_epoch: Option<u32>,
}
#[utoipa::path(operation_id="project_history_receipts",get,path="/projects/{id}/history/receipts",tag="project history",params(("id"=Uuid,Path),("branch"=String,Query),("after_generation"=Option<i64>,Query),("limit"=Option<i64>,Query),("from_epoch"=Option<u32>,Query)),security(("paseto"=[]),("device_session"=["history:read"])),responses((status=200,description="At most 256 consecutive signed ref receipts, oldest first, each signed by its own authority epoch's key; adds the active epoch and the statements that bridge the epochs in the page; current head scope must remain accessible",body=Value),(status=409,description="Erased branch head or receipt gap")))]
async fn receipts(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(page): Query<ReceiptPage>,
) -> Result<Json<Value>, ApiError> {
    let limit = page_limit(page.limit)?;
    let after = page.after_generation.unwrap_or(0);
    if after < 0 || !valid_branch(&page.branch) {
        return Err(bad("Invalid receipt cursor or branch"));
    }
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    let current = latest_receipt(&mut tx, id, &page.branch)
        .await?
        .ok_or(ApiError::NotFound)?;
    let candidate = load(&mut tx, id, &current.receipt.head.commit)
        .await
        .map_err(|e| match e {
            ApiError::NotFound => ApiError::Conflict {
                reason: "Branch head is unavailable after erasure".into(),
            },
            other => other,
        })?;
    authorize(&mut tx, &auth, id, &candidate.scope, false).await?;
    if after > current.receipt.head.generation {
        return Err(stale());
    }
    let binding = authority_keys(&mut tx).await?;
    let rows:Vec<(String,i64,Vec<u8>,String)>=sqlx::query_as("select commit_address,generation,receipt,receipt_address from project_ref_event where project_id=$1 and branch=$2 and generation>$3 and generation<=$4 order by generation limit $5")
        .bind(id).bind(&page.branch).bind(after).bind(current.receipt.head.generation).bind(limit).fetch_all(&mut *tx).await?;
    let mut last_epoch: Option<u32> = None;
    let mut first_epoch: Option<u32> = None;
    let mut previous_address = if after == 0 {
        None
    } else {
        let raw:(String,i64,Vec<u8>,String)=sqlx::query_as("select commit_address,generation,receipt,receipt_address from project_ref_event where project_id=$1 and branch=$2 and generation=$3")
            .bind(id).bind(&page.branch).bind(after).fetch_optional(&mut *tx).await?.ok_or_else(||ApiError::Conflict{reason:"Receipt cursor is unavailable".into()})?;
        let cursor = verify_receipt(id, &page.branch, raw, &binding)?;
        first_epoch = binding.keys.get(&cursor.receipt.issuer_key).copied();
        last_epoch = first_epoch;
        Some(cursor.verify().map_err(history_error)?)
    };
    let mut items = Vec::new();
    for (index, row) in rows.into_iter().enumerate() {
        let signed = verify_receipt(id, &page.branch, row, &binding)?;
        if signed.receipt.head.generation != after + index as i64 + 1 {
            return Err(ApiError::Conflict {
                reason: "Stored receipt history has a gap".into(),
            });
        }
        if signed.receipt.previous != previous_address {
            return Err(ApiError::Internal("Stored receipt chain differs".into()));
        }
        // A receipt may only be signed by its predecessor's epoch or a later one.
        let epoch = binding.keys.get(&signed.receipt.issuer_key).copied();
        if epoch < last_epoch {
            return Err(ApiError::Internal("Stored receipt epochs differ".into()));
        }
        first_epoch = first_epoch.or(epoch);
        last_epoch = epoch;
        previous_address = Some(signed.verify().map_err(history_error)?);
        items.push(signed);
    }
    if items.is_empty() && after < current.receipt.head.generation {
        return Err(ApiError::Conflict {
            reason: "Stored receipt history is unavailable".into(),
        });
    }
    // Statements that cross epoch boundaries inside this page (at most 64); a
    // client holding an older pin names it with from_epoch. The complete chain
    // is always available from the authority endpoints.
    let active = server_authority::active(&mut tx).await?;
    let bridge = match (page.from_epoch.or(first_epoch), last_epoch) {
        (Some(lo), Some(hi)) if lo < hi => {
            server_authority::epochs(&mut tx, lo, Some(hi), MAX_CHAIN_PAGE)
                .await
                .map_err(chain_error)?
        }
        _ => Vec::new(),
    };
    tx.commit().await?;
    Ok(Json(
        json!({"next_generation":items.last().map(|r|r.receipt.head.generation),"items":items,"epoch":active.epoch,"revocation":active.revocation,"rotations":bridge.iter().map(epoch_item).collect::<Vec<_>>()}),
    ))
}

#[derive(Deserialize)]
struct ReleaseCreate {
    name: String,
    commit: Option<String>,
}

fn valid_release_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 100 {
        return false;
    }
    let first = bytes[0];
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

#[utoipa::path(
    operation_id = "project_history_create_release",
    post,
    path = "/projects/{id}/history/releases",
    tag = "project history",
    params(("id" = Uuid, Path)),
    request_body = Value,
    security(("paseto" = []), ("device_session" = ["history:write"])),
    responses(
        (status = 200, description = "Pin accepted protected main head as an immutable named release; current project and file merge authority required", body = Value),
        (status = 400, description = "Invalid release name or commit does not equal accepted main head"),
        (status = 403, description = "Current project/file merge authority required"),
        (status = 409, description = "Release name already exists with a different commit, or storage quota exceeded")
    )
)]
async fn create_release(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryWrite>,
    Path(id): Path<Uuid>,
    Json(body): Json<ReleaseCreate>,
) -> Result<Json<Value>, ApiError> {
    if !valid_release_name(&body.name) {
        return Err(bad(
            "Invalid release name; must be 1-100 characters starting with alphanumeric and containing only alphanumeric, dot, underscore, or hyphen",
        ));
    }
    let mut tx = start(&state, &auth).await?;
    member(&mut tx, &auth, id).await?;
    serial(&mut tx, id).await?;
    let _permit = state.workloads.enter(auth.identity_id, Some(id))?;

    let main_head = head(&mut tx, id, "main")
        .await?
        .ok_or_else(|| bad("Project main branch has no published commits"))?;

    if let Some(ref target_commit) = body.commit {
        if target_commit != main_head.commit.as_str() {
            return Err(bad(
                "Release target commit must equal the accepted protected main head",
            ));
        }
    }

    let candidate = load(&mut tx, id, &main_head.commit).await?;
    let policy = rules(&mut tx, id, &candidate.scope).await?;
    if !policy.can_merge(role(&mut tx, id, auth.identity_id).await?) {
        return Err(ApiError::Forbidden);
    }
    for doc in &candidate.scope {
        if !policy.can_merge(access::governance_role(&mut tx, *doc, auth.identity_id).await?) {
            return Err(ApiError::Forbidden);
        }
    }
    authorize(&mut tx, &auth, id, &candidate.scope, false).await?;

    let existing: Option<(String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "select commit_address, created_at from project_release where project_id=$1 and name=$2",
    )
    .bind(id)
    .bind(&body.name)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some((existing_commit, created_at)) = existing {
        if existing_commit == main_head.commit.as_str() {
            return Ok(Json(json!({
                "project_id": id,
                "name": body.name,
                "commit": existing_commit,
                "created_at": created_at
            })));
        } else {
            return Err(ApiError::Conflict {
                reason: "Release name already exists with a different commit".into(),
            });
        }
    }

    let created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "insert into project_release (project_id, name, commit_address, actor)
         values ($1, $2, $3, $4)
         returning created_at",
    )
    .bind(id)
    .bind(&body.name)
    .bind(main_head.commit.as_str())
    .bind(auth.identity_id)
    .fetch_one(&mut *tx)
    .await?;
    crate::transparency::enqueue_release(&mut tx, &state, id, &main_head.commit).await?;

    audit(
        &mut tx,
        auth.identity_id,
        "project.release.create",
        id,
        json!({"name": body.name, "commit": main_head.commit.as_str()}),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "project_id": id,
        "name": body.name,
        "commit": main_head.commit.as_str(),
        "created_at": created_at
    })))
}

#[derive(Deserialize)]
struct ReleasePage {
    after: Option<String>,
    limit: Option<i64>,
}

#[utoipa::path(
    operation_id = "project_history_releases",
    get,
    path = "/projects/{id}/history/releases",
    tag = "project history",
    params(
        ("id" = Uuid, Path),
        ("after" = Option<String>, Query),
        ("limit" = Option<i64>, Query)
    ),
    security(("paseto" = []), ("device_session" = ["history:read"])),
    responses(
        (status = 200, description = "Keyset page of project releases; requires current access to every historical file in release scopes", body = Value)
    )
)]
async fn releases(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path(id): Path<Uuid>,
    Query(page): Query<ReleasePage>,
) -> Result<Json<Value>, ApiError> {
    let limit = page_limit(page.limit)?;
    let mut tx = start(&state, &auth).await?;
    authorize(&mut tx, &auth, id, &[], false).await?;

    let rows: Vec<(String, String, Uuid, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "select name, commit_address, actor, created_at from project_release
         where project_id=$1 and name > $2
         order by name asc limit $3",
    )
    .bind(id)
    .bind(page.after.unwrap_or_default())
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;

    let mut scope = BTreeSet::new();
    let mut items = Vec::new();
    for (name, commit_address, actor, created_at) in rows {
        let addr = Address::try_from(commit_address.clone()).map_err(content_error)?;
        let commit = load(&mut tx, id, &addr).await.map_err(|e| match e {
            ApiError::NotFound => ApiError::Conflict {
                reason: "A release commit is unavailable after erasure".into(),
            },
            other => other,
        })?;
        scope.extend(commit.scope);
        items.push(json!({
            "name": name,
            "commit": commit_address,
            "actor": actor,
            "created_at": created_at
        }));
    }

    let scope_vec: Vec<Uuid> = scope.into_iter().collect();
    authorize(&mut tx, &auth, id, &scope_vec, false).await?;

    Ok(Json(json!({
        "items": items,
        "next_cursor": items.last().and_then(|i| i["name"].as_str())
    })))
}

#[utoipa::path(
    operation_id = "project_history_release",
    get,
    path = "/projects/{id}/history/releases/{name}",
    tag = "project history",
    params(
        ("id" = Uuid, Path),
        ("name" = String, Path)
    ),
    security(("paseto" = []), ("device_session" = ["history:read"])),
    responses(
        (status = 200, description = "Single project release details with file scope verification", body = Value),
        (status = 404, description = "Release not found or unavailable after erasure")
    )
)]
async fn release(
    State(state): State<AppState>,
    auth: ProjectAuth<HistoryRead>,
    Path((id, name)): Path<(Uuid, String)>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = start(&state, &auth).await?;
    authorize(&mut tx, &auth, id, &[], false).await?;

    let row: (String, Uuid, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
        "select commit_address, actor, created_at from project_release
         where project_id=$1 and name=$2",
    )
    .bind(id)
    .bind(&name)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;

    let addr = Address::try_from(row.0.clone()).map_err(content_error)?;
    let commit = load(&mut tx, id, &addr).await?;
    authorize(&mut tx, &auth, id, &commit.scope, false).await?;

    Ok(Json(json!({
        "project_id": id,
        "name": name,
        "commit": row.0,
        "actor": row.1,
        "created_at": row.2,
        "scope": commit.scope
    })))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        publish,
        commit,
        inventory,
        object,
        advance,
        refs,
        create_release,
        releases,
        release,
        review,
        reviews,
        storage,
        authority,
        rotations,
        receipts,
        acknowledge,
        log,
        lineage,
        compare,
        compare_file
    ),
    components(schemas(CommitLogEntryView, ProjectHistoryLogView))
)]
pub struct ProjectHistoryApi;
