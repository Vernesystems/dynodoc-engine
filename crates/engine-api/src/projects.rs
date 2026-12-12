//! Invite-only repositories. Unsubmitted drafts remain private to their creator.
use crate::{
    auth::{
        device::{EventsRead, ProjectAuth, ProjectRead},
        AuthContext,
    },
    error::ApiError,
    product::audit,
    AppState,
};
use axum::{
    extract::{Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects", get(list).post(create))
        .route("/projects/{id}", get(detail))
        .route("/projects/{id}/files", get(files))
        .route("/projects/{id}/change-requests", get(requests))
        .route("/projects/{id}/drafts", get(drafts))
        .route("/projects/{id}/revision", get(revision))
        .route("/projects/{id}/settings", post(settings))
        .route("/projects/{id}/watch", post(watch))
        .route(
            "/projects/{id}/documents/{document}/events",
            get(document_events),
        )
        .route(
            "/projects/{id}/documents/{document}/verify",
            get(document_verify),
        )
}
fn bad(reason: &str) -> ApiError {
    ApiError::BadRequest {
        reason: reason.into(),
    }
}
/// Serialize inherited role/rule checks with project settings and member changes.
pub(crate) async fn lock_document_project(
    db: &mut PgConnection,
    document: Uuid,
) -> Result<(), ApiError> {
    sqlx::query("select id from access_space where id=document_project($1) for share")
        .bind(document)
        .fetch_optional(db)
        .await?;
    Ok(())
}
pub(crate) async fn require(
    db: &mut PgConnection,
    id: Uuid,
    person: Uuid,
) -> Result<String, ApiError> {
    sqlx::query_scalar::<_, Option<String>>(
        "select inherited_space_role(id,$2) from access_space where id=$1 and kind='project'",
    )
    .bind(id)
    .bind(person)
    .fetch_optional(db)
    .await?
    .flatten()
    .ok_or(ApiError::Forbidden)
}
pub(crate) async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    person: Uuid,
) -> Result<String, ApiError> {
    sqlx::query("select id from access_space where id=$1 and kind='project' for update")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::NotFound)?;
    require(tx, id, person).await
}
const PROJECT: &str = "jsonb_build_object('id',s.id,'name',s.name,'description',p.description,'revision',p.revision,'role',inherited_space_role(s.id,$1),'policy',jsonb_build_object('protect_team_version',p.protect_team_version,'required_approvals',p.required_approvals,'merge_roles',p.merge_roles),'watch',coalesce((select level from project_watch where space_id=s.id and identity_id=$1),'ignore'),'starred',exists(select 1 from project_star where project_id=s.id and identity_id=$1),'star_count',(select count(*) from project_star st join space_member m on m.space_id=st.project_id and m.identity_id=st.identity_id join identity si on si.id=st.identity_id and si.disabled_at is null where st.project_id=s.id),'open_issue_count',(select count(*) from project_issue where project_id=s.id and state='open'))";
#[utoipa::path(get, path="/projects", security(("paseto"=[])), responses((status=200, description="Invited projects", body=Value)))]
async fn list(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    let items: Vec<Value> = sqlx::query_scalar(&format!("select {PROJECT} from access_space s join project_settings p on p.space_id=s.id where inherited_space_role(s.id,$1) is not null order by s.created_at desc,s.id limit 1000"))
        .bind(auth.identity_id).fetch_all(&state.pool).await?;
    Ok(Json(json!({"items":items})))
}
#[derive(Deserialize)]
struct NewProject {
    name: String,
    #[serde(default)]
    description: String,
}
#[utoipa::path(post, path="/projects", request_body=Value, security(("paseto"=[])), responses((status=200, description="Project created", body=Value)))]
async fn create(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(input): Json<NewProject>,
) -> Result<Json<Value>, ApiError> {
    if input.name.trim().is_empty()
        || input.name.chars().count() > 160
        || input.description.chars().count() > 2000
    {
        return Err(bad(
            "Name the project in 1–160 characters; keep its description under 2,000 characters",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "insert into access_space(name,kind,created_by) values($1,'project',$2) returning id",
    )
    .bind(input.name.trim())
    .bind(auth.identity_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("insert into project_settings(space_id,description) values($1,$2)")
        .bind(id)
        .bind(input.description.trim())
        .execute(&mut *tx)
        .await?;
    sqlx::query("insert into space_member(space_id,identity_id,role) values($1,$2,'owner')")
        .bind(id)
        .bind(auth.identity_id)
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, auth.identity_id, "project.created", id, json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
}
#[utoipa::path(get, path="/projects/{id}", params(("id"=Uuid,Path)), security(("paseto"=[])), responses((status=200, description="Project and rules", body=Value)))]
async fn detail(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    let mut db = state.pool.acquire().await?;
    require(&mut db, id, auth.identity_id).await?;
    let item:Value=sqlx::query_scalar(&format!("select {PROJECT} from access_space s join project_settings p on p.space_id=s.id where s.id=$2"))
        .bind(auth.identity_id).bind(id).fetch_one(&mut *db).await?;
    Ok(Json(item))
}
#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    offset: i64,
}
pub(crate) const TREE: &str="with recursive tree as (select id from access_space where id=$1 union select s.id from access_space s join tree t on s.parent_id=t.id)";
async fn page(
    state: &AppState,
    id: Uuid,
    actor: Uuid,
    offset: i64,
    kind: &str,
) -> Result<Json<Value>, ApiError> {
    if !(0..=1_000_000).contains(&offset) {
        return Err(bad("Invalid page offset"));
    }
    let mut tx = state.pool.begin().await?;
    lock(&mut tx, id, actor).await?;
    let select=match kind {
        // `last_change` is the newest team event: a merged request is named by the
        // request (same transaction timestamp as its audit row), otherwise by event type.
        "files"=>format!("select jsonb_build_object('id',d.id,'title',d.title,'kind',coalesce(d.settings->>'kind','questionnaire'),'updated_at',d.updated_at,'role',document_member_role(d.id,$2),'encryption',d.encryption,'status',d.status,'sealed_commit',case when d.encryption='sealed' then (select c.address from project_published_commit c where c.project_id=document_project(d.id) and d.id=any(c.scope) order by c.published_at desc,c.height desc limit 1) end,'latest_seq',(select coalesce(max(seq),0) from event where document_id=d.id))||coalesce((select jsonb_build_object('last_change',jsonb_build_object('seq',e.seq,'at',e.created_at,'actor_name',{who},'summary',coalesce((select w.name from operation_audit a join workspace_draft w on w.id=case when jsonb_typeof(a.detail->'draft_id')='string' then (a.detail->>'draft_id')::uuid end where a.resource_id=d.id and a.action='document.change_request_merged' and a.created_at=e.created_at order by a.id desc limit 1),{label}))) from event e left join identity i on i.id=e.actor_id where e.document_id=d.id order by e.seq desc limit 1),'{{}}'::jsonb) from document d join tree t on t.id=d.space_id where d.deleted_at is null and document_member_role(d.id,$2) is not null order by d.updated_at desc,d.id limit 101 offset $3",who=crate::project_activity::person("i"),label=crate::project_activity::EVENT_LABEL),
        "requests"=>format!("select {}||jsonb_build_object('document',jsonb_build_object('id',f.id,'title',f.title,'kind',coalesce(f.settings->>'kind','questionnaire'))) from workspace_draft d join document f on f.id=d.document_id join tree t on t.id=f.space_id join identity a on a.id=d.created_by left join identity r on r.id=d.reviewed_by where f.deleted_at is null and document_member_role(f.id,$2) is not null and d.submitted_at is not null order by d.submitted_at desc,d.id limit 101 offset $3",crate::reviews::REQUEST_JSON),
        // Your open drafts: yours, and those an AI agent made for you (`agent` on the latter).
        _=>format!("select jsonb_build_object('id',d.id,'name',d.name,'base_seq',d.base_seq,'revision',d.revision,'created_at',d.created_at,'document',jsonb_build_object('id',f.id,'title',f.title,'kind',coalesce(f.settings->>'kind','questionnaire')))||{} from workspace_draft d join document f on f.id=d.document_id join tree t on t.id=f.space_id where f.deleted_at is null and document_member_role(f.id,$2) is not null and {} and d.submitted_at is null and d.merged_at is null and d.review_outcome is null order by d.created_at desc,d.id limit 101 offset $3",crate::agent::identity::agent_json("d"),crate::agent::identity::owned_by("d","$2"))
    };
    let items: Vec<Value> = sqlx::query_scalar(&format!("{TREE} {select}"))
        .bind(id)
        .bind(actor)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;
    let more = items.len() > 100;
    Ok(Json(
        json!({"items":items.into_iter().take(100).collect::<Vec<_>>(),"more":more,"offset":offset}),
    ))
}
#[utoipa::path(get, path="/projects/{id}/files", params(("id"=Uuid,Path),("offset"=Option<i64>,Query)), security(("paseto"=[]),("device_session"=["project:read"])), responses((status=200,description="Accessible project files, each with its newest team change (last_change)",body=Value)))]
async fn files(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    a: ProjectAuth<ProjectRead>,
    Query(p): Query<Page>,
) -> Result<Json<Value>, ApiError> {
    page(&s, id, a.identity_id, p.offset, "files").await
}
// A device session with `project:read` reads both lists as the same person (decision 045).
#[utoipa::path(get, path="/projects/{id}/change-requests", params(("id"=Uuid,Path),("offset"=Option<i64>,Query)), security(("paseto"=[]),("device_session"=["project:read"])), responses((status=200,description="Submitted requests across files",body=Value)))]
async fn requests(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    a: ProjectAuth<ProjectRead>,
    Query(p): Query<Page>,
) -> Result<Json<Value>, ApiError> {
    page(&s, id, a.identity_id, p.offset, "requests").await
}
#[utoipa::path(get, path="/projects/{id}/drafts", params(("id"=Uuid,Path),("offset"=Option<i64>,Query)), security(("paseto"=[]),("device_session"=["project:read"])), responses((status=200,description="Only caller's private drafts",body=Value)))]
async fn drafts(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    a: ProjectAuth<ProjectRead>,
    Query(p): Query<Page>,
) -> Result<Json<Value>, ApiError> {
    page(&s, id, a.identity_id, p.offset, "drafts").await
}
/// A live file's id, whether it is sealed, its head seq, its chain hash (absent before the first
/// event), and the state root and codec of a checkpoint at exactly that head.
pub(crate) type HeadRow = (
    Uuid,
    bool,
    i64,
    Option<Vec<u8>>,
    Option<String>,
    Option<i16>,
);

/// Every live file of project `id` that `person` can read, with its head, sorted by id, at most
/// `MAX_FILES` (else 409). One statement, so one snapshot: a transaction that wrote to several
/// files is in it whole or not at all (backlog B3, docs/PROJECT-REVISION.md).
pub(crate) async fn heads(
    db: &mut PgConnection,
    id: Uuid,
    person: Uuid,
) -> Result<Vec<HeadRow>, ApiError> {
    let max = engine_core::repository::MAX_FILES;
    let rows: Vec<HeadRow> = sqlx::query_as(&format!("{TREE} select d.id,d.encryption='sealed',coalesce(h.seq,0),h.chain_hash,c.state_root,c.codec_version from document d join tree t on t.id=d.space_id left join lateral (select seq,chain_hash from event where document_id=d.id order by seq desc limit 1) h on true left join shared_checkpoint c on c.document_id=d.id and c.through_seq=h.seq and c.event_chain_hash=h.chain_hash where d.deleted_at is null and document_member_role(d.id,$2) is not null order by d.id limit {}", max + 1))
        .bind(id)
        .bind(person)
        .fetch_all(db)
        .await?;
    if rows.len() > max {
        return Err(ApiError::Conflict {
            reason: format!("A revision vector holds at most {max} live files"),
        });
    }
    Ok(rows)
}

/// A stored chain hash, or the zero hash before a file's first event.
pub(crate) fn chain_hash(stored: Option<Vec<u8>>) -> Result<[u8; 32], ApiError> {
    stored.map_or(Ok(engine_core::hashing::ZERO_HASH), |bytes| {
        bytes
            .try_into()
            .map_err(|_| ApiError::Internal("stored chain hash is not 32 bytes".into()))
    })
}

#[utoipa::path(get, path="/projects/{id}/revision", params(("id"=Uuid,Path)), security(("paseto"=[]),("device_session"=["project:read"])), responses((status=200,description="Each accessible live file's event-chain head, the checkpoint state root at that head when one exists, and the content-addressed revision id",body=Value),(status=409,description="More live files than one vector holds")))]
async fn revision(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    a: ProjectAuth<ProjectRead>,
) -> Result<Json<Value>, ApiError> {
    let mut db = s.pool.acquire().await?;
    require(&mut db, id, a.identity_id).await?;
    let (mut heads_of, mut documents, mut sealed) = (Vec::new(), Vec::new(), Vec::new());
    for (document, is_sealed, seq, chain, state_root, codec) in
        heads(&mut db, id, a.identity_id).await?
    {
        // Sealed files keep their content in sealed project commits, not in the event log.
        if is_sealed {
            sealed.push(document);
            continue;
        }
        let head = engine_core::project_revision::Head {
            document,
            seq: u64::try_from(seq).map_err(|_| ApiError::Internal("negative seq".into()))?,
            chain_hash: chain_hash(chain)?,
        };
        documents.push(json!({"document_id":document,"head_seq":head.seq,"chain_hash":engine_core::hashing::hex(&head.chain_hash),"state_root":state_root,"state_codec":codec}));
        heads_of.push(head);
    }
    let revision = engine_core::project_revision::id(id, &heads_of)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(
        json!({"project_id":id,"revision":engine_core::hashing::hex(&revision),"documents":documents,"sealed":sealed}),
    ))
}
#[derive(Deserialize)]
struct Settings {
    name: String,
    description: String,
    revision: i64,
    protect_team_version: bool,
    required_approvals: i16,
    merge_roles: String,
}
#[utoipa::path(post, path="/projects/{id}/settings", params(("id"=Uuid,Path)),request_body=Value, security(("paseto"=[])), responses((status=200,description="Rules saved",body=Value),(status=409,description="Concurrent change")))]
async fn settings(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    a: AuthContext,
    Json(p): Json<Settings>,
) -> Result<Json<Value>, ApiError> {
    if p.name.trim().is_empty()
        || p.name.chars().count() > 160
        || p.description.chars().count() > 2000
        || !(0..=5).contains(&p.required_approvals)
        || !["owners", "editors"].contains(&p.merge_roles.as_str())
    {
        return Err(bad("Check the project name, description and review rules"));
    }
    let mut tx = s.pool.begin().await?;
    let role = lock(&mut tx, id, a.identity_id).await?;
    if !["owner", "manager"].contains(&role.as_str()) {
        return Err(ApiError::Forbidden);
    }
    let revision:Option<i64>=sqlx::query_scalar("update project_settings set description=$2,protect_team_version=$3,required_approvals=$4,merge_roles=$5,revision=revision+1 where space_id=$1 and revision=$6 returning revision")
        .bind(id).bind(p.description.trim()).bind(p.protect_team_version).bind(p.required_approvals).bind(&p.merge_roles).bind(p.revision).fetch_optional(&mut *tx).await?;
    let revision = revision.ok_or_else(|| ApiError::Conflict {
        reason: "Project settings changed. Reload before saving.".into(),
    })?;
    sqlx::query("update access_space set name=$2 where id=$1")
        .bind(id)
        .bind(p.name.trim())
        .execute(&mut *tx)
        .await?;
    audit(&mut tx,a.identity_id,"project.settings_changed",id,json!({"revision":revision,"protect_team_version":p.protect_team_version,"required_approvals":p.required_approvals,"merge_roles":p.merge_roles})).await?;
    tx.commit().await?;
    Ok(Json(json!({"revision":revision})))
}
#[derive(Deserialize)]
struct Watch {
    level: String,
}
#[utoipa::path(post,path="/projects/{id}/watch",params(("id"=Uuid,Path)),request_body=Value,security(("paseto"=[])),responses((status=200,description="Submission notification preference saved",body=Value)))]
async fn watch(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    a: AuthContext,
    Json(p): Json<Watch>,
) -> Result<Json<Value>, ApiError> {
    if !["requests", "ignore"].contains(&p.level.as_str()) {
        return Err(bad("Choose requests or ignore"));
    }
    let mut tx = s.pool.begin().await?;
    lock(&mut tx, id, a.identity_id).await?;
    sqlx::query("insert into project_watch(space_id,identity_id,level) values($1,$2,$3) on conflict(space_id,identity_id) do update set level=excluded.level").bind(id).bind(a.identity_id).bind(&p.level).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"level":p.level})))
}
/// A project-prefixed file read (decision 045): the caller is a current member of `project`
/// and `document` is a live file inside it. Otherwise `403` (not a member) or `404` (another
/// project's file, a deleted file, no such file), so the route never confirms a file elsewhere.
/// The document role and every other check stay with the shared read. Path-based guards
/// (`e2ee::guard`, stream admission) match only `/documents/`: an alias for a guarded feature
/// (ops, state, compare) must apply them itself; events and verify are not guarded.
async fn project_document(
    state: &AppState,
    project: Uuid,
    document: Uuid,
    person: Uuid,
) -> Result<(), ApiError> {
    let mut db = state.pool.acquire().await?;
    require(&mut db, project, person).await?;
    let inside: bool = sqlx::query_scalar("select exists(select 1 from document where id=$1 and deleted_at is null and document_project(id)=$2)")
        .bind(document)
        .bind(project)
        .fetch_one(&mut *db)
        .await?;
    if inside {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}
/// `GET /documents/{document}/events` for a file inside this project, readable with an
/// `events:read` device session (the file's content history, so never by `all` mode alone);
/// the document routes themselves keep the account login.
#[utoipa::path(get, path="/projects/{id}/documents/{document}/events", params(("id"=Uuid,Path,description="Project id"),("document"=Uuid,Path,description="A file inside the project"),("from_seq"=Option<i64>,Query,description="Lowest seq to return"),("to_seq"=Option<i64>,Query,description="Highest seq to return"),("cursor"=Option<String>,Query,description="Opaque pagination cursor"),("limit"=Option<i64>,Query,description="Page size (1..=1000)")), security(("paseto"=[]),("device_session"=["events:read"])), responses((status=200,description="A page of the file's events, `{ items, next_cursor }`, as on /documents/{id}/events",body=Value),(status=400,description="Invalid cursor"),(status=403,description="Not a current project member, or the token or key lacks events:read"),(status=404,description="No live file with this id in this project")))]
async fn document_events(
    State(s): State<AppState>,
    Path((id, document)): Path<(Uuid, Uuid)>,
    a: ProjectAuth<EventsRead>,
    Query(q): Query<crate::documents::routes::EventsQuery>,
) -> Result<Json<crate::pagination::Page<engine_shared::Event>>, ApiError> {
    project_document(&s, id, document, a.identity_id).await?;
    let page = crate::documents::routes::events_page(&s, document, a.identity_id, q).await?;
    // Checked again after the read: a file moved out or a membership removed meanwhile is not served.
    project_document(&s, id, document, a.identity_id).await?;
    Ok(page)
}
/// `GET /documents/{document}/verify` for a file inside this project, readable with a
/// `project:read` device session; the document routes themselves keep the account login.
#[utoipa::path(get, path="/projects/{id}/documents/{document}/verify", params(("id"=Uuid,Path,description="Project id"),("document"=Uuid,Path,description="A file inside the project")), security(("paseto"=[]),("device_session"=["project:read"])), responses((status=200,description="Verification result, as on /documents/{id}/verify (private, no-store)",body=Value),(status=403,description="Not a current project member, or the token or key lacks project:read"),(status=404,description="No live file with this id in this project"),(status=429,description="Too many document workloads for this person or project")))]
async fn document_verify(
    State(s): State<AppState>,
    Path((id, document)): Path<(Uuid, Uuid)>,
    a: ProjectAuth<ProjectRead>,
) -> Result<axum::response::Response, ApiError> {
    project_document(&s, id, document, a.identity_id).await?;
    let verdict = crate::audit::verify_as(&s, document, a.identity_id).await?;
    // Checked again after the read: a file moved out or a membership removed meanwhile is not served.
    project_document(&s, id, document, a.identity_id).await?;
    Ok(verdict)
}
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    list,
    create,
    detail,
    files,
    requests,
    drafts,
    revision,
    settings,
    watch,
    document_events,
    document_verify
))]
pub struct ProjectsApi;
