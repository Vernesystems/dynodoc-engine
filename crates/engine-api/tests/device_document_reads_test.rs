//! Project-prefixed file reads with a device session (decision 045, as split by the owner):
//! `GET /projects/{id}/documents/{document}/verify` with `project:read`, and
//! `.../events` (the file's content history) with the explicit `events:read`, through the
//! real router and the restricted runtime login.
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use engine_api::{
    app,
    auth::{
        store,
        token::{self, DeviceClaims},
        AuthConfig,
    },
    AppState,
};
use engine_core::repository::{
    device::{Challenge, Proof},
    device_session::{SessionChallenge, SessionProof},
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
mod common;
const KEY: [u8; 32] = [9; 32];

fn router(pool: PgPool) -> Router {
    app(AppState::new(
        pool,
        AuthConfig {
            paseto_key: KEY,
            service_key: None,
            token_ttl_seconds: 3600,
            public_base_url: "http://test.local".into(),
        },
    ))
}
async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        request = request.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&body).unwrap())
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
/// The `cache-control` header of a GET.
async fn cache_control(app: &Router, uri: &str, token: &str) -> String {
    let request = Request::builder()
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    response.headers()["cache-control"]
        .to_str()
        .unwrap()
        .to_owned()
}
async fn get(app: &Router, uri: &str, token: &str) -> (StatusCode, Value) {
    call(app, "GET", uri, Some(token), Value::Null).await
}
async fn code(app: &Router, uri: &str, token: &str) -> u16 {
    get(app, uri, token).await.0.as_u16()
}
async fn actor(pool: &PgPool, name: &str) -> (Uuid, String) {
    let id = store::upsert_identity(pool, &format!("{name}@example.test"), None)
        .await
        .unwrap()
        .id
        .0;
    (id, token::mint(&KEY, id, 3600).unwrap())
}
/// Enroll a person's key in `mode`: `granted` reaches nothing until granted; `all` reaches
/// every project the account can, except the scopes that read file content.
async fn enroll(app: &Router, login: &str, seed: u8, mode: &str) -> (Ed25519KeyPair, Uuid) {
    enroll_as(app, login, seed, mode, "person").await
}
async fn enroll_as(
    app: &Router,
    login: &str,
    seed: u8,
    mode: &str,
    class: &str,
) -> (Ed25519KeyPair, Uuid) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let public_key = hex::encode(key.public_key().as_ref());
    let (status, challenge) = call(
        app,
        "POST",
        "/devices/challenge",
        Some(login),
        json!({"public_key":public_key}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let challenge: Challenge = serde_json::from_value(challenge).unwrap();
    let proof = Proof::sign(
        challenge.clone(),
        challenge.authority,
        challenge.identity,
        &key,
    )
    .unwrap();
    let mut body = json!(proof);
    body["project_access"] = json!(mode);
    // A person's key sends no class, the shape of every key enrolled before schema 42.
    if class != "person" {
        body["class"] = json!(class);
    }
    let (status, body) = call(app, "POST", "/devices", Some(login), body).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["project_access"], mode);
    (key, challenge.id)
}
async fn grant(app: &Router, login: &str, key: Uuid, project: Uuid, scopes: &[&str]) {
    let (status, body) = try_grant(app, login, key, project, scopes).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
async fn try_grant(
    app: &Router,
    login: &str,
    key: Uuid,
    project: Uuid,
    scopes: &[&str],
) -> (StatusCode, Value) {
    let uri = format!("/devices/{key}/projects/{project}");
    call(app, "PUT", &uri, Some(login), json!({"scopes":scopes})).await
}
async fn token_for(app: &Router, project: Uuid, key: &Ed25519KeyPair, scopes: &[&str]) -> String {
    let (status, body) = issue(app, project, key, scopes).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["access_token"].as_str().unwrap().to_owned()
}
async fn issue(
    app: &Router,
    project: Uuid,
    key: &Ed25519KeyPair,
    scopes: &[&str],
) -> (StatusCode, Value) {
    let (status, body) = call(
        app,
        "POST",
        &format!("/projects/{project}/device-sessions/challenge"),
        None,
        json!({"public_key":hex::encode(key.public_key().as_ref()),"scopes":scopes}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let challenge: SessionChallenge = serde_json::from_value(body["challenge"].clone()).unwrap();
    let owned: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    let proof = SessionProof::sign(
        challenge.clone(),
        body["mac"].as_str().unwrap().to_owned(),
        challenge.authority,
        project,
        &owned,
        key,
    )
    .unwrap();
    let uri = format!("/projects/{project}/device-sessions");
    call(app, "POST", &uri, None, json!(proof)).await
}
async fn project(app: &Router, login: &str, name: &str) -> Uuid {
    let (status, body) = call(app, "POST", "/projects", Some(login), json!({"name":name})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_value(body["id"].clone()).unwrap()
}
async fn member(pool: &PgPool, project: Uuid, identity: Uuid, role: &str) {
    sqlx::query("insert into space_member(space_id,identity_id,role) values($1,$2,$3)")
        .bind(project)
        .bind(identity)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
}
/// A one-block document in `project`, made through the account routes (two events).
async fn document(app: &Router, login: &str, project: Uuid) -> Uuid {
    let (status, body) = call(
        app,
        "POST",
        "/documents",
        Some(login),
        json!({"title":"Plan"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let doc: Uuid = serde_json::from_value(body["id"].clone()).unwrap();
    let root = ulid::Ulid::generate().to_string();
    let block = ulid::Ulid::generate().to_string();
    let metadata = json!({"settings":{"kind":"document"}});
    let uri = format!("/documents/{doc}/metadata");
    assert_eq!(call(app, "POST", &uri, Some(login), metadata).await.0, 200);
    let ops = json!([
        {"type":"NodeCreated","node_id":root,"node_type":"form","pos":"000000","fields":{"label":"Plan"}},
        {"type":"NodeCreated","node_id":block,"node_type":"item","parent_id":root,"pos":"00000000","fields":{"label":"Original"}}
    ]);
    let uri = format!("/documents/{doc}/batch");
    let (status, body) = call(
        app,
        "POST",
        &uri,
        Some(login),
        json!({"base_seq":0,"ops":ops}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let uri = format!("/documents/{doc}/location");
    let (status, body) = call(app, "POST", &uri, Some(login), json!({"space_id":project})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    doc
}
fn reads(project: Uuid, doc: Uuid) -> [String; 2] {
    [
        format!("/projects/{project}/documents/{doc}/events"),
        format!("/projects/{project}/documents/{doc}/verify"),
    ]
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_files_events_and_verification_are_read_inside_its_project_only(pool: PgPool) {
    let runtime = common::RuntimeDatabase::new(pool.clone()).await;
    let app = router(runtime.pool.clone());
    let (_owner, login) = actor(&runtime.pool, "owner").await;
    let p = project(&app, &login, "Reads").await;
    let q = project(&app, &login, "Elsewhere").await;
    let doc = document(&app, &login, p).await;
    let elsewhere = document(&app, &login, q).await;
    let (device, key_id) = enroll(&app, &login, 7, "granted").await;
    grant(
        &app,
        &login,
        key_id,
        p,
        &["events:read", "history:read", "project:read"],
    )
    .await;
    let read = token_for(&app, p, &device, &["events:read", "project:read"]).await;

    // The same answers as the document routes give the same person's login.
    let [events, verify] = reads(p, doc);
    let (status, by_device) = get(&app, &events, &read).await;
    assert_eq!(status, StatusCode::OK, "{by_device}");
    assert_eq!(by_device["items"].as_array().unwrap().len(), 2);
    let (_, by_login) = get(&app, &format!("/documents/{doc}/events"), &login).await;
    assert_eq!(by_device, by_login);
    let (_, paged) = get(&app, &format!("{events}?limit=1"), &read).await;
    assert_eq!(paged["items"].as_array().unwrap().len(), 1, "{paged}");
    let (status, verified) = get(&app, &verify, &read).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["ok"], true);
    let (_, by_login) = get(&app, &format!("/documents/{doc}/verify"), &login).await;
    assert_eq!(verified, by_login);
    // The account login reads the aliases too.
    for uri in reads(p, doc) {
        assert_eq!(code(&app, &uri, &login).await, 200, "{uri}");
    }
    // The document routes themselves still never decrypt a device token.
    for uri in [
        format!("/documents/{doc}/events"),
        format!("/documents/{doc}/verify"),
    ] {
        assert_eq!(code(&app, &uri, &read).await, 401, "{uri}");
    }

    // Another project's file through this project's route: 404, even for its owner.
    for token in [&read, &login] {
        for uri in reads(p, elsewhere) {
            assert_eq!(code(&app, &uri, token).await, 404, "{uri}");
        }
    }
    // The other project's own route is not this token's project.
    for uri in reads(q, elsewhere) {
        assert_eq!(code(&app, &uri, &read).await, 403, "{uri}");
    }
    // No such file, and a project id that is a file id.
    for uri in reads(p, Uuid::new_v4()).into_iter().chain(reads(doc, doc)) {
        let expected = if uri.starts_with(&format!("/projects/{p}/")) {
            404
        } else {
            403
        };
        assert_eq!(code(&app, &uri, &read).await, expected, "{uri}");
    }
    // Scopes are independent: project:read reads the verdict only, events:read the history
    // only, and history:read neither.
    let project_only = token_for(&app, p, &device, &["project:read"]).await;
    assert_eq!(code(&app, &verify, &project_only).await, 200);
    assert_eq!(code(&app, &events, &project_only).await, 403);
    let events_only = token_for(&app, p, &device, &["events:read"]).await;
    assert_eq!(code(&app, &events, &events_only).await, 200);
    assert_eq!(code(&app, &verify, &events_only).await, 403);
    let history = token_for(&app, p, &device, &["history:read"]).await;
    for uri in reads(p, doc) {
        assert_eq!(code(&app, &uri, &history).await, 403, "{uri}");
    }

    // A deleted file is gone from the alias.
    sqlx::query("update document set deleted_at=now() where id=$1")
        .bind(doc)
        .execute(&runtime.owner)
        .await
        .unwrap();
    for token in [&read, &login] {
        for uri in reads(p, doc) {
            assert_eq!(code(&app, &uri, token).await, 404, "{uri}");
        }
    }
    runtime.close().await;
}

async fn expect(app: &Router, token: &str, project: Uuid, doc: Uuid, want: u16) {
    for uri in reads(project, doc) {
        assert_eq!(code(app, &uri, token).await, want, "{uri}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn narrowing_revoking_or_losing_membership_applies_to_the_next_read(pool: PgPool) {
    let runtime = common::RuntimeDatabase::new(pool.clone()).await;
    let app = router(runtime.pool.clone());
    let (_owner, login) = actor(&runtime.pool, "owner").await;
    let (editor, editor_login) = actor(&runtime.pool, "editor").await;
    let p = project(&app, &login, "Changes").await;
    member(&runtime.pool, p, editor, "editor").await;
    let doc = document(&app, &login, p).await;
    let (device, key_id) = enroll(&app, &editor_login, 8, "granted").await;
    grant(
        &app,
        &editor_login,
        key_id,
        p,
        &["events:read", "project:read"],
    )
    .await;
    let read = token_for(&app, p, &device, &["events:read", "project:read"]).await;
    expect(&app, &read, p, doc, 200).await;

    // Removed from the project: the live token reads nothing; re-added, it reads again.
    // A direct file role too: the project gate does not depend on the document role.
    sqlx::query("insert into document_access(document_id,identity_id,role) values($1,$2,'author')")
        .bind(doc)
        .bind(editor)
        .execute(&runtime.owner)
        .await
        .unwrap();
    sqlx::query("delete from space_member where space_id=$1 and identity_id=$2")
        .bind(p)
        .bind(editor)
        .execute(&runtime.pool)
        .await
        .unwrap();
    expect(&app, &read, p, doc, 403).await;
    for uri in reads(p, doc) {
        assert_eq!(code(&app, &uri, &editor_login).await, 403, "{uri}");
    }
    let own = format!("/documents/{doc}/events");
    assert_eq!(
        code(&app, &own, &editor_login).await,
        200,
        "the login still reads it directly"
    );
    member(&runtime.pool, p, editor, "editor").await;
    expect(&app, &read, p, doc, 200).await;

    // Narrowed to project:read: the live token loses the history on its next request and
    // keeps the verdict; narrowed to history:read it loses both; widened again, both work.
    let [events, verify] = reads(p, doc);
    grant(&app, &editor_login, key_id, p, &["project:read"]).await;
    assert_eq!(code(&app, &events, &read).await, 403);
    assert_eq!(code(&app, &verify, &read).await, 200);
    grant(&app, &editor_login, key_id, p, &["history:read"]).await;
    expect(&app, &read, p, doc, 403).await;
    grant(
        &app,
        &editor_login,
        key_id,
        p,
        &["events:read", "project:read"],
    )
    .await;
    expect(&app, &read, p, doc, 200).await;

    // Revoked: refused.
    let uri = format!("/devices/{key_id}/projects/{p}");
    let (status, body) = call(&app, "DELETE", &uri, Some(&editor_login), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    expect(&app, &read, p, doc, 403).await;
    runtime.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn folders_moves_paging_headers_all_keys_and_non_members(pool: PgPool) {
    let runtime = common::RuntimeDatabase::new(pool.clone()).await;
    let app = router(runtime.pool.clone());
    let (owner, login) = actor(&runtime.pool, "owner").await;
    let (_outsider, outsider_login) = actor(&runtime.pool, "outsider").await;
    let p = project(&app, &login, "Nested").await;
    let q = project(&app, &login, "Other").await;
    let folder = |parent: Uuid| {
        let owner_pool = runtime.owner.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("insert into access_space(kind,name,parent_id,created_by) values('folder','Sub',$1,$2) returning id")
                .bind(parent)
                .bind(owner)
                .fetch_one(&owner_pool)
                .await
                .unwrap()
        }
    };
    let (in_p, in_q) = (folder(p).await, folder(q).await);
    let nested = document(&app, &login, in_p).await;
    let elsewhere = document(&app, &login, in_q).await;
    let (device, key_id) = enroll(&app, &login, 9, "granted").await;
    grant(&app, &login, key_id, p, &["events:read", "project:read"]).await;
    let read = token_for(&app, p, &device, &["events:read", "project:read"]).await;

    // A file in a folder under the project is inside it; one under another project is not.
    for uri in reads(p, nested) {
        assert_eq!(code(&app, &uri, &read).await, 200, "{uri}");
    }
    for uri in reads(p, elsewhere) {
        assert_eq!(code(&app, &uri, &read).await, 404, "{uri}");
    }
    // The verdict is never cached, on the alias as on the document route.
    let [events, verify] = reads(p, nested);
    assert_eq!(
        cache_control(&app, &verify, &read).await,
        "private, no-store"
    );
    let own = format!("/documents/{nested}/verify");
    assert_eq!(cache_control(&app, &own, &login).await, "private, no-store");
    // Paging walks the same cursors as the login.
    let (_, first) = get(&app, &format!("{events}?limit=1"), &read).await;
    let (_, mine) = get(&app, &format!("/documents/{nested}/events?limit=1"), &login).await;
    assert_eq!(first, mine);
    let cursor = first["next_cursor"].as_str().expect("a second page");
    let (_, second) = get(&app, &format!("{events}?limit=1&cursor={cursor}"), &read).await;
    let own = format!("/documents/{nested}/events?limit=1&cursor={cursor}");
    assert_eq!(second, get(&app, &own, &login).await.1);
    assert_eq!(second["items"].as_array().unwrap().len(), 1, "{second}");
    assert_ne!(second["items"][0], first["items"][0]);

    // Moved to another project after the token was issued: gone from this route.
    let uri = format!("/documents/{nested}/location");
    let (status, body) = call(&app, "POST", &uri, Some(&login), json!({"space_id":q})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for uri in reads(p, nested) {
        assert_eq!(code(&app, &uri, &read).await, 404, "{uri}");
    }
    for uri in reads(q, nested) {
        assert_eq!(code(&app, &uri, &read).await, 403, "{uri}");
    }

    // A non-member login learns nothing: an existing file and a random id look the same.
    for doc in [elsewhere, Uuid::new_v4()] {
        for uri in reads(q, doc) {
            assert_eq!(code(&app, &uri, &outsider_login).await, 403, "{uri}");
        }
    }

    // An `all` key (the mode keys had before schema 40) reads the verdict without a grant,
    // but `all` mode never covers events:read: no session, and no history with project:read.
    let (all, _) = enroll(&app, &login, 10, "all").await;
    let wide = token_for(&app, q, &all, &["project:read"]).await;
    let [events_q, verify_q] = reads(q, elsewhere);
    assert_eq!(code(&app, &verify_q, &wide).await, 200);
    assert_eq!(code(&app, &events_q, &wide).await, 403);
    for scopes in [&["events:read"][..], &["events:read", "project:read"]] {
        let (status, body) = issue(&app, q, &all, scopes).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{scopes:?}: {body}");
    }
    runtime.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn events_read_is_explicit_for_a_persons_key_and_widens_no_existing_grant(pool: PgPool) {
    let runtime = common::RuntimeDatabase::new(pool.clone()).await;
    let app = router(runtime.pool.clone());
    let (_owner, login) = actor(&runtime.pool, "owner").await;
    let p = project(&app, &login, "Explicit").await;
    let doc = document(&app, &login, p).await;
    let [events, verify] = reads(p, doc);

    // A key granted project:read before this scope existed gains nothing.
    let (device, key_id) = enroll(&app, &login, 11, "granted").await;
    grant(&app, &login, key_id, p, &["history:read", "project:read"]).await;
    for scopes in [&["events:read"][..], &["events:read", "project:read"][..]] {
        let (status, body) = issue(&app, p, &device, scopes).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{scopes:?}: {body}");
    }
    let read = token_for(&app, p, &device, &["project:read"]).await;
    assert_eq!(code(&app, &events, &read).await, 403);
    assert_eq!(code(&app, &verify, &read).await, 200);

    // Granted explicitly, the next issuance reads the history; the old token still does not.
    grant(
        &app,
        &login,
        key_id,
        p,
        &["events:read", "history:read", "project:read"],
    )
    .await;
    let history = token_for(&app, p, &device, &["events:read"]).await;
    assert_eq!(code(&app, &events, &history).await, 200);
    assert_eq!(code(&app, &events, &read).await, 403);

    // It is a person's scope: an AI agent's key can never hold it, alone or beside content:read.
    let (_, agent_key) = enroll_as(&app, &login, 12, "granted", "agent").await;
    for scopes in [&["events:read"][..], &["content:read", "events:read"][..]] {
        let (status, body) = try_grant(&app, &login, agent_key, p, scopes).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{scopes:?}: {body}");
    }
    runtime.close().await;
}

/// A token with any claims, as a holder of the service key could mint: only the database's
/// key, grant and generation checks stand between it and the route.
async fn forged(
    pool: &PgPool,
    identity: Uuid,
    key: Uuid,
    project: Uuid,
    scopes: &[&str],
) -> String {
    let generation: i64 = sqlx::query_scalar("select session_generation from identity where id=$1")
        .bind(identity)
        .fetch_one(pool)
        .await
        .unwrap();
    token::mint_project_device(
        &KEY,
        &DeviceClaims {
            identity,
            key,
            project,
            session: Uuid::new_v4(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            generation,
        },
        3600,
    )
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn all_mode_never_reaches_events_on_the_request_path_and_scopes_stay_apart(pool: PgPool) {
    let runtime = common::RuntimeDatabase::new(pool.clone()).await;
    let app = router(runtime.pool.clone());
    let (owner, login) = actor(&runtime.pool, "owner").await;
    let p = project(&app, &login, "Request path").await;
    let doc = document(&app, &login, p).await;
    let [events, verify] = reads(p, doc);

    // An all-mode person key with no grant: a forged events:read token is refused by the
    // database check on every request; an explicit grant opens it, also while in all mode.
    let (all, all_id) = enroll(&app, &login, 13, "all").await;
    let token = forged(&runtime.pool, owner, all_id, p, &["events:read"]).await;
    assert_eq!(code(&app, &events, &token).await, 403);
    grant(&app, &login, all_id, p, &["events:read"]).await;
    assert_eq!(code(&app, &events, &token).await, 200);
    let issued = token_for(&app, p, &all, &["events:read"]).await;
    assert_eq!(code(&app, &events, &issued).await, 200);
    // The other scopes still come from all mode, but not in one session with events:read
    // (the whole set is checked one way, and it fails closed).
    assert_eq!(
        code(
            &app,
            &verify,
            &token_for(&app, p, &all, &["project:read"]).await
        )
        .await,
        200
    );
    let (status, _) = issue(&app, p, &all, &["events:read", "project:read"]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An agent key in all mode: no issuance, and a forged token is refused. The row is set
    // directly: the API no longer lets an agent key into all mode, but older rows may be.
    let (agent, agent_id) = enroll_as(&app, &login, 14, "granted", "agent").await;
    sqlx::query("update device_key_access set project_access='all' where key_id=$1")
        .bind(agent_id)
        .execute(&runtime.owner)
        .await
        .unwrap();
    let (status, _) = issue(&app, p, &agent, &["events:read"]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let token = forged(&runtime.pool, owner, agent_id, p, &["events:read"]).await;
    assert_eq!(code(&app, &events, &token).await, 403);

    // events:read reads the history and nothing else.
    let (person, person_id) = enroll(&app, &login, 15, "granted").await;
    grant(&app, &login, person_id, p, &["events:read"]).await;
    let only = token_for(&app, p, &person, &["events:read"]).await;
    assert_eq!(code(&app, &events, &only).await, 200);
    for uri in [
        verify,
        format!("/projects/{p}/files"),
        format!("/projects/{p}/activity"),
        format!("/projects/{p}/history/refs"),
    ] {
        assert_eq!(code(&app, &uri, &only).await, 403, "{uri}");
    }
    runtime.close().await;
}
