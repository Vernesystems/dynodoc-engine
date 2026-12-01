//! `dynodoc login` (browser-assisted CLI device login) through the real router and the restricted
//! database login: approve, deny, expire, a second login with the same key, and agent keys.
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use engine_api::{
    app,
    auth::{cli_login::canonical_message, store, token, AuthConfig},
    AppState,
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
async fn actor(pool: &PgPool, name: &str) -> (Uuid, String) {
    let id = store::upsert_identity(pool, &format!("{name}@example.test"), None)
        .await
        .unwrap()
        .id
        .0;
    (id, token::mint(&KEY, id, 3600).unwrap())
}
async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(bearer) = bearer {
        request = request.header("authorization", format!("Bearer {bearer}"));
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(serde_json::to_vec(&body).unwrap())
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// What the CLI holds after `start`: its key and the answer.
struct Started {
    key: Ed25519KeyPair,
    public_key: String,
    body: Value,
}
async fn start(app: &Router, seed: u8, class: Option<&str>) -> (StatusCode, Started) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let public_key = hex::encode(key.public_key().as_ref());
    let mut body = json!({"public_key": public_key, "label": "test laptop"});
    if let Some(class) = class {
        body["class"] = json!(class);
    }
    let (status, body) = call(app, "POST", "/auth/cli-login/start", None, body).await;
    (
        status,
        Started {
            key,
            public_key,
            body,
        },
    )
}
async fn poll(app: &Router, started: &Started) -> (StatusCode, Value) {
    let challenge = started.body["challenge"].as_str().unwrap();
    let signature = hex::encode(
        started
            .key
            .sign(&canonical_message(challenge, &started.public_key))
            .as_ref(),
    );
    call(
        app,
        "POST",
        "/auth/cli-login/poll",
        None,
        json!({"device_code": started.body["device_code"], "signature": signature}),
    )
    .await
}
async fn decide(
    app: &Router,
    login: &str,
    started: &Started,
    decision: &str,
    all: bool,
) -> (StatusCode, Value) {
    call(
        app,
        "POST",
        "/auth/cli-login/approve",
        Some(login),
        json!({"user_code": started.body["user_code"], "decision": decision, "all_projects": all}),
    )
    .await
}
async fn lookup(app: &Router, login: &str, started: &Started) -> (StatusCode, Value) {
    let code = started.body["user_code"].as_str().unwrap();
    call(
        app,
        "GET",
        &format!("/auth/cli-login/lookup?code={code}"),
        Some(login),
        Value::Null,
    )
    .await
}

#[sqlx::test(migrations = "../../migrations")]
async fn approve_deny_expire_and_a_second_login_with_the_same_key(pool: PgPool) {
    let runtime = common::RuntimeDatabase::new(pool.clone()).await;
    let app = router(runtime.pool.clone());
    let (alice, login) = actor(&runtime.pool, "alice").await;

    // Approve: the page shows the fingerprint the terminal prints; polling enrols a person key.
    let (status, first) = start(&app, 1, None).await;
    assert_eq!(status, StatusCode::OK, "{}", first.body);
    assert_eq!(poll(&app, &first).await.1["status"], "pending");
    let (status, shown) = lookup(&app, &login, &first).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown["class"], "person");
    assert_eq!(
        shown["fingerprint"],
        engine_api::auth::cli_login::key_fingerprint(&first.public_key)
    );
    let (status, decided) = decide(&app, &login, &first, "approve", true).await;
    assert_eq!(
        (status, decided["class"].as_str()),
        (StatusCode::OK, Some("person"))
    );
    let (status, done) = poll(&app, &first).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["status"], "approved");
    assert_eq!(done["identity_id"], json!(alice));
    assert_eq!(done["project_access"], "all");
    assert_eq!(done["class"], "person");
    assert!(done.get("reused").is_none());
    let key_id = done["key_id"].clone();
    // Consumed once: the same device code never answers again.
    assert_eq!(poll(&app, &first).await.0, StatusCode::UNAUTHORIZED);

    // A second login with the same key is confirmed, not refused, and never widens the key.
    let (status, again) = start(&app, 1, None).await;
    assert_eq!(status, StatusCode::OK, "{}", again.body);
    decide(&app, &login, &again, "approve", false).await;
    let (status, done) = poll(&app, &again).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(
        (done["key_id"].clone(), done["reused"].clone()),
        (key_id.clone(), json!(true))
    );
    assert_eq!(done["project_access"], "all");
    let keys: i64 =
        sqlx::query_scalar("select count(*) from device_signing_key where identity_id=$1")
            .bind(alice)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(keys, 1);

    // Deny: the terminal is told, nothing is enrolled.
    let (_, denied) = start(&app, 2, None).await;
    assert_eq!(
        decide(&app, &login, &denied, "deny", false).await.1["status"],
        "denied"
    );
    assert_eq!(poll(&app, &denied).await.0, StatusCode::FORBIDDEN);
    assert_eq!(lookup(&app, &login, &denied).await.0, StatusCode::NOT_FOUND);

    // Expire: neither the page nor the terminal can use the code afterwards.
    let (_, late) = start(&app, 3, None).await;
    sqlx::query(
        "update cli_login_request set expires_at=now() - interval '1 second' where user_code=$1",
    )
    .bind(late.body["user_code"].as_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(lookup(&app, &login, &late).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        decide(&app, &login, &late, "approve", false).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(poll(&app, &late).await.0, StatusCode::UNAUTHORIZED);

    // Another account cannot take over a key by approving a login with it.
    let (_, bob) = actor(&runtime.pool, "bob").await;
    let (_, stolen) = start(&app, 1, None).await;
    decide(&app, &bob, &stolen, "approve", true).await;
    let (status, refused) = poll(&app, &stolen).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");

    // A revoked key is refused before anyone is asked to approve it.
    let (status, _) = call(
        &app,
        "POST",
        &format!("/devices/{}/revoke", key_id.as_str().unwrap()),
        Some(&login),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, revoked) = start(&app, 1, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{}", revoked.body);
    runtime.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_key_from_the_cli_reads_nothing_until_its_person_grants_a_project(pool: PgPool) {
    let runtime = common::RuntimeDatabase::new(pool.clone()).await;
    let app = router(runtime.pool.clone());
    let (_, login) = actor(&runtime.pool, "carol").await;
    let (status, project) = call(
        &app,
        "POST",
        "/projects",
        Some(&login),
        json!({"name": "Agent target"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{project}");
    let project = project["id"].as_str().unwrap().to_owned();

    assert_eq!(
        start(&app, 7, Some("robot")).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, agent) = start(&app, 7, Some("agent")).await;
    assert_eq!(status, StatusCode::OK, "{}", agent.body);
    assert_eq!(lookup(&app, &login, &agent).await.1["class"], "agent");
    // The account-wide mode is never stored for an agent key, whatever the form sent.
    decide(&app, &login, &agent, "approve", true).await;
    let (status, done) = poll(&app, &agent).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(
        (done["class"].as_str(), done["project_access"].as_str()),
        (Some("agent"), Some("granted"))
    );
    let key = done["key_id"].as_str().unwrap().to_owned();
    let grants: i64 =
        sqlx::query_scalar("select count(*) from device_key_project_grant where key_id=$1::uuid")
            .bind(&key)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(grants, 0, "enrolled with no project");
    // Only the content scopes, and only through the person's explicit grant.
    let grant = format!("/devices/{key}/projects/{project}");
    let person_scope = json!({"scopes": ["history:write"]});
    assert_eq!(
        call(&app, "PUT", &grant, Some(&login), person_scope)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let read = json!({"scopes": ["content:read"]});
    assert_eq!(
        call(&app, "PUT", &grant, Some(&login), read).await.0,
        StatusCode::OK
    );

    // The same key cannot come back as a person's key (or the other way round).
    let (_, as_person) = start(&app, 7, None).await;
    decide(&app, &login, &as_person, "approve", false).await;
    let (status, refused) = poll(&app, &as_person).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    // ...but a second `login --agent` with it is confirmed.
    let (_, again) = start(&app, 7, Some("agent")).await;
    decide(&app, &login, &again, "approve", false).await;
    let (status, done) = poll(&app, &again).await;
    assert_eq!(
        (status, done["reused"].clone(), done["key_id"].as_str()),
        (StatusCode::OK, json!(true), Some(key.as_str()))
    );
    runtime.close().await;
}
