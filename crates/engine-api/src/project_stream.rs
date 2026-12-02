//! `GET /projects/{id}/stream`: one Server-Sent Events feed of every live file's events in a
//! project, resumable without loss (backlog B5, docs/PROJECT-REVISION.md).
//!
//! The position in a project is a vector of per-file sequences, not one number: files have
//! their own chains and no global order. The stream therefore sends its position as a
//! separate `cursor` frame whose SSE `id` is the whole vector. Event frames carry no `id`, so
//! a reconnecting client (an `EventSource` too) sends the last cursor as `Last-Event-ID` and
//! gets every event after it. Events after that cursor may arrive twice; a client keeps the
//! highest seq it applied per file and skips repeats.
//!
//! Live events come through the per-file channels of [`crate::stream::Subscriptions`] (and so
//! across replicas when fan-out is on); a gap or a lagging channel is read from storage. Every
//! [`RECHECK_SECS`] the login and project role are checked again and the file set is re-read:
//! a file that joined is sent from its first event, a file that left gets a `removed` frame,
//! and any file whose head is past the cursor is read from storage.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use engine_shared::{DocumentId, Event};
use futures::stream::{self, BoxStream, SelectAll, StreamExt};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::broadcast::{error::RecvError, Receiver};
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::stream::{to_sse_event, RECHECK_SECS};
use crate::AppState;

const PAGE: i64 = 100;
const VERSION: u8 = 1;

pub fn router() -> Router<AppState> {
    Router::new().route("/projects/{id}/stream", get(project_stream))
}

/// The cursor token: base64url without padding of a version byte, then for each file with a
/// seq above 0, in id byte order, its 16 UUID bytes and the seq as an unsigned LEB128.
/// A file absent from the token is at seq 0.
pub(crate) fn encode(cursor: &BTreeMap<Uuid, i64>) -> String {
    let mut bytes = vec![VERSION];
    for (document, seq) in cursor.iter().filter(|(_, seq)| **seq > 0) {
        bytes.extend_from_slice(document.as_bytes());
        let mut rest = *seq as u64;
        loop {
            let low = (rest & 0x7f) as u8;
            rest >>= 7;
            if rest == 0 {
                bytes.push(low);
                break;
            }
            bytes.push(low | 0x80);
        }
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The inverse of [`encode`]; `None` for anything it would not have written.
pub(crate) fn decode(token: &str) -> Option<BTreeMap<Uuid, i64>> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .ok()?;
    let (&version, mut rest) = bytes.split_first()?;
    if version != VERSION {
        return None;
    }
    let mut cursor = BTreeMap::new();
    let mut last: Option<Uuid> = None;
    while !rest.is_empty() {
        let (id, tail) = rest.split_at_checked(16)?;
        let document = Uuid::from_slice(id).ok()?;
        if last.is_some_and(|l| l >= document) {
            return None;
        }
        let (mut seq, mut shift, mut used) = (0u64, 0u32, 0);
        loop {
            let byte = *tail.get(used)?;
            used += 1;
            if shift > 56 || (byte == 0 && used > 1) {
                return None;
            }
            seq |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        let seq = i64::try_from(seq).ok().filter(|s| *s > 0)?;
        cursor.insert(document, seq);
        if cursor.len() > engine_core::repository::MAX_FILES {
            return None;
        }
        last = Some(document);
        rest = &tail[used..];
    }
    Some(cursor)
}

#[derive(Debug, Deserialize)]
struct StreamParams {
    /// A cursor token; `Last-Event-ID` is read when this is absent.
    #[serde(default)]
    since: Option<String>,
}

type Live = BoxStream<'static, (Uuid, Result<Arc<Event>, RecvError>)>;

fn live(document: Uuid, receiver: Receiver<Arc<Event>>) -> Live {
    stream::unfold(receiver, move |mut receiver| async move {
        match receiver.recv().await {
            Err(RecvError::Closed) => None,
            item => Some(((document, item), receiver)),
        }
    })
    .boxed()
}

/// Live, readable, unsealed files of the project with their head seqs.
async fn files(
    pool: &PgPool,
    project: Uuid,
    person: Uuid,
) -> Result<BTreeMap<Uuid, i64>, ApiError> {
    let mut db = pool.acquire().await?;
    Ok(crate::projects::heads(&mut db, project, person)
        .await?
        .into_iter()
        .filter(|row| !row.1)
        .map(|row| (row.0, row.2))
        .collect())
}

struct Feed {
    state: AppState,
    auth: AuthContext,
    project: Uuid,
    /// The last seq sent per file.
    cursor: BTreeMap<Uuid, i64>,
    /// Ranges to read from storage: a file, through this seq (`i64::MAX`: to its head).
    backlog: VecDeque<(Uuid, i64)>,
    ready: VecDeque<SseEvent>,
    receivers: SelectAll<Live>,
    tick: tokio::time::Interval,
    /// A cursor frame is owed: events were sent, or the file set changed, since the last.
    owed: bool,
}

impl Feed {
    /// The next frame, or `None` to end the stream (a storage failure, a lost login or role).
    async fn next(&mut self) -> Option<SseEvent> {
        loop {
            if let Some(frame) = self.ready.pop_front() {
                return Some(frame);
            }
            if let Some(&(document, to)) = self.backlog.front() {
                let Some(&seq) = self.cursor.get(&document) else {
                    self.backlog.pop_front();
                    continue;
                };
                if seq >= to {
                    self.backlog.pop_front();
                    continue;
                }
                let page = engine_core::log::read_range_page(
                    &self.state.pool,
                    DocumentId(document),
                    seq + 1,
                    to,
                    PAGE,
                )
                .await
                .ok()?;
                if page.len() < PAGE as usize {
                    self.backlog.pop_front();
                }
                for event in page {
                    self.send(event);
                }
                continue;
            }
            if self.owed {
                self.owed = false;
                let token = encode(&self.cursor);
                return Some(
                    SseEvent::default()
                        .event("cursor")
                        .id(token.clone())
                        .json_data(json!({ "cursor": token }))
                        .ok()?,
                );
            }
            let wake = tokio::select! {
                Some((document, item)) = self.receivers.next(), if !self.receivers.is_empty() => {
                    Some((document, item))
                }
                _ = self.tick.tick() => None,
            };
            let Some((document, item)) = wake else {
                if !self.recheck().await {
                    return None;
                }
                return Some(SseEvent::default().comment("check"));
            };
            let Some(&seq) = self.cursor.get(&document) else {
                continue;
            };
            match item {
                Ok(event) if event.seq <= seq => {}
                Ok(event) if event.seq == seq + 1 => self.send((*event).clone()),
                // A gap, or a channel that dropped events: read them from storage.
                Ok(event) => self.backlog.push_back((document, event.seq)),
                Err(_) => self.backlog.push_back((document, i64::MAX)),
            }
        }
    }

    fn send(&mut self, event: Event) {
        let Some(seq) = self.cursor.get_mut(&event.document_id.0) else {
            return;
        };
        if event.seq != *seq + 1 {
            return;
        }
        *seq = event.seq;
        self.owed = true;
        self.ready
            .push_back(to_sse_event(event).unwrap_or_else(|never| match never {}));
    }

    /// Check the login and role again and re-read the file set. `false` ends the stream.
    async fn recheck(&mut self) -> bool {
        let pool = &self.state.pool;
        if crate::auth::store::ensure_bound_session(
            pool,
            self.auth.identity_id,
            self.auth.session_generation,
            self.auth.session_id,
        )
        .await
        .is_err()
        {
            return false;
        }
        let Ok(mut db) = pool.acquire().await else {
            return false;
        };
        if crate::projects::require(&mut db, self.project, self.auth.identity_id)
            .await
            .is_err()
        {
            return false;
        }
        drop(db);
        let Ok(heads) = files(pool, self.project, self.auth.identity_id).await else {
            return false;
        };
        let gone: Vec<Uuid> = self
            .cursor
            .keys()
            .filter(|d| !heads.contains_key(d))
            .copied()
            .collect();
        for document in gone {
            self.cursor.remove(&document);
            self.owed = true;
            if let Ok(frame) = SseEvent::default()
                .event("removed")
                .json_data(json!({ "document_id": document }))
            {
                self.ready.push_back(frame);
            }
        }
        for (&document, &head) in &heads {
            if !self.cursor.contains_key(&document) {
                // A file that cannot be subscribed now is tried again on the next check.
                let Some(receiver) = self.state.subscriptions.subscribe(DocumentId(document))
                else {
                    continue;
                };
                self.receivers.push(live(document, receiver));
                self.cursor.insert(document, 0);
                self.owed = true;
            }
            if head > self.cursor[&document] {
                self.backlog.push_back((document, head));
            }
        }
        true
    }
}

/// Subscribe to every live file's events of a project, from a cursor (`since` or
/// `Last-Event-ID`) or, without one, from now. Account logins only, as for file streams.
async fn project_stream(
    State(state): State<AppState>,
    Path(project): Path<Uuid>,
    Query(params): Query<StreamParams>,
    auth: AuthContext,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut db = state.pool.acquire().await?;
    crate::projects::require(&mut db, project, auth.identity_id).await?;
    drop(db);
    let token = match params.since {
        Some(since) => Some(since),
        None => headers
            .get("last-event-id")
            .map(|v| v.to_str().map(str::to_owned))
            .transpose()
            .map_err(|_| bad("Invalid Last-Event-ID"))?,
    };
    let since = token
        .map(|t| decode(&t).ok_or_else(|| bad("Invalid project stream cursor")))
        .transpose()?;

    // Subscribe before pinning the heads, so no append falls between backfill and live.
    let mut receivers = SelectAll::new();
    for document in files(&state.pool, project, auth.identity_id)
        .await?
        .into_keys()
    {
        let receiver = state
            .subscriptions
            .subscribe(DocumentId(document))
            .ok_or(ApiError::RateLimited { retry_after: 5 })?;
        receivers.push(live(document, receiver));
    }
    let heads = files(&state.pool, project, auth.identity_id).await?;
    let (mut cursor, mut backlog, mut ready) = (BTreeMap::new(), VecDeque::new(), VecDeque::new());
    for (&document, &head) in &heads {
        let start = since
            .as_ref()
            .map_or(head, |s| s.get(&document).copied().unwrap_or(0));
        if start > head {
            return Err(bad("Resume position is outside document history"));
        }
        // A file that joined between the two reads (rare) is caught up by the backlog and checks.
        state.subscriptions.note(DocumentId(document), head);
        cursor.insert(document, start);
        if start < head {
            backlog.push_back((document, head));
        }
    }
    for document in since.iter().flat_map(|s| s.keys()) {
        if !heads.contains_key(document) {
            ready.push_back(
                SseEvent::default()
                    .event("removed")
                    .json_data(json!({ "document_id": document }))
                    .map_err(|e| ApiError::Internal(e.to_string()))?,
            );
        }
    }
    ready.push_front(SseEvent::default().comment("connected"));
    let period = Duration::from_secs(RECHECK_SECS);
    let feed = Feed {
        state,
        auth,
        project,
        cursor,
        backlog,
        ready,
        receivers,
        tick: tokio::time::interval_at(tokio::time::Instant::now() + period, period),
        owed: true,
    };
    let frames = stream::unfold(feed, |mut feed| async move {
        feed.next()
            .await
            .map(|frame| (Ok::<_, Infallible>(frame), feed))
    });
    let mut response = Sse::new(frames)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(30))
                .text("keepalive"),
        )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache, no-transform"),
    );
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        header::HeaderValue::from_static("no"),
    );
    Ok(response)
}

fn bad(reason: &str) -> ApiError {
    ApiError::BadRequest {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_tokens_round_trip_and_refuse_anything_else() {
        let mut cursor = BTreeMap::new();
        assert_eq!(encode(&cursor), "AQ");
        assert_eq!(decode("AQ"), Some(BTreeMap::new()));
        cursor.insert(Uuid::from_bytes([2; 16]), 300);
        cursor.insert(Uuid::from_bytes([1; 16]), 1);
        cursor.insert(Uuid::from_bytes([3; 16]), i64::MAX);
        cursor.insert(Uuid::from_bytes([4; 16]), 0);
        let token = encode(&cursor);
        cursor.remove(&Uuid::from_bytes([4; 16]));
        assert_eq!(decode(&token), Some(cursor));
        let raw = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let one = [1u8; 16];
        for wrong in [
            String::new(),
            "AQ=".into(),
            raw(&[2]),
            raw(&[[1].as_slice(), &one].concat()),
            raw(&[[1].as_slice(), &one, &[0]].concat()),
            raw(&[[1].as_slice(), &one, &[0x81, 0]].concat()),
            raw(&[[1].as_slice(), &one, &[5], &one, &[6]].concat()),
            raw(&[[1].as_slice(), &one, &[0xff; 10]].concat()),
        ] {
            assert_eq!(decode(&wrong), None, "{wrong}");
        }
    }
}
