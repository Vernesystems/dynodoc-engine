//! SQLite local history with immutable content, verified commits and transactional
//! ref CAS. No remote permissions or automatic native-file writes are implied.

use super::{
    archive, historical_diff, recovery, state_export, Commit, Error, Head, SignedCommit,
    MAX_ANCESTORS, MAX_COMMIT_BYTES,
};
use crate::{
    materializer::DocumentState,
    shared_checkpoint::{self, typed, Address, Limits, ObjectStore, WriteStats},
};
use engine_shared::DocumentId;
use ring::signature::Ed25519KeyPair;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    SqliteConnection, SqlitePool,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    time::Duration,
};

mod collector;
mod compact;
mod horizon_apply;
mod horizon_plan;
mod pack;
mod retention;
mod storage;
pub use collector::{GcApplyOptions, GcReport};
pub use compact::{CompactOptions, CompactReport, MAX_BATCH_OBJECTS};
pub use horizon_apply::{
    ApplyReport, RehydrateReport, RemoteSkeletonReport, StoredHorizon, VerifyReport,
};
pub use retention::{GcPlan, GcPlanOptions, Physical};
pub use storage::{
    StorageLimits, StorageUsage, HORIZON_SCHEMA_VERSION, SCHEMA_VERSION, ZK_SCHEMA_VERSION,
};

const SCHEMA: &str = "
create table if not exists local_meta(singleton integer primary key check(singleton=1), version integer not null, project text not null);
create table if not exists objects(document text not null,address text not null,bytes blob not null check(length(bytes) between 1 and 1048576),primary key(document,address));
create table if not exists commits(address text primary key,body blob not null check(length(body)<=1049600),height integer not null check(height>=0));
create table if not exists refs(name text primary key,head text not null references commits(address),generation integer not null check(generation>0));
create trigger if not exists objects_no_update before update on objects begin select raise(abort,'immutable object'); end;
create trigger if not exists objects_no_delete before delete on objects begin select raise(abort,'immutable object'); end;
create trigger if not exists commits_no_update before update on commits begin select raise(abort,'immutable commit'); end;
create trigger if not exists commits_no_delete before delete on commits begin select raise(abort,'immutable commit'); end;
";

#[derive(Clone)]
pub struct LocalRepository {
    pool: SqlitePool,
    project: uuid::Uuid,
    /// Local schema this handle opened: 3 after a writable open (which upgrades),
    /// 1 to 3 for a read-only open, which never upgrades anything.
    schema: i64,
    /// Connection settings, reused to open private read-only planning connections.
    options: SqliteConnectOptions,
}

/// Transfer inventory uses stable keyset cursors. Object bytes are always scoped
/// by document, including when the same content occurs in several project files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectKey {
    pub document: DocumentId,
    pub address: Address,
}

pub struct ObjectPacket {
    pub key: ObjectKey,
    pub bytes: Vec<u8>,
}

/// Pinned local original document base for `zk_delta_only` sync. Original files and any
/// objects tracked in `local_only_objects` are strictly excluded from remote transfers.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalBasePin {
    pub document: DocumentId,
    pub local_path: String,
    pub base_manifest_root: String,
    pub base_object: Option<Address>,
    pub local_only: bool,
    pub pinned_at: i64,
}

async fn ensure_zk_schema(tx: &mut SqliteConnection) -> Result<(), Error> {
    let version: i64 = sqlx::query_scalar("select version from local_meta where singleton=1")
        .fetch_one(&mut *tx)
        .await?;
    if version < HORIZON_SCHEMA_VERSION {
        storage::upgrade_horizons(&mut *tx).await?;
    }
    if version < ZK_SCHEMA_VERSION {
        storage::upgrade_zk(&mut *tx).await?;
    }
    Ok(())
}

struct Store<'a> {
    connection: &'a mut SqliteConnection,
    read_budget: Option<Limits>,
    /// Schema 3 rows carry a codec and a logical size; earlier rows are identity.
    packed: bool,
}
impl ObjectStore for Store<'_> {
    async fn put(
        &mut self,
        document: DocumentId,
        address: &Address,
        bytes: &[u8],
    ) -> Result<bool, shared_checkpoint::Error> {
        shared_checkpoint::validate_stored(address, bytes)?;
        // The address and every quota are about `bytes`; only the row differs.
        let query = if !self.packed {
            sqlx::query("insert into objects(document,address,bytes) values(?,?,?) on conflict(document,address) do nothing")
                .bind(document.0.to_string()).bind(address.as_str()).bind(bytes.to_vec())
        } else if let Some(stored) = pack::pack(bytes) {
            sqlx::query("insert into objects(document,address,bytes,codec,size) values(?,?,?,1,?) on conflict(document,address) do nothing")
                .bind(document.0.to_string()).bind(address.as_str()).bind(stored).bind(bytes.len() as i64)
        } else {
            sqlx::query("insert into objects(document,address,bytes,codec,size) values(?,?,?,0,?) on conflict(document,address) do nothing")
                .bind(document.0.to_string()).bind(address.as_str()).bind(bytes.to_vec()).bind(bytes.len() as i64)
        };
        let inserted = query
            .execute(&mut *self.connection)
            .await
            .map_err(storage::object_error)?
            .rows_affected()
            == 1;
        if !inserted && self.get(document, address).await? != bytes {
            return Err(shared_checkpoint::Error::HashMismatch);
        }
        Ok(inserted)
    }
    async fn get(
        &mut self,
        document: DocumentId,
        address: &Address,
    ) -> Result<Vec<u8>, shared_checkpoint::Error> {
        if self.read_budget.is_some_and(|limit| limit.max_objects == 0) {
            return Err(shared_checkpoint::Error::Limit("objects"));
        }
        let (stored, codec, size): (Vec<u8>, i64, Option<i64>) = sqlx::query_as(if self.packed {
            "select bytes,codec,size from objects where document=? and address=? and length(bytes)<=1048576"
        } else {
            "select bytes,0,null from objects where document=? and address=? and length(bytes)<=1048576"
        })
        .bind(document.0.to_string())
        .bind(address.as_str())
        .fetch_optional(&mut *self.connection)
        .await?
        .ok_or_else(|| shared_checkpoint::Error::Missing(address.as_str().into()))?;
        // Logical bytes from here on: the budget, the hash and the caller all see
        // exactly what was written, whatever the row stores.
        let bytes = pack::unpack(codec, stored, size)?;
        if let Some(budget) = &mut self.read_budget {
            budget.consume(bytes.len())?;
        }
        shared_checkpoint::validate_stored(address, &bytes)?;
        Ok(bytes)
    }
}

fn decode_commit(
    bytes: &[u8],
    expected: &Address,
    project: uuid::Uuid,
) -> Result<SignedCommit, Error> {
    if bytes.len() > MAX_COMMIT_BYTES + 1024 {
        return Err(Error::Limit("commit envelope bytes"));
    }
    let signed: SignedCommit = serde_json::from_slice(bytes)?;
    if signed.commit.project != project
        || signed.verify()? != *expected
        || serde_json::to_vec(&signed)? != bytes
    {
        return Err(Error::Invalid("stored commit address, scope or encoding"));
    }
    Ok(signed)
}

/// A stored body, or [`Error::HistoryPruned`] when a horizon released it (schema 4),
/// or [`Error::Missing`].
async fn load_commit(
    connection: &mut SqliteConnection,
    project: uuid::Uuid,
    address: &Address,
) -> Result<(SignedCommit, i64), Error> {
    let row: Option<(Vec<u8>, i64)> =
        sqlx::query_as("select body,height from commits where address=? and length(body)<=1049600")
            .bind(address.as_str())
            .fetch_optional(&mut *connection)
            .await?;
    let Some((bytes, height)) = row else {
        return Err(horizon_apply::pruned(connection, address)
            .await?
            .unwrap_or_else(|| Error::Missing(address.clone())));
    };
    Ok((decode_commit(&bytes, address, project)?, height))
}

pub struct LocalCommitLoader<'a> {
    pub connection: &'a mut SqliteConnection,
    pub project: uuid::Uuid,
}

impl<'a> crate::repository::log::CommitLoader for LocalCommitLoader<'a> {
    async fn load(
        &mut self,
        address: &Address,
    ) -> Result<crate::repository::log::LoadedEnvelope, Error> {
        let (bytes, _height): (Vec<u8>, i64) = sqlx::query_as(
            "select body,height from commits where address=? and length(body)<=1049600",
        )
        .bind(address.as_str())
        .fetch_optional(&mut *self.connection)
        .await?
        .ok_or_else(|| Error::Missing(address.clone()))?;
        let signed = decode_commit(&bytes, address, self.project)?;
        Ok(crate::repository::log::LoadedEnvelope {
            signed,
            bytes: bytes.len(),
        })
    }
}

async fn load_recovery_plan(
    connection: &mut SqliteConnection,
    project: uuid::Uuid,
    kind: recovery::Kind,
    source: &Address,
    onto: &Address,
    mainline: Option<&Address>,
) -> Result<recovery::Plan, Error> {
    let source = load_commit(connection, project, source).await?.0;
    let onto = load_commit(connection, project, onto).await?.0;
    let mainline = match (mainline, source.commit.parents.as_slice()) {
        (Some(chosen), parents) if parents.contains(chosen) => Some(chosen),
        (Some(_), _) => return Err(Error::Invalid("recovery mainline is not a source parent")),
        (None, []) => None,
        (None, [parent]) => Some(parent),
        (None, _) => {
            return Err(Error::Invalid(
                "merge recovery requires an explicit mainline",
            ))
        }
    };
    let parent = match mainline {
        Some(address) => Some(load_commit(connection, project, address).await?.0),
        None => None,
    };
    recovery::plan(
        kind,
        &source.commit,
        &onto.commit,
        parent.as_ref().map(|p| &p.commit),
    )
}

/// Ancestry (parents only) of `head`, bounded by commit count and bytes.
async fn collect_ancestors(
    connection: &mut SqliteConnection,
    project: uuid::Uuid,
    head: &Address,
) -> Result<BTreeMap<Address, Vec<Address>>, Error> {
    let mut queue = VecDeque::from([head.clone()]);
    let mut found = BTreeMap::new();
    let mut bytes = 64 * 1024 * 1024usize;
    while let Some(address) = queue.pop_front() {
        if found.contains_key(&address) {
            continue;
        }
        if found.len() == MAX_ANCESTORS {
            return Err(Error::Limit("ancestor count"));
        }
        let parents = match load_commit(connection, project, &address).await {
            Ok((commit, _)) => {
                bytes = bytes
                    .checked_sub(commit.commit.bytes()?.len())
                    .ok_or(Error::Limit("ancestor bytes"))?;
                commit.commit.parents
            }
            // Released history keeps its topology: walk on through the skeleton.
            Err(Error::HistoryPruned { parents, .. }) => parents,
            Err(error) => return Err(error),
        };
        queue.extend(parents.iter().cloned());
        found.insert(address, parents);
    }
    Ok(found)
}

/// Best common ancestors of two ancestry maps; criss-cross may yield several.
fn best_common(
    left: &BTreeMap<Address, Vec<Address>>,
    right: &BTreeMap<Address, Vec<Address>>,
) -> Vec<Address> {
    let common: BTreeSet<_> = left
        .keys()
        .filter(|key| right.contains_key(*key))
        .cloned()
        .collect();
    let dominated: BTreeSet<_> = common
        .iter()
        .flat_map(|key| left[key].iter().cloned())
        .collect();
    common.difference(&dominated).cloned().collect()
}

/// A v4 merge's records must describe its actual parents and their unique merge
/// base: every recorded state and path is the one those commits hold for the
/// record's documents, and an edit-follows-move names a relocation made on the side
/// it follows since the base. The algorithm is not re-run (`verify-merge` does).
async fn check_project_provenance(
    connection: &mut SqliteConnection,
    project: uuid::Uuid,
    commit: &Commit,
    parents: &[SignedCommit],
) -> Result<(), Error> {
    let [left, right] = parents else {
        return Err(Error::Invalid("project resolution requires two parents"));
    };
    let left_ancestors = collect_ancestors(connection, project, &commit.parents[0]).await?;
    let right_ancestors = collect_ancestors(connection, project, &commit.parents[1]).await?;
    let bases = best_common(&left_ancestors, &right_ancestors);
    let [base_address] = bases.as_slice() else {
        return Err(Error::Invalid(
            "project resolution requires a unique merge base",
        ));
    };
    let base = load_commit(connection, project, base_address).await?.0;
    let base_ancestors = collect_ancestors(connection, project, base_address).await?;
    let state = |c: &SignedCommit, d: DocumentId| {
        c.commit
            .files
            .values()
            .find(|f| f.document == d)
            .map(|f| f.state.clone())
    };
    let path = |c: &SignedCommit, d: DocumentId| {
        c.commit
            .files
            .iter()
            .find(|(_, f)| f.document == d)
            .map(|(p, _)| p.clone())
    };
    for r in &commit.project_resolutions {
        let mut ok = state(&base, r.document) == r.base
            && state(left, r.document) == r.left
            && state(right, r.document) == r.right;
        if let Some(s) = &r.source {
            ok &= state(&base, s.document).as_ref() == Some(&s.base)
                && state(left, s.document) == s.left
                && state(right, s.document) == s.right;
        }
        if let Some(p) = &r.path {
            ok &= path(&base, r.document).as_deref() == Some(p.base.as_str())
                && path(left, r.document).as_deref() == Some(p.left.as_str())
                && path(right, r.document).as_deref() == Some(p.right.as_str());
        }
        if let (Some(id), Some(side)) = (&r.relocation, r.follows) {
            let range = match side {
                super::project::Parent::Left => &left_ancestors,
                super::project::Parent::Right => &right_ancestors,
            };
            let mut found = false;
            for address in range.keys().filter(|a| !base_ancestors.contains_key(*a)) {
                let c = load_commit(connection, project, address).await?.0;
                if c.commit.relocations.iter().any(|x| x.id == *id) {
                    found = true;
                    break;
                }
            }
            ok &= found;
        }
        if !ok {
            return Err(Error::Invalid(
                "project resolution does not match its parents",
            ));
        }
    }
    Ok(())
}

/// A v3 commit's records must describe its actual parents and their unique merge
/// base. The merge algorithm itself is not re-run here (see `project_merge`):
/// importing must not depend on the algorithm staying unchanged.
async fn check_same_file_provenance(
    connection: &mut SqliteConnection,
    project: uuid::Uuid,
    commit: &Commit,
    parents: &[SignedCommit],
) -> Result<(), Error> {
    let [left, right] = parents else {
        return Err(Error::Invalid("same-file resolution requires two parents"));
    };
    let left_ancestors = collect_ancestors(connection, project, &commit.parents[0]).await?;
    let right_ancestors = collect_ancestors(connection, project, &commit.parents[1]).await?;
    let bases = best_common(&left_ancestors, &right_ancestors);
    let [base] = bases.as_slice() else {
        return Err(Error::Invalid(
            "same-file resolution requires a unique merge base",
        ));
    };
    let base = load_commit(connection, project, base).await?.0;
    for record in &commit.same_file_resolutions {
        let matches = |side: &SignedCommit, state: &Address| {
            side.commit
                .files
                .get(&record.path)
                .is_some_and(|f| f.document == record.document && f.state == *state)
        };
        if !(matches(&base, &record.base)
            && matches(left, &record.left)
            && matches(right, &record.right))
        {
            return Err(Error::Invalid(
                "same-file resolution does not match its parents",
            ));
        }
    }
    Ok(())
}

impl LocalRepository {
    /// Create or reopen one project repository. WAL + FULL synchronous commits
    /// supply crash recovery under SQLite/filesystem durability guarantees.
    pub async fn open(path: &Path, project: uuid::Uuid) -> Result<Self, Error> {
        if project.is_nil() {
            return Err(Error::Invalid("nil project"));
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options.clone())
            .await?;
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(SCHEMA).execute(&mut *tx).await?;
        sqlx::query("insert into local_meta(singleton,version,project) values(1,1,?) on conflict(singleton) do nothing")
            .bind(project.to_string()).execute(&mut *tx).await?;
        let (version, actual): (i64, String) =
            sqlx::query_as("select version,project from local_meta where singleton=1")
                .fetch_one(&mut *tx)
                .await?;
        if !storage::supported(version) || actual != project.to_string() {
            return Err(Error::Invalid("local schema/project"));
        }
        // Each step is transactional with the rest of this initialization. An
        // older client rejects the number it does not know, and a failed step
        // leaves the previous schema in place.
        if version == 1 {
            storage::upgrade(&mut tx).await?;
        }
        if version <= 2 {
            storage::upgrade_packed(&mut tx).await?;
        }
        // Missing accounting state is corruption, never permission to admit
        // unbounded writes or to reconstruct lower usage on reopen.
        storage::usage(&mut tx, SCHEMA_VERSION).await?;
        tx.commit().await?;
        Ok(Self {
            pool,
            project,
            schema: version.max(SCHEMA_VERSION),
            options,
        })
    }

    /// Open an existing repository strictly read-only and read `(pool, schema, project)`
    /// from `local_meta` without creating or upgrading anything.
    async fn open_meta_read_only(path: &Path) -> Result<(SqlitePool, i64, uuid::Uuid), Error> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5))
            .pragma("query_only", "ON");
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        let (version, actual): (i64, String) =
            sqlx::query_as("select version,project from local_meta where singleton=1")
                .fetch_one(&pool)
                .await?;
        let project =
            uuid::Uuid::parse_str(&actual).map_err(|_| Error::Invalid("local schema/project"))?;
        if !storage::supported(version) || project.is_nil() {
            pool.close().await;
            return Err(Error::Invalid("local schema/project"));
        }
        Ok((pool, version, project))
    }

    /// Inspect the bound project UUID of an existing local repository without creating
    /// or upgrading it.
    pub async fn inspect_project(path: &Path) -> Result<uuid::Uuid, Error> {
        let (pool, _version, project) = Self::open_meta_read_only(path).await?;
        pool.close().await;
        Ok(project)
    }

    /// Open an existing repository without any chance of writing: nothing is
    /// created, no schema is upgraded and every connection is `query_only`.
    /// Read methods work; mutating methods fail with a database error.
    pub async fn open_read_only(path: &Path, project: uuid::Uuid) -> Result<Self, Error> {
        if project.is_nil() {
            return Err(Error::Invalid("nil project"));
        }
        let (pool, version, actual) = Self::open_meta_read_only(path).await?;
        if actual != project {
            pool.close().await;
            return Err(Error::Invalid("local schema/project"));
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5))
            .pragma("query_only", "ON");
        Ok(Self {
            pool,
            project,
            schema: version,
            options,
        })
    }
    pub async fn close(self) {
        self.pool.close().await;
    }
    pub fn project(&self) -> uuid::Uuid {
        self.project
    }

    pub async fn storage_usage(&self) -> Result<StorageUsage, Error> {
        let mut connection = self.pool.acquire().await?;
        storage::usage(&mut connection, self.schema).await
    }

    /// Explicit local-owner action; never evicts history or permits limits below
    /// retained usage. All writes, including staged transfer objects, share these
    /// persistent limits across connections and restarts.
    pub async fn set_storage_limits(&self, limits: StorageLimits) -> Result<StorageUsage, Error> {
        limits.validate()?;
        let mut tx = self.pool.begin().await?;
        let changed = sqlx::query("update local_storage set byte_limit=?,object_limit=?,commit_limit=?,branch_limit=? where singleton=1 and bytes_used<=? and objects_used<=? and commits_used<=? and branches_used<=?")
            .bind(limits.bytes).bind(limits.objects).bind(limits.commits).bind(limits.branches)
            .bind(limits.bytes).bind(limits.objects).bind(limits.commits).bind(limits.branches)
            .execute(&mut *tx).await?.rows_affected();
        if changed != 1 {
            return Err(Error::Limit("local storage limits below retained usage"));
        }
        let usage = storage::usage(&mut tx, self.schema).await?;
        tx.commit().await?;
        Ok(usage)
    }

    /// Transactional, verified materialization; no branch is changed by this call.
    pub async fn write_state(
        &self,
        document: DocumentId,
        state: &DocumentState,
    ) -> Result<(Address, WriteStats), Error> {
        let mut tx = self.pool.begin().await?;
        let mut store = Store {
            connection: &mut tx,
            read_budget: None,
            packed: self.schema >= 3,
        };
        let (root, stats) = typed::write_state(
            &mut store,
            document,
            state,
            Limits::default(),
            Default::default(),
        )
        .await?;
        if typed::read_state(
            &mut store,
            document,
            &root,
            Limits::default(),
            Default::default(),
        )
        .await?
            != *state
        {
            return Err(Error::Invalid("local reconstruction"));
        }
        tx.commit().await?;
        Ok((root, stats))
    }
    pub async fn read_state(
        &self,
        document: DocumentId,
        root: &Address,
    ) -> Result<DocumentState, Error> {
        let mut connection = self.pool.acquire().await?;
        let result = typed::read_state(
            &mut Store {
                connection: &mut connection,
                read_budget: None,
                packed: self.schema >= 3,
            },
            document,
            root,
            Limits::default(),
            Default::default(),
        )
        .await;
        match result {
            Ok(state) => Ok(state),
            Err(shared_checkpoint::Error::Missing(missing)) => {
                match horizon_apply::released_state(&mut connection, document, root).await? {
                    Some(horizon) => Err(Error::ContentPruned {
                        root: root.clone(),
                        horizon,
                    }),
                    None => Err(shared_checkpoint::Error::Missing(missing).into()),
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Compare two historical file revisions across commits without extracting files to disk.
    pub async fn historical_diff(
        &self,
        commit_a_addr: &Address,
        path_a: &str,
        commit_b_addr: &Address,
        path_b: &str,
    ) -> Result<historical_diff::HistoricalDiffReport, Error> {
        let (signed_a, _) = {
            let mut conn = self.pool.acquire().await?;
            load_commit(&mut conn, self.project, commit_a_addr).await?
        };
        let (signed_b, _) = {
            let mut conn = self.pool.acquire().await?;
            load_commit(&mut conn, self.project, commit_b_addr).await?
        };

        let file_a = signed_a
            .commit
            .files
            .get(path_a)
            .cloned()
            .ok_or_else(|| Error::Invalid("path not found in commit A"))?;
        let file_b = signed_b
            .commit
            .files
            .get(path_b)
            .cloned()
            .ok_or_else(|| Error::Invalid("path not found in commit B"))?;

        let state_a = self.read_state(file_a.document, &file_a.state).await?;
        let state_b = self.read_state(file_b.document, &file_b.state).await?;

        historical_diff::diff_states(
            commit_a_addr,
            path_a,
            &file_a,
            &state_a,
            commit_b_addr,
            path_b,
            &file_b,
            &state_b,
        )
    }

    /// Export the normalized state envelope for a file in a commit along with a cryptographic provenance attestation.
    pub async fn export_file_with_attestation(
        &self,
        commit_addr: &Address,
        file_path: &str,
        authority_epoch: u32,
        key: &Ed25519KeyPair,
        issued_at_ms: i64,
    ) -> Result<
        (
            state_export::StateExportEnvelope,
            state_export::StateExportAttestation,
            Vec<u8>,
        ),
        Error,
    > {
        let (signed, _) = {
            let mut conn = self.pool.acquire().await?;
            load_commit(&mut conn, self.project, commit_addr).await?
        };
        signed.verify()?;

        let file_entry = signed
            .commit
            .files
            .get(file_path)
            .cloned()
            .ok_or_else(|| Error::Invalid("file path not found in commit"))?;

        let state = self
            .read_state(file_entry.document, &file_entry.state)
            .await?;
        let envelope = state_export::StateExportEnvelope::new(file_path.to_string(), signed, state);

        let mut json_bytes = Vec::new();
        envelope
            .write_to_writer(&mut json_bytes)
            .map_err(|_| Error::Invalid("state export envelope serialization"))?;

        let attestation = state_export::StateExportAttestation::generate(
            self.project,
            authority_epoch,
            commit_addr.clone(),
            &json_bytes,
            key,
            issued_at_ms,
        )?;

        Ok((envelope, attestation, json_bytes))
    }

    /// Import a signed commit only after all parents and complete file graphs are
    /// available and verified. Reordered transfers can retry without duplication.
    /// All file traversals share one global I/O budget; only one state is resident.
    pub async fn import_commit(&self, signed: &SignedCommit) -> Result<Address, Error> {
        let address = signed.verify()?;
        if signed.commit.project != self.project {
            return Err(Error::Invalid("commit project"));
        }
        let bytes = serde_json::to_vec(signed)?;
        if bytes.len() > MAX_COMMIT_BYTES + 1024 {
            return Err(Error::Limit("commit envelope bytes"));
        }
        let mut tx = self.pool.begin().await?;
        // Acquire SQLite's writer reservation before reading parents, avoiding
        // deferred-transaction lock upgrade races between two importers.
        sqlx::query("update local_meta set version=version where singleton=1")
            .execute(&mut *tx)
            .await?;
        let mut height = 0;
        let mut parents = Vec::new();
        // Attested mode (design section 5.5): a parent whose body a verified horizon
        // released still gives its height, and the recovery and same-file checks that
        // need released bodies are skipped. Signature, address, project and every
        // file state are still verified; the horizon's signer attests the rest.
        let mut attested = false;
        for parent in &signed.commit.parents {
            let parent_height = match load_commit(&mut tx, self.project, parent).await {
                Ok((loaded, parent_height)) => {
                    parents.push(loaded);
                    parent_height
                }
                Err(Error::HistoryPruned { height, .. }) => {
                    attested = true;
                    i64::try_from(height).map_err(|_| Error::Limit("commit height"))?
                }
                Err(error) => return Err(error),
            };
            height = height.max(
                parent_height
                    .checked_add(1)
                    .ok_or(Error::Limit("commit height"))?,
            );
        }
        if !signed.commit.same_file_resolutions.is_empty() && !attested {
            match check_same_file_provenance(&mut tx, self.project, &signed.commit, &parents).await
            {
                Ok(()) | Err(Error::HistoryPruned { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        if !signed.commit.project_resolutions.is_empty() {
            check_project_provenance(&mut tx, self.project, &signed.commit, &parents).await?;
        }
        if let Some(source) = &signed.commit.recovery {
            let plan = load_recovery_plan(
                &mut tx,
                self.project,
                source.kind,
                &source.commit,
                &signed.commit.parents[0],
                source.mainline.as_ref(),
            )
            .await;
            match plan {
                Ok(plan) => {
                    // A signed source must record the actual selected mainline, including
                    // the automatic sole-parent selection made by local preview commands.
                    if plan.source != *source {
                        return Err(Error::Invalid("recovery mainline must be recorded"));
                    }
                    plan.validate_files(&signed.commit.files)?;
                }
                Err(Error::HistoryPruned { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        // A released state stays released (H8): its objects are not admitted again.
        for file in signed.commit.files.values() {
            if let Some(horizon) =
                horizon_apply::released_state(&mut tx, file.document, &file.state).await?
            {
                return Err(Error::ContentPruned {
                    root: file.state.clone(),
                    horizon,
                });
            }
        }
        let mut store = Store {
            connection: &mut tx,
            read_budget: Some(Limits::default()),
            packed: self.schema >= 3,
        };
        // A relocation is accepted only if it re-applies to the parent's states.
        if !signed.commit.relocations.is_empty() {
            let [parent] = parents.as_slice() else {
                return Err(Error::Invalid("a relocation commit has one parent"));
            };
            let specs: Vec<_> = signed
                .commit
                .relocations
                .iter()
                .map(super::relocation::Relocation::spec)
                .collect();
            let mut states = BTreeMap::new();
            for f in super::relocation::involved(&parent.commit.files, &specs) {
                let state = typed::read_state(
                    &mut store,
                    f.document,
                    &f.state,
                    Limits::default(),
                    Default::default(),
                )
                .await?;
                states.insert(f.document.0, state);
            }
            super::relocation::verify_commit(&parent.commit, &signed.commit, states).await?;
        }
        for file in signed.commit.files.values() {
            if let Some(zk) = &signed.commit.zk_delta {
                let raw = store.get(file.document, &file.state).await?;
                let header = crate::e2ee::seal::validate(&file.state, &raw)
                    .map_err(|_| Error::Invalid("zk_delta object validation"))?;
                if header.kind != crate::e2ee::seal::Kind::Delta || header.epoch > zk.epoch {
                    return Err(Error::Invalid("zk_delta object kind or epoch"));
                }
            } else if signed.commit.sealed.is_some() {
                crate::e2ee::state::traverse(&mut store, file.document, &file.state, 1_000_000)
                    .await?;
            } else {
                typed::read_state(
                    &mut store,
                    file.document,
                    &file.state,
                    Limits::default(),
                    Default::default(),
                )
                .await?;
            }
        }
        horizon_apply::admit_released(&mut tx, &address, height).await?;
        sqlx::query("insert into commits(address,body,height) values(?,?,?) on conflict(address) do nothing")
            .bind(address.as_str()).bind(&bytes).bind(height).execute(&mut *tx).await.map_err(storage::error)?;
        let existing = load_commit(&mut tx, self.project, &address).await?;
        if existing.0.commit != signed.commit || existing.1 != height {
            return Err(Error::Invalid("commit collision"));
        }
        tx.commit().await?;
        Ok(address)
    }
    pub async fn commit(&self, address: &Address) -> Result<SignedCommit, Error> {
        let mut connection = self.pool.acquire().await?;
        Ok(load_commit(&mut connection, self.project, address).await?.0)
    }

    pub(crate) async fn raw_commit_record(
        &self,
        address: &Address,
    ) -> Result<(Vec<u8>, i64), Error> {
        let mut connection = self.pool.acquire().await?;
        let (bytes, height): (Vec<u8>, i64) = sqlx::query_as(
            "select body,height from commits where address=? and length(body)<=1049600",
        )
        .bind(address.as_str())
        .fetch_optional(&mut *connection)
        .await?
        .ok_or_else(|| Error::Missing(address.clone()))?;
        Ok((bytes, height))
    }

    pub(crate) async fn insert_base_commit_raw(
        &self,
        address: &Address,
        body: &[u8],
        height: i64,
    ) -> Result<(), Error> {
        let mut connection = self.pool.acquire().await?;
        sqlx::query(
            "insert into commits(address, body, height) values(?, ?, ?) on conflict(address) do nothing",
        )
        .bind(address.as_str())
        .bind(body)
        .bind(height)
        .execute(&mut *connection)
        .await
        .map_err(storage::error)?;
        Ok(())
    }

    /// Retrieve a bounded page of first-parent commit history starting at `head`.
    pub async fn first_parent_log(
        &self,
        head: &Address,
        options: crate::repository::log::FirstParentLogOptions,
    ) -> Result<crate::repository::log::FirstParentLogPage, Error> {
        let mut connection = self.pool.acquire().await?;
        let mut loader = LocalCommitLoader {
            connection: &mut connection,
            project: self.project,
        };
        crate::repository::log::first_parent_log(&mut loader, self.project, head, options).await
    }

    /// Preview a historical delta against an exact current commit, without
    /// storing a result or changing refs. Two-parent sources require a mainline.
    pub async fn plan_recovery(
        &self,
        kind: recovery::Kind,
        source: &Address,
        onto: &Address,
        mainline: Option<&Address>,
    ) -> Result<recovery::Plan, Error> {
        let mut connection = self.pool.acquire().await?;
        load_recovery_plan(&mut connection, self.project, kind, source, onto, mainline).await
    }

    /// Read-only preflight analysis for commit-addressed recovery directly against an offline archive.
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_archive_recovery_preflight<R: std::io::Read>(
        &self,
        reader: R,
        limits: archive::ArchiveLimits,
        kind: recovery::Kind,
        source_addr: &Address,
        onto_addr: Option<&Address>,
        branch: Option<&str>,
        mainline_addr: Option<&Address>,
    ) -> Result<recovery::RecoveryPreflightReport, Error> {
        let mut connection = self.pool.acquire().await?;

        let mut archive_reader = archive::ArchiveReader::new(reader, limits);
        let mut commits_in_archive: std::collections::HashMap<Address, SignedCommit> =
            std::collections::HashMap::new();

        while let Some(entry) = archive_reader.next_entry().map_err(|e| match e {
            archive::ArchiveError::Limit(_) => {
                Error::Limit("archive limits exceeded during recovery preflight")
            }
            _ => Error::Invalid("malformed archive stream during recovery preflight"),
        })? {
            if let archive::ArchiveEntry::Commit {
                address, signed, ..
            } = entry
            {
                let signed = recovery::verified(signed, &address, self.project)?;
                commits_in_archive.insert(address, signed);
            }
        }

        // 1. Determine onto commit
        let onto_signed = match onto_addr {
            Some(addr) => match load_commit(&mut connection, self.project, addr).await {
                Ok((signed, _)) => signed,
                Err(_) => commits_in_archive
                    .get(addr)
                    .cloned()
                    .ok_or_else(|| Error::Missing(addr.clone()))?,
            },
            None => {
                let branch_name = branch.unwrap_or("main");
                let head = self
                    .head(branch_name)
                    .await?
                    .ok_or_else(|| Error::Invalid("branch not found"))?;
                load_commit(&mut connection, self.project, &head.commit)
                    .await?
                    .0
            }
        };

        // 2. Determine source commit
        let source_signed = match commits_in_archive.get(source_addr) {
            Some(signed) => signed.clone(),
            None => {
                load_commit(&mut connection, self.project, source_addr)
                    .await?
                    .0
            }
        };

        // 3. Determine baseline parent commit
        let source_commit = &source_signed.commit;
        let baseline = match (mainline_addr, source_commit.parents.as_slice()) {
            (Some(chosen), parents) if parents.contains(chosen) => {
                let parent_signed = match commits_in_archive.get(chosen) {
                    Some(signed) => signed.clone(),
                    None => load_commit(&mut connection, self.project, chosen).await?.0,
                };
                Some(parent_signed)
            }
            (Some(_), _) => return Err(Error::Invalid("recovery mainline is not a source parent")),
            (None, []) => None,
            (None, [parent]) => {
                let parent_signed = match commits_in_archive.get(parent) {
                    Some(signed) => signed.clone(),
                    None => load_commit(&mut connection, self.project, parent).await?.0,
                };
                Some(parent_signed)
            }
            (None, _) => {
                return Err(Error::Invalid(
                    "merge recovery requires an explicit mainline",
                ))
            }
        };

        let onto_commit_addr = onto_signed.commit.address()?;
        let source_in_repo = load_commit(&mut connection, self.project, source_addr)
            .await
            .is_ok();
        let onto_in_repo = load_commit(&mut connection, self.project, &onto_commit_addr)
            .await
            .is_ok();
        let baseline_in_repo = match &baseline {
            Some(b) => {
                let b_addr = b.commit.address()?;
                load_commit(&mut connection, self.project, &b_addr)
                    .await
                    .is_ok()
            }
            None => true,
        };

        let baseline_addr = baseline.as_ref().map(|b| b.commit.address()).transpose()?;

        recovery::preflight_plan(
            kind,
            source_commit,
            &onto_signed.commit,
            baseline.as_ref().map(|b| &b.commit),
            |addr| {
                if addr == source_addr {
                    source_in_repo
                } else if addr == &onto_commit_addr {
                    onto_in_repo
                } else if Some(addr) == baseline_addr.as_ref() {
                    baseline_in_repo
                } else {
                    false
                }
            },
        )
    }

    /// List all local branch heads ordered by branch name.
    pub async fn branches(&self) -> Result<Vec<(String, Head)>, Error> {
        let rows: Vec<(String, String, i64)> =
            sqlx::query_as("select name,head,generation from refs order by name")
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter()
            .map(|(name, commit, generation)| {
                if !super::valid_branch(&name) || generation <= 0 {
                    return Err(Error::Invalid("stored branch ref"));
                }
                Ok((
                    name,
                    Head {
                        commit: Address::try_from(commit)?,
                        generation,
                    },
                ))
            })
            .collect()
    }

    pub async fn head(&self, branch: &str) -> Result<Option<Head>, Error> {
        if !super::valid_branch(branch) {
            return Err(Error::Invalid("branch name"));
        }
        let row: Option<(String, i64)> =
            sqlx::query_as("select head,generation from refs where name=?")
                .bind(branch)
                .fetch_optional(&self.pool)
                .await?;
        row.map(|(commit, generation)| {
            Ok(Head {
                commit: Address::try_from(commit)?,
                generation,
            })
        })
        .transpose()
    }
    /// Atomic project-wide ref publication. History objects are already durable.
    /// A stale expected generation never resets another client's branch update.
    pub async fn compare_and_swap(
        &self,
        branch: &str,
        expected: Option<&Head>,
        new: &Address,
    ) -> Result<Head, Error> {
        if !super::valid_branch(branch) {
            return Err(Error::Invalid("branch name"));
        }
        let generation = expected.map_or(Ok(1), |v| {
            v.generation
                .checked_add(1)
                .ok_or(Error::Limit("ref generation"))
        })?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("update local_meta set version=version where singleton=1")
            .execute(&mut *tx)
            .await?;
        load_commit(&mut tx, self.project, new).await?;
        let affected = if let Some(old) = expected {
            sqlx::query(
                "update refs set head=?,generation=? where name=? and head=? and generation=?",
            )
            .bind(new.as_str())
            .bind(generation)
            .bind(branch)
            .bind(old.commit.as_str())
            .bind(old.generation)
            .execute(&mut *tx)
            .await
            .map_err(storage::error)?
            .rows_affected()
        } else {
            sqlx::query(
                "insert into refs(name,head,generation) values(?,?,1) on conflict(name) do nothing",
            )
            .bind(branch)
            .bind(new.as_str())
            .execute(&mut *tx)
            .await
            .map_err(storage::error)?
            .rows_affected()
        };
        if affected != 1 {
            return Err(Error::StaleRef);
        }
        tx.commit().await?;
        Ok(Head {
            commit: new.clone(),
            generation,
        })
    }

    pub(crate) async fn ancestors(
        &self,
        head: &Address,
    ) -> Result<BTreeMap<Address, Vec<Address>>, Error> {
        let mut connection = self.pool.acquire().await?;
        collect_ancestors(&mut connection, self.project, head).await
    }
    /// Return all best common ancestors. Criss-cross histories may have several;
    /// callers must not silently choose one as the unique merge base.
    pub async fn merge_bases(
        &self,
        left: &Address,
        right: &Address,
    ) -> Result<Vec<Address>, Error> {
        let left = self.ancestors(left).await?;
        let right = self.ancestors(right).await?;
        Ok(best_common(&left, &right))
    }

    /// Bounded resumable inventory. A cursor is the last key in a successful page.
    /// Objects pinned in `local_only_objects` (schema 5+) are strictly excluded so local
    /// original base documents never appear in remote transfer inventories.
    pub async fn inventory(
        &self,
        after: Option<&ObjectKey>,
        limit: usize,
    ) -> Result<Vec<ObjectKey>, Error> {
        if limit == 0 || limit > 256 {
            return Err(Error::Limit("inventory page"));
        }
        let (document, address) = after.map_or((String::new(), String::new()), |key| {
            (key.document.0.to_string(), key.address.as_str().into())
        });
        let version: i64 = sqlx::query_scalar("select version from local_meta where singleton=1")
            .fetch_one(&self.pool)
            .await?;
        let rows: Vec<(String, String)> = if version >= ZK_SCHEMA_VERSION {
            sqlx::query_as(
                "select o.document,o.address from objects o \
                 where (o.document,o.address)>(?,?) \
                   and not exists(select 1 from local_only_objects l where l.document=o.document and l.address=o.address) \
                 order by o.document,o.address limit ?",
            )
            .bind(document)
            .bind(address)
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query_as(
                "select document,address from objects where (document,address)>(?,?) order by document,address limit ?",
            )
            .bind(document)
            .bind(address)
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await?
        };
        rows.into_iter()
            .map(|(document, address)| {
                Ok(ObjectKey {
                    document: DocumentId(
                        uuid::Uuid::parse_str(&document)
                            .map_err(|_| Error::Invalid("stored document id"))?,
                    ),
                    address: Address::try_from(address)?,
                })
            })
            .collect()
    }

    /// Pin a local original base file and mark its local object addresses as `local_only`
    /// so they are never returned by remote transfer [`Self::inventory`]. Lazily upgrades the
    /// local SQLite repository to schema 5 (`ZK_SCHEMA_VERSION`).
    pub async fn pin_local_base(
        &self,
        document: DocumentId,
        local_path: &str,
        base_manifest_root: &str,
        base_object: Option<&Address>,
        local_only_objects: &[Address],
        pinned_at: i64,
    ) -> Result<LocalBasePin, Error> {
        if document.0.is_nil() || local_path.trim().is_empty() || pinned_at < 0 {
            return Err(Error::Invalid("local base pin arguments"));
        }
        super::unhex(base_manifest_root, 32)?;
        let mut tx = self.pool.begin().await?;
        ensure_zk_schema(&mut tx).await?;
        let doc_str = document.0.to_string();
        sqlx::query(
            "insert into local_base_pin(document,local_path,base_manifest_root,base_object,local_only,pinned_at) \
             values(?,?,?,?,1,?) \
             on conflict(document) do update set local_path=excluded.local_path, \
               base_manifest_root=excluded.base_manifest_root, \
               base_object=excluded.base_object, \
               local_only=1, \
               pinned_at=excluded.pinned_at",
        )
        .bind(&doc_str)
        .bind(local_path)
        .bind(base_manifest_root)
        .bind(base_object.map(Address::as_str))
        .bind(pinned_at)
        .execute(&mut *tx)
        .await?;
        if let Some(root) = base_object {
            sqlx::query(
                "insert into local_only_objects(document,address) values(?,?) on conflict do nothing",
            )
            .bind(&doc_str)
            .bind(root.as_str())
            .execute(&mut *tx)
            .await?;
        }
        for addr in local_only_objects {
            sqlx::query(
                "insert into local_only_objects(document,address) values(?,?) on conflict do nothing",
            )
            .bind(&doc_str)
            .bind(addr.as_str())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(LocalBasePin {
            document,
            local_path: local_path.to_owned(),
            base_manifest_root: base_manifest_root.to_owned(),
            base_object: base_object.cloned(),
            local_only: true,
            pinned_at,
        })
    }

    /// Retrieve the local base pin for `document`, if any.
    pub async fn get_local_base(
        &self,
        document: DocumentId,
    ) -> Result<Option<LocalBasePin>, Error> {
        let version: i64 = sqlx::query_scalar("select version from local_meta where singleton=1")
            .fetch_one(&self.pool)
            .await?;
        if version < ZK_SCHEMA_VERSION {
            return Ok(None);
        }
        let row: Option<(String, String, String, Option<String>, i64, i64)> = sqlx::query_as(
            "select document,local_path,base_manifest_root,base_object,local_only,pinned_at from local_base_pin where document=?",
        )
        .bind(document.0.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(
            |(doc, local_path, base_manifest_root, base_object, local_only, pinned_at)| {
                Ok(LocalBasePin {
                    document: DocumentId(
                        uuid::Uuid::parse_str(&doc)
                            .map_err(|_| Error::Invalid("stored document id"))?,
                    ),
                    local_path,
                    base_manifest_root,
                    base_object: base_object.map(Address::try_from).transpose()?,
                    local_only: local_only != 0,
                    pinned_at,
                })
            },
        )
        .transpose()
    }

    /// List all pinned local bases ordered by document id.
    pub async fn list_local_bases(&self) -> Result<Vec<LocalBasePin>, Error> {
        let version: i64 = sqlx::query_scalar("select version from local_meta where singleton=1")
            .fetch_one(&self.pool)
            .await?;
        if version < ZK_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let rows: Vec<(String, String, String, Option<String>, i64, i64)> = sqlx::query_as(
            "select document,local_path,base_manifest_root,base_object,local_only,pinned_at from local_base_pin order by document",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(doc, local_path, base_manifest_root, base_object, local_only, pinned_at)| {
                    Ok(LocalBasePin {
                        document: DocumentId(
                            uuid::Uuid::parse_str(&doc)
                                .map_err(|_| Error::Invalid("stored document id"))?,
                        ),
                        local_path,
                        base_manifest_root,
                        base_object: base_object.map(Address::try_from).transpose()?,
                        local_only: local_only != 0,
                        pinned_at,
                    })
                },
            )
            .collect()
    }

    /// Whether `(document, address)` is marked local-only (excluded from remote push).
    pub async fn is_local_only_object(
        &self,
        document: DocumentId,
        address: &Address,
    ) -> Result<bool, Error> {
        let version: i64 = sqlx::query_scalar("select version from local_meta where singleton=1")
            .fetch_one(&self.pool)
            .await?;
        if version < ZK_SCHEMA_VERSION {
            return Ok(false);
        }
        Ok(sqlx::query_scalar(
            "select exists(select 1 from local_only_objects where document=? and address=?)",
        )
        .bind(document.0.to_string())
        .bind(address.as_str())
        .fetch_one(&self.pool)
        .await?)
    }

    /// Validate and store one `DYNOSEAL` object in the local object store.
    pub async fn store_sealed_object(
        &self,
        document: DocumentId,
        address: &Address,
        bytes: &[u8],
    ) -> Result<bool, Error> {
        crate::e2ee::seal::validate(address, bytes)
            .map_err(|_| Error::Invalid("sealed object validation"))?;
        let mut tx = self.pool.begin().await?;
        let inserted = Store {
            connection: &mut tx,
            read_budget: None,
            packed: self.schema >= 3,
        }
        .put(document, address, bytes)
        .await?;
        tx.commit().await?;
        Ok(inserted)
    }

    /// Validate and store a signed v5 `zk_delta` commit, ensuring the repository is at
    /// schema 5 and none of the commit's delta objects are marked `local_only`.
    pub async fn store_zk_delta_commit(&self, signed: &SignedCommit) -> Result<Address, Error> {
        if signed.commit.version != 5 || signed.commit.zk_delta.is_none() {
            return Err(Error::Invalid("expected v5 zk_delta commit"));
        }
        {
            let mut tx = self.pool.begin().await?;
            ensure_zk_schema(&mut tx).await?;
            for file in signed.commit.files.values() {
                let local_only: bool = sqlx::query_scalar(
                    "select exists(select 1 from local_only_objects where document=? and address=?)",
                )
                .bind(file.document.0.to_string())
                .bind(file.state.as_str())
                .fetch_one(&mut *tx)
                .await?;
                if local_only {
                    return Err(Error::Invalid(
                        "zk_delta commit cannot reference a local-only base object",
                    ));
                }
            }
            tx.commit().await?;
        }
        self.import_commit(signed).await
    }
    pub async fn missing(&self, keys: &[ObjectKey]) -> Result<Vec<ObjectKey>, Error> {
        if keys.len() > 256 {
            return Err(Error::Limit("negotiation page"));
        }
        let mut missing = Vec::new();
        let mut connection = self.pool.acquire().await?;
        for key in keys {
            let exists: bool = sqlx::query_scalar(
                "select exists(select 1 from objects where document=? and address=?)",
            )
            .bind(key.document.0.to_string())
            .bind(key.address.as_str())
            .fetch_one(&mut *connection)
            .await?;
            if !exists {
                missing.push(key.clone());
            }
        }
        Ok(missing)
    }
    pub async fn object(&self, key: &ObjectKey) -> Result<ObjectPacket, Error> {
        let mut connection = self.pool.acquire().await?;
        let bytes = Store {
            connection: &mut connection,
            read_budget: None,
            packed: self.schema >= 3,
        }
        .get(key.document, &key.address)
        .await?;
        Ok(ObjectPacket {
            key: key.clone(),
            bytes,
        })
    }
    /// Each transfer batch is atomic and idempotent. Its objects may be unreachable
    /// until later batches complete; no commit or branch is published implicitly.
    pub async fn import_objects(&self, objects: &[ObjectPacket]) -> Result<usize, Error> {
        if objects.len() > 64
            || objects
                .iter()
                .try_fold(0usize, |total, object| {
                    total.checked_add(object.bytes.len())
                })
                .is_none_or(|n| n > 1024 * 1024)
        {
            return Err(Error::Limit("transfer batch"));
        }
        let mut tx = self.pool.begin().await?;
        let mut count = 0;
        let mut store = Store {
            connection: &mut tx,
            read_budget: None,
            packed: self.schema >= 3,
        };
        for object in objects {
            count += usize::from(
                store
                    .put(object.key.document, &object.key.address, &object.bytes)
                    .await?,
            );
        }
        tx.commit().await?;
        Ok(count)
    }
}

#[cfg(test)]
mod collector_tests;
#[cfg(test)]
mod convergence_tests;
#[cfg(test)]
mod horizon_apply_tests;
#[cfg(test)]
mod horizon_plan_tests;
#[cfg(test)]
mod merge_tests;
#[cfg(test)]
mod pack_tests;
#[cfg(test)]
mod retention_tests;
#[cfg(test)]
mod storage_tests;
#[cfg(test)]
mod xdoc_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        materializer::MaterializedNode,
        repository::{tests::signed, FileEntry},
    };
    use engine_shared::NodeId;
    use serde_json::json;

    pub(super) fn path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("dynodoc-repo-test-{}.sqlite", uuid::Uuid::new_v4()))
    }
    pub(super) fn state(text: &str) -> DocumentState {
        let node = MaterializedNode {
            id: NodeId("01ARZ3NDEKTSV4RRFFQ69G5FAV".into()),
            parent_id: None,
            node_type: "paragraph".into(),
            pos: "a0".into(),
            var_name: None,
            deleted: false,
            current_fields: json!({"label":text}),
        };
        DocumentState {
            nodes: BTreeMap::from([(node.id.clone(), node)]),
            ..Default::default()
        }
    }
    pub(super) async fn cleanup(repo: LocalRepository, file: &Path) {
        repo.close().await;
        // On Windows SQLite's worker can release its last file handle just after
        // Pool::close completes. Only retry that specific sharing violation.
        for attempt in 0..20 {
            match std::fs::remove_file(file) {
                Ok(()) => return,
                Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) && attempt < 19 => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(error) => panic!("owned test database cleanup: {error}"),
            }
        }
    }

    #[tokio::test]
    async fn recovery_fifty_commits_back_preserves_new_work_and_survives_restart() {
        use crate::repository::{recovery::Kind, SignedCommit};
        use ring::signature::Ed25519KeyPair;
        let file = path();
        let project = uuid::Uuid::new_v4();
        let repo = LocalRepository::open(&file, project).await.unwrap();
        let report = DocumentId(uuid::Uuid::new_v4());
        let budget = DocumentId(uuid::Uuid::new_v4());
        let before = repo
            .write_state(report, &state("Recoverable original paragraph"))
            .await
            .unwrap()
            .0;
        let after = repo
            .write_state(report, &state("Replacement paragraph"))
            .await
            .unwrap()
            .0;
        let budget_root = repo
            .write_state(budget, &state("Initial budget"))
            .await
            .unwrap()
            .0;
        let base = signed(
            project,
            vec![],
            BTreeMap::from([
                (
                    "Report.docx".into(),
                    FileEntry {
                        document: report,
                        state: before.clone(),
                    },
                ),
                (
                    "Budget.xlsx".into(),
                    FileEntry {
                        document: budget,
                        state: budget_root,
                    },
                ),
            ]),
            "Initial",
        );
        let base_id = repo.import_commit(&base).await.unwrap();
        let mut source_files = base.commit.files.clone();
        source_files.get_mut("Report.docx").unwrap().state = after.clone();
        let source = signed(
            project,
            vec![base_id.clone()],
            source_files,
            "Replace original paragraph",
        );
        let source_id = repo.import_commit(&source).await.unwrap();
        let later_budget = repo
            .write_state(budget, &state("Retain this later budget"))
            .await
            .unwrap()
            .0;
        let mut later_files = source.commit.files.clone();
        later_files.get_mut("Budget.xlsx").unwrap().state = later_budget.clone();
        let mut current = source_id.clone();
        for i in 0..50 {
            current = repo
                .import_commit(&signed(
                    project,
                    vec![current],
                    later_files.clone(),
                    &format!("Later work {i}"),
                ))
                .await
                .unwrap();
        }
        let head = repo.compare_and_swap("main", None, &current).await.unwrap();
        let object_count = repo.inventory(None, 256).await.unwrap().len();
        let plan = repo
            .plan_recovery(Kind::Revert, &source_id, &current, None)
            .await
            .unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let recovered = SignedCommit::sign(
            plan.resolve(&BTreeMap::new(), 2, "Recover old paragraph".into())
                .unwrap(),
            &key,
        )
        .unwrap();
        let recovered_id = repo.import_commit(&recovered).await.unwrap();
        assert_eq!(recovered.commit.parents, vec![current.clone()]);
        assert_eq!(recovered.commit.files["Report.docx"].state, before);
        assert_eq!(recovered.commit.files["Budget.xlsx"].state, later_budget);
        assert_eq!(repo.head("main").await.unwrap(), Some(head.clone()));
        assert_eq!(repo.inventory(None, 256).await.unwrap().len(), object_count);
        repo.close().await;
        let repo = LocalRepository::open(&file, project).await.unwrap();
        assert_eq!(repo.import_commit(&recovered).await.unwrap(), recovered_id);
        let published = repo
            .compare_and_swap("main", Some(&head), &recovered_id)
            .await
            .unwrap();
        let read = repo.commit(&published.commit).await.unwrap();
        assert_eq!(read.commit.recovery.unwrap().commit, source_id);
        assert_eq!(
            repo.read_state(report, &before).await.unwrap(),
            state("Recoverable original paragraph")
        );
        let pick = repo
            .plan_recovery(Kind::CherryPick, &source_id, &recovered_id, None)
            .await
            .unwrap();
        let picked = SignedCommit::sign(
            pick.resolve(&BTreeMap::new(), 3, "Reapply selected change".into())
                .unwrap(),
            &key,
        )
        .unwrap();
        repo.import_commit(&picked).await.unwrap();
        assert_eq!(picked.commit.files, later_files);
        assert_eq!(
            repo.merge_bases(&recovered_id, &current).await.unwrap(),
            vec![current]
        );
        assert!(matches!(
            repo.compare_and_swap("main", Some(&head), &base_id).await,
            Err(Error::StaleRef)
        ));
        cleanup(repo, &file).await;
    }

    #[tokio::test]
    async fn imported_recovery_requires_source_mainline_and_preserves_settled_paths() {
        use crate::repository::{recovery::Kind, SignedCommit};
        use ring::signature::Ed25519KeyPair;
        let file = path();
        let other_file = path();
        let project = uuid::Uuid::new_v4();
        let repo = LocalRepository::open(&file, project).await.unwrap();
        let other = LocalRepository::open(&other_file, project).await.unwrap();
        let document = DocumentId(uuid::Uuid::new_v4());
        let root = repo
            .write_state(document, &state("Retained"))
            .await
            .unwrap()
            .0;
        let base = signed(project, vec![], BTreeMap::new(), "Empty");
        let base_id = repo.import_commit(&base).await.unwrap();
        other.import_commit(&base).await.unwrap();
        let source = signed(
            project,
            vec![base_id.clone()],
            BTreeMap::from([(
                "a".into(),
                FileEntry {
                    document,
                    state: root,
                },
            )]),
            "Add file",
        );
        let source_id = repo.import_commit(&source).await.unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let plan = repo
            .plan_recovery(Kind::CherryPick, &source_id, &base_id, None)
            .await
            .unwrap();
        let valid = plan
            .resolve(&BTreeMap::new(), 2, "Recover addition".into())
            .unwrap();
        let signed_valid = SignedCommit::sign(valid.clone(), &key).unwrap();
        assert!(matches!(
            other.import_commit(&signed_valid).await,
            Err(Error::Missing(_))
        ));
        let mut bad = valid.clone();
        bad.recovery.as_mut().unwrap().mainline = None;
        assert!(repo
            .import_commit(&SignedCommit::sign(bad, &key).unwrap())
            .await
            .is_err());
        let mut bad = valid.clone();
        bad.recovery.as_mut().unwrap().mainline = Some(source_id.clone());
        assert!(repo
            .import_commit(&SignedCommit::sign(bad, &key).unwrap())
            .await
            .is_err());
        let mut bad = valid;
        bad.files.clear();
        let bad = SignedCommit::sign(bad, &key).unwrap();
        assert!(repo.import_commit(&bad).await.is_err());
        assert!(matches!(
            repo.commit(&bad.verify().unwrap()).await,
            Err(Error::Missing(_))
        ));
        repo.import_commit(&signed_valid).await.unwrap();
        let merge = signed(
            project,
            vec![base_id.clone(), source_id.clone()],
            source.commit.files.clone(),
            "Merge",
        );
        let merge_id = repo.import_commit(&merge).await.unwrap();
        assert!(repo
            .plan_recovery(Kind::Revert, &merge_id, &merge_id, None)
            .await
            .is_err());
        assert!(repo
            .plan_recovery(Kind::Revert, &merge_id, &merge_id, Some(&merge_id))
            .await
            .is_err());
        let plan = repo
            .plan_recovery(Kind::Revert, &merge_id, &merge_id, Some(&base_id))
            .await
            .unwrap();
        let undone = SignedCommit::sign(
            plan.resolve(
                &BTreeMap::new(),
                3,
                "Undo merge relative to empty parent".into(),
            )
            .unwrap(),
            &key,
        )
        .unwrap();
        assert!(undone.commit.files.is_empty());
        repo.import_commit(&undone).await.unwrap();
        cleanup(other, &other_file).await;
        cleanup(repo, &file).await;
    }

    #[tokio::test]
    async fn multi_file_commits_branches_and_old_states_survive_reopening() {
        let file = path();
        let project = uuid::Uuid::new_v4();
        let repo = LocalRepository::open(&file, project).await.unwrap();
        let document = DocumentId(uuid::Uuid::new_v4());
        let sheet = DocumentId(uuid::Uuid::new_v4());
        let (root, _) = repo
            .write_state(document, &state("First document"))
            .await
            .unwrap();
        let (sheet_root, _) = repo
            .write_state(sheet, &state("First sheet"))
            .await
            .unwrap();
        let initial = signed(
            project,
            vec![],
            BTreeMap::from([
                (
                    "Report.docx".into(),
                    FileEntry {
                        document,
                        state: root.clone(),
                    },
                ),
                (
                    "Budget.xlsx".into(),
                    FileEntry {
                        document: sheet,
                        state: sheet_root.clone(),
                    },
                ),
            ]),
            "Initial project",
        );
        let first = repo.import_commit(&initial).await.unwrap();
        let head = repo.compare_and_swap("main", None, &first).await.unwrap();
        let (second_root, _) = repo
            .write_state(document, &state("Edited document"))
            .await
            .unwrap();
        let mut changed = initial.commit.files.clone();
        changed.get_mut("Report.docx").unwrap().state = second_root;
        let second = repo
            .import_commit(&signed(
                project,
                vec![first.clone()],
                changed,
                "Edit report",
            ))
            .await
            .unwrap();
        repo.compare_and_swap("review/report", None, &second)
            .await
            .unwrap();
        repo.close().await;
        let repo = LocalRepository::open(&file, project).await.unwrap();
        assert_eq!(repo.head("main").await.unwrap(), Some(head));
        assert_eq!(
            repo.head("review/report").await.unwrap().unwrap().commit,
            second
        );
        assert_eq!(
            repo.read_state(document, &root).await.unwrap(),
            state("First document")
        );
        assert_eq!(
            repo.commit(&second).await.unwrap().commit.files["Budget.xlsx"].state,
            sheet_root
        );
        assert_eq!(
            repo.merge_bases(&first, &second).await.unwrap(),
            vec![first]
        );
        assert!(LocalRepository::open(&file, uuid::Uuid::new_v4())
            .await
            .is_err());
        cleanup(repo, &file).await;
    }

    #[tokio::test]
    async fn concurrent_cas_has_one_winner_and_prevents_aba() {
        let file = path();
        let project = uuid::Uuid::new_v4();
        let repo = LocalRepository::open(&file, project).await.unwrap();
        let a = repo
            .import_commit(&signed(project, vec![], BTreeMap::new(), "A"))
            .await
            .unwrap();
        let b = repo
            .import_commit(&signed(project, vec![a.clone()], BTreeMap::new(), "B"))
            .await
            .unwrap();
        let c = repo
            .import_commit(&signed(project, vec![a.clone()], BTreeMap::new(), "C"))
            .await
            .unwrap();
        let old = repo.compare_and_swap("main", None, &a).await.unwrap();
        let other = LocalRepository::open(&file, project).await.unwrap();
        let (left, right) = tokio::join!(
            repo.compare_and_swap("main", Some(&old), &b),
            other.compare_and_swap("main", Some(&old), &c)
        );
        assert_eq!(usize::from(left.is_ok()) + usize::from(right.is_ok()), 1);
        assert!(matches!(left, Err(Error::StaleRef)) || matches!(right, Err(Error::StaleRef)));
        let current = repo.head("main").await.unwrap().unwrap();
        let restored = repo
            .compare_and_swap("main", Some(&current), &a)
            .await
            .unwrap();
        assert!(restored.generation > old.generation);
        assert!(matches!(
            repo.compare_and_swap("main", Some(&old), &b).await,
            Err(Error::StaleRef)
        ));
        other.close().await;
        cleanup(repo, &file).await;
    }

    #[tokio::test]
    async fn missing_object_exchange_is_resumable_idempotent_and_reorder_safe() {
        let a_path = path();
        let b_path = path();
        let project = uuid::Uuid::new_v4();
        let a = LocalRepository::open(&a_path, project).await.unwrap();
        let b = LocalRepository::open(&b_path, project).await.unwrap();
        let document = DocumentId(uuid::Uuid::new_v4());
        let content = state(&"large content ".repeat(120_000));
        let (root, _) = a.write_state(document, &content).await.unwrap();
        let base = signed(
            project,
            vec![],
            BTreeMap::from([(
                "Report.docx".into(),
                FileEntry {
                    document,
                    state: root,
                },
            )]),
            "Initial",
        );
        let base_id = a.import_commit(&base).await.unwrap();
        let child = signed(
            project,
            vec![base_id.clone()],
            base.commit.files.clone(),
            "Reviewed",
        );
        let child_id = a.import_commit(&child).await.unwrap();
        assert!(b.import_commit(&base).await.is_err());
        assert!(matches!(
            b.import_commit(&child).await,
            Err(Error::Missing(_))
        ));
        assert!(b.compare_and_swap("main", None, &base_id).await.is_err());
        let mut cursor = None;
        loop {
            let page = a.inventory(cursor.as_ref(), 5).await.unwrap();
            if page.is_empty() {
                break;
            }
            let missing = b.missing(&page).await.unwrap();
            for key in missing.iter().rev() {
                // reordering object packets is permitted
                let packet = a.object(key).await.unwrap();
                assert_eq!(
                    b.import_objects(std::slice::from_ref(&packet))
                        .await
                        .unwrap(),
                    1
                );
                assert_eq!(
                    b.import_objects(std::slice::from_ref(&packet))
                        .await
                        .unwrap(),
                    0
                );
            }
            assert!(b.missing(&page).await.unwrap().is_empty());
            cursor = page.last().cloned();
        }
        // Close/reopen between transport and commit publication; no queue memory
        // or connected editor session is needed to recover the verified objects.
        b.close().await;
        let b = LocalRepository::open(&b_path, project).await.unwrap();
        assert_eq!(b.import_commit(&base).await.unwrap(), base_id);
        assert_eq!(b.import_commit(&base).await.unwrap(), base_id);
        assert_eq!(b.import_commit(&child).await.unwrap(), child_id);
        b.compare_and_swap("main", None, &child_id).await.unwrap();
        let file = &b.commit(&child_id).await.unwrap().commit.files["Report.docx"];
        assert_eq!(
            b.read_state(file.document, &file.state).await.unwrap(),
            content
        );
        cleanup(a, &a_path).await;
        cleanup(b, &b_path).await;
    }

    #[tokio::test]
    async fn failed_batch_and_uncommitted_transaction_publish_nothing() {
        let a_path = path();
        let b_path = path();
        let project = uuid::Uuid::new_v4();
        let a = LocalRepository::open(&a_path, project).await.unwrap();
        let b = LocalRepository::open(&b_path, project).await.unwrap();
        a.write_state(DocumentId(uuid::Uuid::new_v4()), &state("A"))
            .await
            .unwrap();
        let keys = a.inventory(None, 10).await.unwrap();
        assert!(keys.len() >= 2);
        let good = a.object(&keys[0]).await.unwrap();
        let mut bad = a.object(&keys[1]).await.unwrap();
        bad.bytes[0] ^= 1;
        assert!(b.import_objects(&[good, bad]).await.is_err());
        assert!(b.inventory(None, 10).await.unwrap().is_empty());
        let good = a.object(&keys[0]).await.unwrap();
        let mut tx = b.pool.begin().await.unwrap();
        Store {
            connection: &mut tx,
            read_budget: None,
            packed: true,
        }
        .put(good.key.document, &good.key.address, &good.bytes)
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        assert!(b.inventory(None, 10).await.unwrap().is_empty());
        b.import_objects(&[good]).await.unwrap();
        assert!(sqlx::query("delete from objects")
            .execute(&b.pool)
            .await
            .is_err());
        assert!(sqlx::query("update objects set bytes=bytes")
            .execute(&b.pool)
            .await
            .is_err());
        cleanup(a, &a_path).await;
        cleanup(b, &b_path).await;
    }

    #[tokio::test]
    async fn criss_cross_returns_all_best_bases_and_disconnected_history_returns_none() {
        let file = path();
        let project = uuid::Uuid::new_v4();
        let repo = LocalRepository::open(&file, project).await.unwrap();
        let a = repo
            .import_commit(&signed(project, vec![], BTreeMap::new(), "A"))
            .await
            .unwrap();
        let b = repo
            .import_commit(&signed(project, vec![a.clone()], BTreeMap::new(), "B"))
            .await
            .unwrap();
        let c = repo
            .import_commit(&signed(project, vec![a], BTreeMap::new(), "C"))
            .await
            .unwrap();
        let d = repo
            .import_commit(&signed(
                project,
                vec![b.clone(), c.clone()],
                BTreeMap::new(),
                "D",
            ))
            .await
            .unwrap();
        let e = repo
            .import_commit(&signed(
                project,
                vec![c.clone(), b.clone()],
                BTreeMap::new(),
                "E",
            ))
            .await
            .unwrap();
        let mut expected = vec![b, c];
        expected.sort();
        assert_eq!(repo.merge_bases(&d, &e).await.unwrap(), expected);
        let unrelated = repo
            .import_commit(&signed(project, vec![], BTreeMap::new(), "unrelated"))
            .await
            .unwrap();
        assert!(repo.merge_bases(&d, &unrelated).await.unwrap().is_empty());
        assert!(sqlx::query("delete from commits")
            .execute(&repo.pool)
            .await
            .is_err());
        cleanup(repo, &file).await;
    }

    #[tokio::test]
    async fn first_parent_log_on_local_repository() {
        let file = path();
        let project = uuid::Uuid::new_v4();
        let repo = LocalRepository::open(&file, project).await.unwrap();

        let c0 = signed(project, vec![], BTreeMap::new(), "Genesis");
        let a0 = repo.import_commit(&c0).await.unwrap();

        let c1 = signed(project, vec![a0.clone()], BTreeMap::new(), "First commit");
        let a1 = repo.import_commit(&c1).await.unwrap();

        let c2 = signed(project, vec![a1.clone()], BTreeMap::new(), "Second commit");
        let a2 = repo.import_commit(&c2).await.unwrap();

        // Paged traversal with limit 2
        let page1 = repo
            .first_parent_log(
                &a2,
                crate::repository::log::FirstParentLogOptions { limit: Some(2) },
            )
            .await
            .unwrap();

        assert_eq!(page1.entries.len(), 2);
        assert_eq!(page1.entries[0].address, a2);
        assert_eq!(page1.entries[1].address, a1);
        assert_eq!(page1.next_address, Some(a0.clone()));
        assert!(page1.more);

        // Continuation page
        let page2 = repo
            .first_parent_log(
                &page1.next_address.unwrap(),
                crate::repository::log::FirstParentLogOptions { limit: Some(2) },
            )
            .await
            .unwrap();

        assert_eq!(page2.entries.len(), 1);
        assert_eq!(page2.entries[0].address, a0);
        assert_eq!(page2.next_address, None);
        assert!(!page2.more);

        cleanup(repo, &file).await;
    }

    #[tokio::test]
    async fn inspect_project_and_branches_read_existing_repo() {
        let file = path();
        let missing = path();
        assert!(LocalRepository::inspect_project(&missing).await.is_err());
        assert!(!missing.exists());

        let project = uuid::Uuid::new_v4();
        let repo = LocalRepository::open(&file, project).await.unwrap();
        assert!(repo.branches().await.unwrap().is_empty());

        let c0 = repo
            .import_commit(&signed(project, vec![], BTreeMap::new(), "c0"))
            .await
            .unwrap();
        let c1 = repo
            .import_commit(&signed(project, vec![c0.clone()], BTreeMap::new(), "c1"))
            .await
            .unwrap();
        let main_head = repo.compare_and_swap("main", None, &c1).await.unwrap();
        let alpha_head = repo.compare_and_swap("alpha", None, &c0).await.unwrap();
        repo.close().await;

        assert_eq!(
            LocalRepository::inspect_project(&file).await.unwrap(),
            project
        );

        let ro = LocalRepository::open_read_only(&file, project)
            .await
            .unwrap();
        let listed = ro.branches().await.unwrap();
        assert_eq!(
            listed,
            vec![
                ("alpha".to_string(), alpha_head),
                ("main".to_string(), main_head),
            ]
        );
        cleanup(ro, &file).await;
    }

    #[tokio::test]
    async fn local_base_pin_excludes_original_base_objects_from_remote_inventory_and_stores_zk_delta(
    ) {
        use crate::e2ee::{
            commit::{self, ZkDelta, ZkFileEntry},
            delta,
            keys::{self, Key},
            seal::{self, Context, Kind, SealOptions},
        };
        let file = path();
        let project = uuid::Uuid::new_v4();
        let doc_uuid = uuid::Uuid::new_v4();
        let doc = DocumentId(doc_uuid);
        let repo = LocalRepository::open(&file, project).await.unwrap();

        // Store local base state objects and collect their addresses.
        let base_state = state("Local confidential original agreement");
        let (base_root_obj, _) = repo.write_state(doc, &base_state).await.unwrap();
        let all_base_keys = repo.inventory(None, 256).await.unwrap();
        assert!(!all_base_keys.is_empty());
        let base_addrs: Vec<Address> = all_base_keys.iter().map(|k| k.address.clone()).collect();

        // Derive epoch keys and compute keyed manifest roots + minimal sealed delta.
        let root_key = Key::from_bytes([0x61; 32]);
        let doc_key = keys::doc_key(&root_key, project, doc_uuid).unwrap();
        let meta_key = keys::meta_key(&root_key).unwrap();
        let cid_key = keys::cid_key(&root_key).unwrap();
        let ledger_key = keys::ledger_block_key(&doc_key).unwrap();
        let key_id = keys::key_id(1, &root_key);

        let edited = state("Local confidential original agreement - revised section 2");
        let doc_delta = delta::diff(ledger_key.as_bytes(), &base_state, &edited).unwrap();
        let (delta_addr, delta_bytes) = delta::seal_delta(
            &doc_key,
            key_id,
            &cid_key,
            project,
            doc_uuid,
            1,
            1,
            &doc_delta,
            SealOptions::compressed(),
        )
        .unwrap();

        // Pin local base + mark all base objects local_only: remote inventory must become EMPTY!
        let pin = repo
            .pin_local_base(
                doc,
                "C:/vault/agreement.docx",
                &doc_delta.base_manifest_root,
                Some(&base_root_obj),
                &base_addrs,
                1_791_000_000_000,
            )
            .await
            .unwrap();
        assert!(pin.local_only);
        assert_eq!(repo.get_local_base(doc).await.unwrap(), Some(pin.clone()));
        assert_eq!(repo.list_local_bases().await.unwrap(), vec![pin]);
        assert!(repo
            .is_local_only_object(doc, &base_root_obj)
            .await
            .unwrap());
        assert!(
            repo.inventory(None, 256).await.unwrap().is_empty(),
            "local-only base objects must never appear in remote transfer inventory"
        );

        // Store the opaque DYNOSEAL Kind::Delta object and Commit v5.
        assert!(repo
            .store_sealed_object(doc, &delta_addr, &delta_bytes)
            .await
            .unwrap());
        let remote_keys = repo.inventory(None, 256).await.unwrap();
        assert_eq!(
            remote_keys,
            vec![ObjectKey {
                document: doc,
                address: delta_addr.clone()
            }]
        );

        let msg_bytes = seal::seal_with_options(
            &meta_key,
            key_id,
            &cid_key,
            &Context {
                project,
                document: None,
                node: commit::MESSAGE_NODE,
                kind: Kind::Meta,
                epoch: 1,
                revision: 0,
            },
            &[],
            &serde_json::json!("Revised section 2"),
            SealOptions::compressed(),
        )
        .unwrap();
        let paths_bytes = seal::seal_with_options(
            &meta_key,
            key_id,
            &cid_key,
            &Context {
                project,
                document: None,
                node: commit::PATHS_NODE,
                kind: Kind::Meta,
                epoch: 1,
                revision: 0,
            },
            &[],
            &serde_json::json!({ doc_uuid.to_string(): "agreement.docx" }),
            SealOptions::compressed(),
        )
        .unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let v5 = SignedCommit::sign(
            Commit {
                version: 5,
                project,
                parents: vec![],
                files: BTreeMap::from([(
                    doc_uuid.to_string(),
                    crate::repository::FileEntry {
                        document: doc,
                        state: delta_addr.clone(),
                    },
                )]),
                author_key: String::new(),
                authored_at_ms: 1_791_000_000_000,
                message: String::new(),
                recovery: None,
                same_file_resolutions: Vec::new(),
                project_resolutions: Vec::new(),
                relocations: Vec::new(),
                merge_policy: None,
                sealed: None,
                zk_delta: Some(Box::new(ZkDelta {
                    epoch: 1,
                    membership_head: "ab".repeat(32),
                    message: commit::encode(&msg_bytes),
                    paths: commit::encode(&paths_bytes),
                    files: BTreeMap::from([(
                        doc_uuid.to_string(),
                        ZkFileEntry {
                            document: doc,
                            base_manifest_root: doc_delta.base_manifest_root.clone(),
                            post_manifest_root: doc_delta.post_manifest_root.clone(),
                            delta_object: delta_addr.clone(),
                        },
                    )]),
                })),
            },
            &signer,
        )
        .unwrap();
        let commit_addr = repo.store_zk_delta_commit(&v5).await.unwrap();
        assert_eq!(repo.commit(&commit_addr).await.unwrap(), v5);

        // Reopen schema-5 repo read-only and verify pins & inventory stay intact.
        repo.close().await;
        let ro = LocalRepository::open_read_only(&file, project)
            .await
            .unwrap();
        assert_eq!(ro.list_local_bases().await.unwrap().len(), 1);
        assert_eq!(
            ro.inventory(None, 256).await.unwrap(),
            vec![ObjectKey {
                document: doc,
                address: delta_addr
            }]
        );
        cleanup(ro, &file).await;
    }
}
