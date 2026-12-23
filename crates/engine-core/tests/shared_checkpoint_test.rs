//! Shared checkpoint compatibility, atomic publication and erasure boundaries.

use engine_core::{
    log::append,
    materializer::Materializer,
    shared_checkpoint::{
        postgres::{self, PgStore},
        read_state, write_state, Address, Error, Limits, ObjectStore, MAX_OBJECT_BYTES,
        READ_BATCH_OBJECTS, WRITE_BATCH_BYTES, WRITE_BATCH_OBJECTS,
    },
    snapshot::{
        read_state_at, CheckpointFormat, NamedStorage, PeriodicStorage, SnapshotEngine,
        SnapshotError, SnapshotReason,
    },
};
use engine_shared::{DocumentId, Event, EventPayload, IdentityId, NodeId, NodeType};
use serde_json::json;
use sqlx::PgPool;

async fn seed(pool: &PgPool) -> anyhow::Result<(IdentityId, DocumentId, NodeId)> {
    let actor: uuid::Uuid = sqlx::query_scalar(
        "insert into identity(email,display_name) values($1,'Checkpoint author') returning id",
    )
    .bind(format!("{}@checkpoint.test", uuid::Uuid::new_v4()))
    .fetch_one(pool)
    .await?;
    let doc: uuid::Uuid = sqlx::query_scalar(
        "insert into document(title,created_by) values('Shared checkpoint',$1) returning id",
    )
    .bind(actor)
    .fetch_one(pool)
    .await?;
    let node = NodeId(ulid::Ulid::generate().to_string());
    sqlx::query(
        "insert into node(id,document_id,type,pos,current_fields) values($1,$2,'form','a0','{}')",
    )
    .bind(&node.0)
    .bind(doc)
    .execute(pool)
    .await?;
    append(
        pool,
        DocumentId(doc),
        &EventPayload::NodeCreated {
            node_id: node.clone(),
            node_type: NodeType::Form,
            parent_id: None,
            pos: "a0".into(),
            fields: json!({"label":"Original"}),
            var_name: None,
        },
        IdentityId(actor),
    )
    .await?;
    Ok((IdentityId(actor), DocumentId(doc), node))
}

async fn object_count(pool: &PgPool, doc: DocumentId) -> i64 {
    sqlx::query_scalar("select count(*) from checkpoint_object where document_id=$1")
        .bind(doc.0)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn typed_publication_replays_large_values_and_mixed_history(
    pool: PgPool,
) -> anyhow::Result<()> {
    use postgres::Codec;
    let (actor, document, node) = seed(&pool).await?;
    let v1 = postgres::take(&pool, document, 1, Limits::default()).await?;
    let large = "বাংলা 🦀".repeat(150_000);
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!(large),
        },
        actor,
    )
    .await?;
    let events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;
    let expected = Materializer::fold(&events)?;
    let published =
        postgres::take_with_codec(&pool, document, 2, Limits::default(), Codec::V2).await?;
    let repeat =
        postgres::take_with_codec(&pool, document, 2, Limits::default(), Codec::V2).await?;
    assert_eq!(published.root, repeat.root);
    assert_eq!(repeat.stats.new_objects, 0);
    assert_eq!(
        postgres::load(&pool, document, 2, Limits::default()).await?,
        expected
    );
    let mut connection = pool.acquire().await?;
    let history = read_state_at(&mut connection, document, 2).await?;
    assert_eq!(history.checkpoint_format, CheckpointFormat::SharedV2);
    assert_eq!(history.replayed_events, 0);
    assert_eq!(history.state, expected);
    assert_eq!(
        read_state_at(&mut connection, document, 1)
            .await?
            .checkpoint_format,
        CheckpointFormat::SharedV1
    );
    drop(connection);
    let count = object_count(&pool, document).await;
    // A v2 publisher cannot rewrite an existing v1 manifest at the same revision.
    assert!(
        postgres::take_with_codec(&pool, document, 1, Limits::default(), Codec::V2)
            .await
            .is_err()
    );
    assert_eq!(object_count(&pool, document).await, count);
    let preserved: String = sqlx::query_scalar(
        "select state_root from shared_checkpoint where document_id=$1 and through_seq=1",
    )
    .bind(document.0)
    .fetch_one(&pool)
    .await?;
    assert_eq!(preserved, v1.root.as_str());
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("After checkpoint"),
        },
        actor,
    )
    .await?;
    SnapshotEngine::new(pool.clone())
        .with_periodic_storage(PeriodicStorage::SharedV2)
        .ensure_recent(document, 0)
        .await?;
    let mut connection = pool.acquire().await?;
    let history = read_state_at(&mut connection, document, 3).await?;
    assert_eq!(history.checkpoint_format, CheckpointFormat::SharedV2);
    assert_eq!(history.replayed_events, 0);
    let events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;
    assert_eq!(history.state, Materializer::fold(&events)?);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn compact_v3_postgres_publication_mixed_history_and_rejection(
    pool: PgPool,
) -> anyhow::Result<()> {
    use postgres::Codec;
    let (actor, document, node) = seed(&pool).await?;

    // Seq 1: publish v1
    let _v1 = postgres::take_with_codec(&pool, document, 1, Limits::default(), Codec::V1).await?;

    // Seq 2: edit field and publish v2
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!("Seq 2 label"),
        },
        actor,
    )
    .await?;
    let _v2 = postgres::take_with_codec(&pool, document, 2, Limits::default(), Codec::V2).await?;

    // Seq 3: edit field and publish compact v3
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!("Seq 3 label"),
        },
        actor,
    )
    .await?;

    let events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;
    let expected_state_seq3 = Materializer::fold(&events)?;

    let published_v3 =
        postgres::take_with_codec(&pool, document, 3, Limits::default(), Codec::V3).await?;
    let repeat_v3 =
        postgres::take_with_codec(&pool, document, 3, Limits::default(), Codec::V3).await?;
    assert_eq!(published_v3.root, repeat_v3.root);
    assert_eq!(repeat_v3.stats.new_objects, 0);

    // Verify loading via postgres::load
    assert_eq!(
        postgres::load(&pool, document, 3, Limits::default()).await?,
        expected_state_seq3
    );

    // Verify read_state_at detects CheckpointFormat::SharedV3
    let mut connection = pool.acquire().await?;
    let history_seq3 = read_state_at(&mut connection, document, 3).await?;
    assert_eq!(history_seq3.checkpoint_format, CheckpointFormat::SharedV3);
    assert_eq!(history_seq3.replayed_events, 0);
    assert_eq!(history_seq3.state, expected_state_seq3);

    // Verify historical readers over mixed history
    let history_seq2 = read_state_at(&mut connection, document, 2).await?;
    assert_eq!(history_seq2.checkpoint_format, CheckpointFormat::SharedV2);
    let history_seq1 = read_state_at(&mut connection, document, 1).await?;
    assert_eq!(history_seq1.checkpoint_format, CheckpointFormat::SharedV1);

    // Seq 4: event replay on top of v3 checkpoint
    drop(connection);
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!("Seq 4 label"),
        },
        actor,
    )
    .await?;
    let mut connection = pool.acquire().await?;
    let history_seq4 = read_state_at(&mut connection, document, 4).await?;
    assert_eq!(history_seq4.checkpoint_format, CheckpointFormat::SharedV3);
    assert_eq!(history_seq4.replayed_events, 1);
    let all_events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;
    assert_eq!(history_seq4.state, Materializer::fold(&all_events)?);

    // At an already-published revision (seq 3), reject different codec/root
    assert!(
        postgres::take_with_codec(&pool, document, 3, Limits::default(), Codec::V2)
            .await
            .is_err()
    );
    assert!(
        postgres::take_with_codec(&pool, document, 3, Limits::default(), Codec::V1)
            .await
            .is_err()
    );

    // Corrupt v3 object fails closed
    let corrupt_root = "d".repeat(64);
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(document.0)
        .bind(&corrupt_root)
        .bind(b"corrupted_v3_bytes".as_slice())
        .execute(&pool)
        .await?;
    let chain5 = postgres::chain_at(&mut *pool.acquire().await?, document, 4).await?;
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         values($1,5,3,$2,$3)",
    )
    .bind(document.0)
    .bind(&corrupt_root)
    .bind(&chain5)
    .execute(&pool)
    .await?;

    let mut connection = pool.acquire().await?;
    assert!(read_state_at(&mut connection, document, 5).await.is_err());
    assert!(postgres::load(&pool, document, 5, Limits::default())
        .await
        .is_err());

    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn chunked_content_reuses_objects_and_rolls_back_without_publishing(
    pool: PgPool,
) -> anyhow::Result<()> {
    use engine_core::shared_checkpoint::content;
    let (_, document, _) = seed(&pool).await?;
    let data: Vec<u8> = (0..content::CHUNK_BYTES * 33 + 19)
        .map(|n| (n.wrapping_mul(193) >> 8) as u8)
        .collect();
    let mut tx = pool.begin().await?;
    let root;
    {
        let mut store = PgStore::new(&mut tx);
        let (first, stats) = content::write(
            &mut store,
            document,
            &mut data.as_slice(),
            Limits::default(),
        )
        .await?;
        assert!(stats.new_objects > 0);
        let (again, reused) = content::write(
            &mut store,
            document,
            &mut data.as_slice(),
            Limits::default(),
        )
        .await?;
        assert_eq!(first, again);
        assert_eq!(reused.new_objects, 0);
        let mut output = Vec::new();
        content::read_into(&mut store, document, &first, &mut output, Limits::default()).await?;
        assert_eq!(data, output);
        // Content roots are not v1 state roots and cannot be mistaken for one.
        assert!(read_state(&mut store, document, &first, Limits::default())
            .await
            .is_err());
        assert!(matches!(
            content::read_into(
                &mut store,
                DocumentId(uuid::Uuid::new_v4()),
                &first,
                &mut tokio::io::sink(),
                Limits::default()
            )
            .await,
            Err(Error::Missing(_))
        ));
        root = first;
    }
    tx.rollback().await?;
    assert_eq!(object_count(&pool, document).await, 0);
    let mut tx = pool.begin().await?;
    let (committed, _) = content::write(
        &mut PgStore::new(&mut tx),
        document,
        &mut data.as_slice(),
        Limits::default(),
    )
    .await?;
    assert_eq!(root, committed);
    tx.commit().await?;
    let mut connection = pool.acquire().await?;
    assert_eq!(
        content::read_into(
            &mut PgStore::new(&mut connection),
            document,
            &root,
            &mut tokio::io::sink(),
            Limits::default()
        )
        .await?,
        data.len() as u64
    );
    let manifests: i64 =
        sqlx::query_scalar("select count(*) from shared_checkpoint where document_id=$1")
            .bind(document.0)
            .fetch_one(&pool)
            .await?;
    assert_eq!(manifests, 0); // only a future owning commit may publish this root
    Ok(())
}

// Deliberately pause the real publisher at its manifest INSERT, after graph
// verification but before commit. No timing guess or production test hook.
#[sqlx::test(migrations = "../../migrations")]
async fn checkpoints_pin_history_while_appends_continue(pool: PgPool) -> anyhow::Result<()> {
    sqlx::raw_sql("create function pause_checkpoint_test() returns trigger language plpgsql as $$ begin perform pg_advisory_xact_lock(7421,1); return new; end $$; create trigger pause_shared before insert on shared_checkpoint for each row execute function pause_checkpoint_test(); create trigger pause_legacy before insert on snapshot for each row execute function pause_checkpoint_test();")
        .execute(&pool).await?;
    for mode in ["explicit", "periodic", "legacy"] {
        let (actor, doc, node) = seed(&pool).await?;
        let mut gate = pool.begin().await?;
        sqlx::query("select pg_advisory_xact_lock(7421,1)")
            .execute(&mut *gate)
            .await?;
        let gate_pid: i32 = sqlx::query_scalar("select pg_backend_pid()")
            .fetch_one(&mut *gate)
            .await?;
        let worker_pool = pool.clone();
        let publisher = tokio::spawn(async move {
            match mode {
                "explicit" => {
                    postgres::take(&worker_pool, doc, 1, Limits::default()).await?;
                }
                "periodic" => {
                    SnapshotEngine::new(worker_pool)
                        .with_periodic_storage(PeriodicStorage::SharedV1)
                        .ensure_recent(doc, 0)
                        .await?;
                }
                _ => {
                    SnapshotEngine::new(worker_pool)
                        .take(doc, SnapshotReason::Periodic)
                        .await?;
                }
            }
            anyhow::Ok(())
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let blocked: bool = sqlx::query_scalar("select exists(select 1 from pg_stat_activity where datname=current_database() and $1=any(pg_blocking_pids(pid)))")
                    .bind(gate_pid).fetch_one(&pool).await.unwrap();
                if blocked { break; }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }).await?;
        // Physical erasure and stronger permission/lifecycle locks must still wait.
        let mut destructive = pool.begin().await?;
        let error = sqlx::query("select id from document where id=$1 for update nowait")
            .bind(doc.0)
            .execute(&mut *destructive)
            .await
            .unwrap_err();
        assert!(
            matches!(error, sqlx::Error::Database(ref e) if e.code().as_deref()==Some("55P03"))
        );
        destructive.rollback().await?;
        let mut edits = tokio::task::JoinSet::new();
        for index in 0..10 {
            let writer_pool = pool.clone();
            let node = node.clone();
            edits.spawn(async move {
                let mut tx = writer_pool.begin().await?;
                let event = engine_core::log::append_in_tx(
                    &mut tx,
                    doc,
                    &EventPayload::FieldEdited {
                        node_id: node,
                        field: format!("field_{index}"),
                        value: json!(index),
                    },
                    actor,
                )
                .await?;
                tx.commit().await?;
                anyhow::Ok(event.seq)
            });
        }
        // All edits must finish while the checkpoint is deliberately uncommitted.
        let mut seqs = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut seqs = Vec::new();
            while let Some(result) = edits.join_next().await {
                seqs.push(result??);
            }
            anyhow::Ok(seqs)
        })
        .await??;
        seqs.sort_unstable();
        assert_eq!(seqs, (2..=11).collect::<Vec<_>>());
        assert!(!publisher.is_finished());
        gate.commit().await?;
        tokio::time::timeout(std::time::Duration::from_secs(5), publisher).await???;
        let mut connection = pool.acquire().await?;
        let pinned = read_state_at(&mut connection, doc, 1).await?;
        assert_eq!(pinned.snapshot_seq, 1);
        assert_eq!(
            pinned.state.nodes[&node].current_fields,
            json!({"label":"Original"})
        );
        let current = read_state_at(&mut connection, doc, 11).await?;
        assert_eq!(current.snapshot_seq, 1);
        assert_eq!(current.replayed_events, 10);
        for index in 0..10 {
            assert_eq!(
                current.state.nodes[&node].current_fields[format!("field_{index}")],
                json!(index)
            );
        }
        engine_core::log::verify_chain(&pool, doc).await?;
    }
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_invalid_insert_is_checked_after_bulk_conflict(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (_, source, _) = seed(&pool).await?;
    let (_, target, _) = seed(&pool).await?;
    postgres::take(&pool, source, 1, Limits::default()).await?;
    let (key, bytes): (String, Vec<u8>) = sqlx::query_as(
        "select address,bytes from checkpoint_object where document_id=$1 order by address limit 1",
    )
    .bind(source.0)
    .fetch_one(&pool)
    .await?;
    let mut corrupt = pool.begin().await?;
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(target.0)
        .bind(&key)
        .bind(b"corrupt".as_slice())
        .execute(&mut *corrupt)
        .await?;
    let worker_pool = pool.clone();
    let (pid_sender, pid_receiver) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(async move {
        let mut tx = worker_pool.begin().await?;
        let pid: i32 = sqlx::query_scalar("select pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await?;
        pid_sender.send(pid).unwrap();
        let result = PgStore::new(&mut tx)
            .put_batch(target, &[(Address::try_from(key)?, bytes)])
            .await;
        tx.rollback().await?;
        result
    });
    let pid = pid_receiver.await?;
    // Wait for the real INSERT conflict, not an assumed scheduling delay. The
    // initial SELECT cannot see the other transaction's uncommitted corrupt row.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar("select cardinality(pg_blocking_pids($1))>0")
                .bind(pid)
                .fetch_one(&pool)
                .await
                .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await?;
    corrupt.commit().await?;
    assert!(matches!(worker.await?, Err(Error::HashMismatch)));
    assert_eq!(object_count(&pool, target).await, 1);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn bulk_store_validates_reuse_duplicates_scope_and_capacity(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (_, source, _) = seed(&pool).await?;
    let (_, target, _) = seed(&pool).await?;
    let published = postgres::take(&pool, source, 1, Limits::default()).await?;
    let stored: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "select address,bytes from checkpoint_object where document_id=$1 order by address",
    )
    .bind(source.0)
    .fetch_all(&pool)
    .await?;
    let mut objects: Vec<_> = stored
        .into_iter()
        .map(|(key, bytes)| Ok((Address::try_from(key)?, bytes)))
        .collect::<Result<_, Error>>()?;
    objects.push(objects[0].clone());
    let mut tx = pool.begin().await?;
    let mut store = PgStore::new(&mut tx);
    let flags = store.put_batch(target, &objects).await?;
    assert!(flags[..flags.len() - 1].iter().all(|new| *new));
    assert!(!flags.last().unwrap());
    assert_eq!(store.write_queries(), 1);
    assert!(store
        .put_batch(target, &objects)
        .await?
        .iter()
        .all(|new| !new));
    assert_eq!(
        store.write_queries(),
        1,
        "unchanged batches should issue no INSERT"
    );
    let state = read_state(&mut store, target, &published.root, Limits::default()).await?;
    assert_eq!(state.nodes.len(), 1);
    assert!(matches!(
        store
            .put_batch(target, &vec![objects[0].clone(); WRITE_BATCH_OBJECTS + 1])
            .await,
        Err(Error::Limit(_))
    ));
    assert!(matches!(
        store
            .put_batch(
                target,
                &[(objects[0].0.clone(), vec![0; WRITE_BATCH_BYTES + 1])]
            )
            .await,
        Err(Error::Limit(_))
    ));
    let bad = vec![(objects[0].0.clone(), b"corrupt".to_vec())];
    assert!(matches!(
        store.put_batch(target, &bad).await,
        Err(Error::HashMismatch)
    ));
    tx.rollback().await?;
    assert_eq!(object_count(&pool, target).await, 0);
    // A forged stored value must not be accepted merely because its address exists.
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(target.0)
        .bind(objects[0].0.as_str())
        .bind(b"corrupt".as_slice())
        .execute(&pool)
        .await?;
    let mut tx = pool.begin().await?;
    assert!(matches!(
        PgStore::new(&mut tx).put_batch(target, &objects).await,
        Err(Error::HashMismatch)
    ));
    tx.rollback().await?;
    assert_eq!(object_count(&pool, target).await, 1);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn broad_index_batches_match_memory_graph_and_bound_query_growth(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (_, doc, _) = seed(&pool).await?;
    let mut connection = pool.acquire().await?;
    let mut state = read_state_at(&mut connection, doc, 1).await?.state;
    let original = state.nodes.values().next().unwrap().clone();
    state.nodes.clear();
    for index in 0..2000 {
        let mut node = original.clone();
        node.id = NodeId(format!("{index:026}"));
        if index < 3 {
            node.current_fields = json!({"text": "ab".repeat(300_000)});
        }
        state.nodes.insert(node.id.clone(), node);
    }
    let mut reference = engine_core::shared_checkpoint::MemoryStore::default();
    let (expected_root, expected_stats) =
        write_state(&mut reference, doc, &state, Limits::default()).await?;
    let mut tx = pool.begin().await?;
    let mut store = PgStore::new(&mut tx);
    let (root, stats) = write_state(&mut store, doc, &state, Limits::default()).await?;
    assert_eq!(root, expected_root);
    assert_eq!(stats.new_objects, expected_stats.new_objects);
    assert_eq!(stats.new_bytes, expected_stats.new_bytes);
    assert!(
        store.write_queries() < 50,
        "bounded bulk writes should replace per-object INSERTs"
    );
    let before = store.read_queries();
    assert_eq!(
        read_state(&mut store, doc, &root, Limits::default()).await?,
        state
    );
    assert!(
        store.read_queries() - before < 170,
        "both indexes and values must be batched"
    );
    let before = store.write_queries();
    let (repeated, stats) = write_state(&mut store, doc, &state, Limits::default()).await?;
    assert_eq!(repeated, root);
    assert_eq!(stats.new_objects, 0);
    assert_eq!(store.write_queries(), before);
    tx.commit().await?;
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn overlapping_historical_publishers_remain_atomic_and_replay_equivalent(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, doc, _) = seed(&pool).await?;
    let mut tx = pool.begin().await?;
    for index in 0..140 {
        engine_core::log::append_in_tx(
            &mut tx,
            doc,
            &EventPayload::CommentAdded {
                node_id: None,
                body: format!("Repeated across batches {}", index % 71),
            },
            actor,
        )
        .await?;
    }
    tx.commit().await?;
    let (first, second) = tokio::join!(
        postgres::take(&pool, doc, 71, Limits::default()),
        postgres::take(&pool, doc, 141, Limits::default()),
    );
    first?;
    second?;
    let events =
        sqlx::query_as::<_, Event>("select * from event where document_id=$1 order by seq")
            .bind(doc.0)
            .fetch_all(&pool)
            .await?;
    for seq in [71, 141] {
        assert_eq!(
            postgres::load(&pool, doc, seq, Limits::default()).await?,
            Materializer::fold(&events[..seq as usize])?
        );
    }
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn mixed_history_selects_nearest_checkpoint_and_preserves_resume_seq(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, doc, node) = seed(&pool).await?;
    let engine = SnapshotEngine::new(pool.clone());
    let (_, other, _) = seed(&pool).await?;
    for seq in 2..=10 {
        for (document, target) in [(doc, Some(node.clone())), (other, None)] {
            append(
                &pool,
                document,
                &EventPayload::CommentAdded {
                    node_id: target,
                    body: format!("Revision {seq}"),
                },
                actor,
            )
            .await?;
        }
        if seq == 3 || seq == 7 {
            engine.take(doc, SnapshotReason::Periodic).await?;
        }
        if seq == 5 || seq == 7 {
            postgres::take(&pool, doc, seq, Limits::default()).await?;
        }
    }
    postgres::take(&pool, other, 10, Limits::default()).await?;
    let events =
        sqlx::query_as::<_, Event>("select * from event where document_id=$1 order by seq")
            .bind(doc.0)
            .fetch_all(&pool)
            .await?;
    let mut connection = pool.acquire().await?;
    for seq in 0..=10 {
        let expected = Materializer::fold(&events[..seq as usize])?;
        let actual = read_state_at(&mut connection, doc, seq).await?;
        let (base, format) = match seq {
            0..=2 => (0, CheckpointFormat::Genesis),
            3..=4 => (3, CheckpointFormat::Legacy),
            5..=6 => (5, CheckpointFormat::SharedV1),
            _ => (7, CheckpointFormat::SharedV1),
        };
        assert_eq!(actual.state, expected, "revision {seq}");
        assert_eq!(
            (actual.snapshot_seq, actual.checkpoint_format),
            (base, format)
        );
        assert_eq!(actual.replayed_events, (seq - base) as usize);
    }
    for seq in [-1, 11, i64::MAX] {
        assert!(matches!(
            read_state_at(&mut connection, doc, seq).await,
            Err(SnapshotError::InvalidRevision(_))
        ));
    }
    let (current, seq) = engine.read_current_state_with_seq(doc).await?;
    assert_eq!(seq, 10);
    assert_eq!(current, Materializer::fold(&events)?);
    let legacy = engine.take(doc, SnapshotReason::Deployed).await?;
    assert_eq!(legacy.through_seq, seq);
    assert_eq!(serde_json::to_value(&current)?, legacy.state);
    assert_eq!(
        read_state_at(&mut connection, doc, 10)
            .await?
            .checkpoint_format,
        CheckpointFormat::Legacy
    );
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn periodic_rollout_cadence_and_duplicate_builders_are_reversible(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, doc, node) = seed(&pool).await?;
    let legacy = SnapshotEngine::new(pool.clone());
    let shared = legacy
        .clone()
        .with_periodic_storage(PeriodicStorage::SharedV1);
    let mut lock = pool.begin().await?;
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("dynodoc.periodic-checkpoint:{}", doc.0))
        .execute(&mut *lock)
        .await?;
    shared.ensure_recent(doc, 0).await?;
    assert_eq!(object_count(&pool, doc).await, 0);
    lock.rollback().await?;
    let (a, b) = tokio::join!(shared.ensure_recent(doc, 0), shared.ensure_recent(doc, 0));
    a?;
    b?;
    let mut connection = pool.acquire().await?;
    assert_eq!(
        read_state_at(&mut connection, doc, 1)
            .await?
            .checkpoint_format,
        CheckpointFormat::SharedV1
    );
    for seq in 2..=3 {
        append(
            &pool,
            doc,
            &EventPayload::FieldEdited {
                node_id: node.clone(),
                field: "label".into(),
                value: json!(seq),
            },
            actor,
        )
        .await?;
        shared.ensure_recent(doc, 1).await?;
    }
    let checkpoints: Vec<i64> = sqlx::query_scalar(
        "select through_seq from shared_checkpoint where document_id=$1 order by through_seq",
    )
    .bind(doc.0)
    .fetch_all(&pool)
    .await?;
    assert_eq!(checkpoints, [1, 3]);
    // Turning off shared writing does not duplicate a checkpoint or disable reads.
    legacy.ensure_recent(doc, 0).await?;
    let legacy_count: i64 = sqlx::query_scalar("select count(*) from snapshot")
        .fetch_one(&pool)
        .await?;
    assert_eq!(legacy_count, 0);
    append(
        &pool,
        doc,
        &EventPayload::CommentAdded {
            node_id: None,
            body: "After rollback".into(),
        },
        actor,
    )
    .await?;
    legacy.ensure_recent(doc, 0).await?;
    assert_eq!(
        read_state_at(&mut connection, doc, 4)
            .await?
            .checkpoint_format,
        CheckpointFormat::Legacy
    );
    assert_eq!(
        read_state_at(&mut connection, doc, 3)
            .await?
            .checkpoint_format,
        CheckpointFormat::SharedV1
    );
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn oversized_value_rolls_back_partial_objects_before_legacy_fallback(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, doc, _) = seed(&pool).await?;
    // More than one buffer of valid comments forces an actual database batch before
    // the oversized final comment fails. The savepoint must remove that batch.
    let mut tx = pool.begin().await?;
    for index in 0..70 {
        engine_core::log::append_in_tx(
            &mut tx,
            doc,
            &EventPayload::CommentAdded {
                node_id: None,
                body: format!("Valid comment {index}"),
            },
            actor,
        )
        .await?;
    }
    tx.commit().await?;
    append(
        &pool,
        doc,
        &EventPayload::CommentAdded {
            node_id: None,
            body: "x".repeat(MAX_OBJECT_BYTES),
        },
        actor,
    )
    .await?;
    let engine = SnapshotEngine::new(pool.clone()).with_periodic_storage(PeriodicStorage::SharedV1);
    engine.ensure_recent(doc, 0).await?;
    assert_eq!(object_count(&pool, doc).await, 0);
    let shared: i64 = sqlx::query_scalar("select count(*) from shared_checkpoint")
        .fetch_one(&pool)
        .await?;
    assert_eq!(shared, 0);
    let mut connection = pool.acquire().await?;
    let read = read_state_at(&mut connection, doc, 72).await?;
    assert_eq!(
        (
            read.snapshot_seq,
            read.replayed_events,
            read.checkpoint_format
        ),
        (72, 0, CheckpointFormat::Legacy)
    );
    assert_eq!(
        read.state.comments.last().unwrap().body.len(),
        MAX_OBJECT_BYTES
    );
    assert_eq!(
        engine.read_current_state_with_seq(doc).await?,
        (read.state, 72)
    );
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn batched_values_keep_duplicate_references_scope_and_limits(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (_, doc, _) = seed(&pool).await?;
    let (_, other, _) = seed(&pool).await?;
    let mut connection = pool.acquire().await?;
    let mut state = read_state_at(&mut connection, doc, 1).await?.state;
    for index in 0..40 {
        state
            .comments
            .push(engine_core::materializer::CommentState {
                node_id: None,
                body: if index < 20 {
                    "Repeated".into()
                } else {
                    format!("Comment {index}")
                },
            });
    }
    let mut store = PgStore::new(&mut connection);
    let (root, _) = write_state(&mut store, doc, &state, Limits::default()).await?;
    let before = store.read_queries();
    assert_eq!(
        read_state(&mut store, doc, &root, Limits::default()).await?,
        state
    );
    assert!(
        store.read_queries() - before < 30,
        "value batching should avoid one query per comment"
    );
    assert!(matches!(
        read_state(
            &mut store,
            doc,
            &root,
            Limits {
                max_objects: 3,
                max_bytes: usize::MAX
            }
        )
        .await,
        Err(Error::Limit(_))
    ));
    assert!(matches!(
        read_state(
            &mut store,
            doc,
            &root,
            Limits {
                max_objects: usize::MAX,
                max_bytes: 1
            }
        )
        .await,
        Err(Error::Limit(_))
    ));
    assert!(matches!(
        store
            .prefetch(doc, &vec![root.clone(); READ_BATCH_OBJECTS + 1])
            .await,
        Err(Error::Limit(_))
    ));
    store.prefetch(doc, std::slice::from_ref(&root)).await?;
    assert!(matches!(
        store.get(other, &root).await,
        Err(Error::Missing(_))
    ));
    let absent = Address::try_from("a".repeat(64))?;
    store.prefetch(doc, std::slice::from_ref(&absent)).await?;
    assert!(matches!(
        store.get(doc, &absent).await,
        Err(Error::Missing(_))
    ));
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_revision_matches_replay_before_and_after_shared_adoption(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, doc, node) = seed(&pool).await?;
    let legacy = SnapshotEngine::new(pool.clone());
    for index in 0..8 {
        let payload = if index % 2 == 0 {
            EventPayload::FieldEdited {
                node_id: node.clone(),
                field: "label".into(),
                value: json!(format!("Edit {index}")),
            }
        } else {
            EventPayload::CommentAdded {
                node_id: Some(node.clone()),
                body: format!("Comment {index}"),
            }
        };
        append(&pool, doc, &payload, actor).await?;
        if index == 2 || index == 5 {
            legacy.take(doc, SnapshotReason::Periodic).await?;
        }
    }
    let events =
        sqlx::query_as::<_, Event>("select * from event where document_id=$1 order by seq")
            .bind(doc.0)
            .fetch_all(&pool)
            .await?;
    let mut connection = pool.acquire().await?;
    for seq in 0..=9 {
        let expected = Materializer::fold(&events[..seq as usize])?;
        let before = read_state_at(&mut connection, doc, seq).await?;
        let published = postgres::take(&pool, doc, seq, Limits::default()).await?;
        assert_eq!(published.through_seq, seq);
        assert_eq!(
            postgres::load(&pool, doc, seq, Limits::default()).await?,
            expected
        );
        let after = read_state_at(&mut connection, doc, seq).await?;
        assert_eq!(before.state, after.state);
        assert_eq!(after.snapshot_seq, seq);
        assert_eq!(after.checkpoint_format, CheckpointFormat::SharedV1);
        assert_eq!(after.replayed_events, 0);
        assert_eq!(after.state, expected);
        let repeated = postgres::take(&pool, doc, seq, Limits::default()).await?;
        assert_eq!(repeated.root, published.root);
        assert_eq!(repeated.stats.new_objects, 0);
    }
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn failed_and_interrupted_publication_roll_back_and_can_retry(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (_, doc, _) = seed(&pool).await?;
    // The budget fails before the buffered graph can be published.
    assert!(matches!(
        postgres::take(
            &pool,
            doc,
            1,
            Limits {
                max_objects: 1,
                max_bytes: usize::MAX
            }
        )
        .await,
        Err(Error::Limit(_))
    ));
    assert_eq!(object_count(&pool, doc).await, 0);
    let manifests: i64 = sqlx::query_scalar("select count(*) from shared_checkpoint")
        .fetch_one(&pool)
        .await?;
    assert_eq!(manifests, 0);
    for seq in [-1, 2, i64::MAX] {
        assert!(postgres::take(&pool, doc, seq, Limits::default())
            .await
            .is_err());
    }
    assert_eq!(object_count(&pool, doc).await, 0);
    // Explicit transaction interruption after writing a complete reachable graph.
    let mut tx = pool.begin().await?;
    let state = read_state_at(&mut tx, doc, 1).await?.state;
    engine_core::shared_checkpoint::write_state(
        &mut PgStore::new(&mut tx),
        doc,
        &state,
        Limits::default(),
    )
    .await?;
    tx.rollback().await?;
    assert_eq!(object_count(&pool, doc).await, 0);
    postgres::take(&pool, doc, 1, Limits::default()).await?;
    assert_eq!(
        postgres::load(&pool, doc, 1, Limits::default()).await?,
        state
    );
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_publication_is_idempotent(pool: PgPool) -> anyhow::Result<()> {
    let (actor, doc, node) = seed(&pool).await?;
    for index in 0..20 {
        append(
            &pool,
            doc,
            &EventPayload::ChoiceRemoved {
                node_id: node.clone(),
                choice_id: NodeId(format!("removed-{index}")),
            },
            actor,
        )
        .await?;
    }
    let (a, b) = tokio::join!(
        postgres::take(&pool, doc, 21, Limits::default()),
        postgres::take(&pool, doc, 21, Limits::default())
    );
    let (a, b) = (a?, b?);
    assert_eq!(a.root, b.root);
    assert!(a.stats.new_objects == 0 || b.stats.new_objects == 0);
    assert_eq!(
        object_count(&pool, doc).await as usize,
        a.stats.new_objects + b.stats.new_objects
    );
    let manifests: i64 = sqlx::query_scalar("select count(*) from shared_checkpoint")
        .fetch_one(&pool)
        .await?;
    assert_eq!(manifests, 1);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn scope_immutability_and_audited_erasure_are_preserved(pool: PgPool) -> anyhow::Result<()> {
    let (actor, doc, _) = seed(&pool).await?;
    let (_, other, _) = seed(&pool).await?;
    let published = postgres::take(&pool, doc, 1, Limits::default()).await?;
    let mut connection = pool.acquire().await?;
    assert!(matches!(
        read_state(
            &mut PgStore::new(&mut connection),
            other,
            &published.root,
            Limits::default()
        )
        .await,
        Err(Error::Missing(_))
    ));
    postgres::take(&pool, other, 1, Limits::default()).await?;
    // New streaming content shares the exact same immutability/erasure boundary.
    for document in [doc, other] {
        let mut tx = pool.begin().await?;
        engine_core::shared_checkpoint::content::write(
            &mut PgStore::new(&mut tx),
            document,
            &mut b"retained asset".as_slice(),
            Limits::default(),
        )
        .await?;
        tx.commit().await?;
    }
    let other_count = object_count(&pool, other).await;
    for query in [
        "update checkpoint_object set bytes=bytes where document_id=$1",
        "delete from checkpoint_object where document_id=$1",
        "update shared_checkpoint set state_root=state_root where document_id=$1",
        "delete from shared_checkpoint where document_id=$1",
        "delete from document where id=$1",
    ] {
        assert!(
            sqlx::query(query).bind(doc.0).execute(&pool).await.is_err(),
            "{query}"
        );
    }
    sqlx::query("update document set deleted_at=now() where id=$1")
        .bind(doc.0)
        .execute(&pool)
        .await?;
    assert!(postgres::take(&pool, doc, 1, Limits::default())
        .await
        .is_err());
    assert!(postgres::load(&pool, doc, 1, Limits::default())
        .await
        .is_err());
    let mut tx = pool.begin().await?;
    sqlx::query("insert into erasure_receipt(resource_id,kind,actor_id,reason,counts) values($1,'documents',$2,'owner_request','{}')")
        .bind(doc.0).bind(actor.0).execute(&mut *tx).await?;
    sqlx::query("delete from document where id=$1")
        .bind(doc.0)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert_eq!(object_count(&pool, doc).await, 0);
    let remaining: i64 =
        sqlx::query_scalar("select count(*) from shared_checkpoint where document_id=$1")
            .bind(doc.0)
            .fetch_one(&pool)
            .await?;
    assert_eq!(remaining, 0);
    assert_eq!(object_count(&pool, other).await, other_count);
    assert!(postgres::load(&pool, other, 1, Limits::default())
        .await
        .is_ok());
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn forged_metadata_and_corrupt_stored_objects_fail_closed(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (_, doc, _) = seed(&pool).await?;
    let root = "a".repeat(64);
    // Simulate pre-existing corrupt storage without weakening immutable triggers.
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(doc.0)
        .bind(&root)
        .bind(b"corrupt".as_slice())
        .execute(&pool)
        .await?;
    sqlx::query("insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash) values($1,0,1,$2,$3)")
        .bind(doc.0).bind(&root).bind(vec![0u8;32]).execute(&pool).await?;
    assert!(matches!(
        postgres::load(&pool, doc, 0, Limits::default()).await,
        Err(Error::HashMismatch)
    ));
    assert!(matches!(
        postgres::take(&pool, doc, 0, Limits::default()).await,
        Err(Error::Invalid(
            "different checkpoint already published at revision"
        ))
    ));
    assert_eq!(object_count(&pool, doc).await, 1);
    let engine = SnapshotEngine::new(pool.clone()).with_periodic_storage(PeriodicStorage::SharedV1);
    assert!(engine.read_current_state(doc).await.is_err());
    assert!(engine.ensure_recent(doc, 0).await.is_err());
    let snapshots: i64 = sqlx::query_scalar("select count(*) from snapshot")
        .fetch_one(&pool)
        .await?;
    assert_eq!(
        snapshots, 0,
        "corruption must not become a legacy capacity fallback"
    );
    sqlx::query("insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash) values($1,1,1,$2,$3)")
        .bind(doc.0).bind(&root).bind(vec![0u8;32]).execute(&pool).await?;
    assert!(matches!(
        postgres::load(&pool, doc, 1, Limits::default()).await,
        Err(Error::Invalid("checkpoint version or chain position"))
    ));
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_publication_duplicate_and_reordered_retries(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    let node2 = NodeId(ulid::Ulid::generate().to_string());
    sqlx::query(
        "insert into node(id,document_id,type,pos,current_fields) values($1,$2,'section','a1','{}')",
    )
    .bind(&node2.0)
    .bind(document.0)
    .execute(&pool)
    .await?;
    append(
        &pool,
        document,
        &EventPayload::NodeCreated {
            node_id: node2.clone(),
            node_type: NodeType::Section,
            parent_id: Some(node.clone()),
            pos: "a1".into(),
            fields: json!({"text": "Child node"}),
            var_name: None,
        },
        actor,
    )
    .await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node2.clone(),
            field: "text".into(),
            value: json!("Edited text"),
        },
        actor,
    )
    .await?;

    // Initial incremental publication at rev 1: no base exists -> fallback_ran is true
    let p1 = postgres::take_incremental(&pool, document, 1, Limits::default()).await?;
    assert_eq!(p1.through_seq, 1);
    assert!(p1.fallback_ran);
    assert_eq!(p1.base_seq, None);

    // Incremental publication at rev 2: uses rev 1 as base -> fallback_ran is false
    let p2 = postgres::take_incremental(&pool, document, 2, Limits::default()).await?;
    assert_eq!(p2.through_seq, 2);
    assert!(!p2.fallback_ran);
    assert_eq!(p2.base_seq, Some(1));
    assert!(p2.stats.new_objects > 0);

    // Duplicate retry at rev 2: same root, 0 new objects
    let p2_retry = postgres::take_incremental(&pool, document, 2, Limits::default()).await?;
    assert_eq!(p2_retry.root, p2.root);
    assert_eq!(p2_retry.stats.new_objects, 0);

    // Incremental publication at rev 3: uses rev 2 as base
    let p3 = postgres::take_incremental(&pool, document, 3, Limits::default()).await?;
    assert_eq!(p3.through_seq, 3);
    assert!(!p3.fallback_ran);
    assert_eq!(p3.base_seq, Some(2));

    // Reordered retry at rev 2: returns p2.root
    let p2_reordered = postgres::take_incremental(&pool, document, 2, Limits::default()).await?;
    assert_eq!(p2_reordered.root, p2.root);

    // Reordered retry at rev 1: returns p1.root
    let p1_reordered = postgres::take_incremental(&pool, document, 1, Limits::default()).await?;
    assert_eq!(p1_reordered.root, p1.root);

    // All 3 match history
    for seq in 1..=3 {
        let loaded = postgres::load(&pool, document, seq, Limits::default()).await?;
        let events: Vec<Event> =
            sqlx::query_as("select * from event where document_id=$1 and seq <= $2 order by seq")
                .bind(document.0)
                .bind(seq)
                .fetch_all(&pool)
                .await?;
        let expected = Materializer::fold(&events)?;
        assert_eq!(loaded, expected);
    }
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_publication_concurrent_same_revision(pool: PgPool) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("Concurrent update"),
        },
        actor,
    )
    .await?;

    // Seed base checkpoint at rev 1
    let p1 = postgres::take_incremental(&pool, document, 1, Limits::default()).await?;
    assert!(p1.fallback_ran);

    // Two concurrent tasks publishing rev 2
    let pool1 = pool.clone();
    let pool2 = pool.clone();
    let t1 = tokio::spawn(async move {
        postgres::take_incremental(&pool1, document, 2, Limits::default()).await
    });
    let t2 = tokio::spawn(async move {
        postgres::take_incremental(&pool2, document, 2, Limits::default()).await
    });

    let (res1, res2) = tokio::try_join!(t1, t2)?;
    let p2_a = res1?;
    let p2_b = res2?;
    assert_eq!(p2_a.root, p2_b.root);
    assert_eq!(p2_a.through_seq, 2);
    assert_eq!(p2_b.through_seq, 2);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_publication_missing_base_and_fallback(pool: PgPool) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;

    // Auto-selection with no earlier base: falls back to full typed write
    let p1 = postgres::take_incremental(&pool, document, 1, Limits::default()).await?;
    assert!(p1.fallback_ran);
    assert_eq!(p1.base_seq, None);

    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("rev 2 edit"),
        },
        actor,
    )
    .await?;

    // Explicit base requested that does not exist: fails with Error::Invalid
    let err =
        postgres::take_incremental_with_base(&pool, document, 2, Some(999), Limits::default())
            .await
            .unwrap_err();
    assert!(matches!(err, Error::Invalid("base checkpoint not found")));
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_publication_quota_failure_rolls_back_atomically(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("New label"),
        },
        actor,
    )
    .await?;

    // Establish base at rev 1
    postgres::take_incremental(&pool, document, 1, Limits::default()).await?;
    let initial_count = object_count(&pool, document).await;

    // Call take_incremental with impossible quota limits
    let impossible = Limits {
        max_objects: 1,
        max_bytes: 10,
    };
    let err = postgres::take_incremental(&pool, document, 2, impossible)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Limit(_)));

    // Quotas and writes must roll back completely
    assert_eq!(object_count(&pool, document).await, initial_count);
    let checkpoints_at_2: i64 = sqlx::query_scalar(
        "select count(*) from shared_checkpoint where document_id=$1 and through_seq=2",
    )
    .bind(document.0)
    .fetch_one(&pool)
    .await?;
    assert_eq!(checkpoints_at_2, 0);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_publication_corrupted_reused_objects_fails_closed(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("Edit for rev 2"),
        },
        actor,
    )
    .await?;

    // Simulate pre-existing corrupt base checkpoint at rev 1
    let dummy_root = "c".repeat(64);
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(document.0)
        .bind(&dummy_root)
        .bind(b"corrupted_bytes".as_slice())
        .execute(&pool)
        .await?;
    let chain = postgres::chain_at(&mut *pool.acquire().await?, document, 1).await?;
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         values($1,1,2,$2,$3)",
    )
    .bind(document.0)
    .bind(&dummy_root)
    .bind(&chain)
    .execute(&pool)
    .await?;

    // Publishing rev 2 incrementally should attempt to use rev 1 base, detect corruption, and fail closed
    let err = postgres::take_incremental(&pool, document, 2, Limits::default())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Invalid(_) | Error::HashMismatch));

    // Revision 2 must NOT have been published
    let count_2: i64 = sqlx::query_scalar(
        "select count(*) from shared_checkpoint where document_id=$1 and through_seq=2",
    )
    .bind(document.0)
    .fetch_one(&pool)
    .await?;
    assert_eq!(count_2, 0);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_publication_erasure_races_rejected(pool: PgPool) -> anyhow::Result<()> {
    let (_, document, _) = seed(&pool).await?;
    sqlx::query("update document set deleted_at=now() where id=$1")
        .bind(document.0)
        .execute(&pool)
        .await?;

    let err = postgres::take_incremental(&pool, document, 1, Limits::default())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Invalid("document missing or in trash")
    ));
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_v3_publication_happy_path_and_retries(pool: PgPool) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!("rev 2 edit"),
        },
        actor,
    )
    .await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("rev 3 edit"),
        },
        actor,
    )
    .await?;

    // Initial incremental v3 publication at rev 1: no base exists -> fallback_ran is true
    let p1 = postgres::take_incremental_v3(&pool, document, 1, Limits::default()).await?;
    assert_eq!(p1.through_seq, 1);
    assert!(p1.fallback_ran);
    assert_eq!(p1.base_seq, None);

    // Incremental v3 publication at rev 2: uses rev 1 as base -> fallback_ran is false
    let p2 = postgres::take_incremental_v3(&pool, document, 2, Limits::default()).await?;
    assert_eq!(p2.through_seq, 2);
    assert!(!p2.fallback_ran);
    assert_eq!(p2.base_seq, Some(1));
    assert!(p2.stats.new_objects > 0);

    // Duplicate retry at rev 2: same root, 0 new objects
    let p2_retry = postgres::take_incremental_v3(&pool, document, 2, Limits::default()).await?;
    assert_eq!(p2_retry.root, p2.root);
    assert_eq!(p2_retry.stats.new_objects, 0);

    // Incremental v3 publication at rev 3: uses rev 2 as base
    let p3 = postgres::take_incremental_v3(&pool, document, 3, Limits::default()).await?;
    assert_eq!(p3.through_seq, 3);
    assert!(!p3.fallback_ran);
    assert_eq!(p3.base_seq, Some(2));

    // Reordered retry at rev 2: returns p2.root
    let p2_reordered = postgres::take_incremental_v3(&pool, document, 2, Limits::default()).await?;
    assert_eq!(p2_reordered.root, p2.root);

    // Reordered retry at rev 1: returns p1.root
    let p1_reordered = postgres::take_incremental_v3(&pool, document, 1, Limits::default()).await?;
    assert_eq!(p1_reordered.root, p1.root);

    // Verify all 3 load accurately
    for seq in 1..=3 {
        let loaded = postgres::load(&pool, document, seq, Limits::default()).await?;
        let events: Vec<Event> =
            sqlx::query_as("select * from event where document_id=$1 and seq <= $2 order by seq")
                .bind(document.0)
                .bind(seq)
                .fetch_all(&pool)
                .await?;
        let expected = Materializer::fold(&events)?;
        assert_eq!(loaded, expected);
    }
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_v3_mixed_codec_history_and_base_isolation(pool: PgPool) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!("rev 2 edit"),
        },
        actor,
    )
    .await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!("rev 3 edit"),
        },
        actor,
    )
    .await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("rev 4 edit"),
        },
        actor,
    )
    .await?;

    // Rev 1 published with Codec::V1
    let p1 = postgres::take_with_codec(&pool, document, 1, Limits::default(), postgres::Codec::V1)
        .await?;
    assert_eq!(p1.through_seq, 1);

    // Rev 2 published with Codec::V2 (incremental)
    let p2 = postgres::take_incremental(&pool, document, 2, Limits::default()).await?;
    assert_eq!(p2.through_seq, 2);
    // V2 cannot use V1 as base -> fallback_ran
    assert!(p2.fallback_ran);
    assert_eq!(p2.base_seq, None);

    // Rev 3 published with Codec::V3 (incremental)
    // Auto-selects earlier V3 base: none exists! So fallback_ran is true
    let p3 = postgres::take_incremental_v3(&pool, document, 3, Limits::default()).await?;
    assert_eq!(p3.through_seq, 3);
    assert!(p3.fallback_ran);
    assert_eq!(p3.base_seq, None);

    // Explicitly requesting rev 2 (Codec::V2) as base for V3 incremental at rev 4: rejected
    let err =
        postgres::take_incremental_v3_with_base(&pool, document, 4, Some(2), Limits::default())
            .await
            .unwrap_err();
    assert!(matches!(err, Error::Invalid("base checkpoint not found")));

    // Explicitly requesting rev 3 (Codec::V3) as base for V2 incremental at rev 4: rejected
    let err = postgres::take_incremental_with_base(&pool, document, 4, Some(3), Limits::default())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Invalid("base checkpoint not found")));

    // Rev 4 published with Codec::V3 (incremental)
    // Auto-selects earlier V3 base: selects rev 3! (Ignores rev 2 V2 and rev 1 V1)
    let p4 = postgres::take_incremental_v3(&pool, document, 4, Limits::default()).await?;
    assert_eq!(p4.through_seq, 4);
    assert!(!p4.fallback_ran);
    assert_eq!(p4.base_seq, Some(3));

    // Historical reads across all revisions succeed with their respective codecs
    for seq in 1..=4 {
        let loaded = postgres::load(&pool, document, seq, Limits::default()).await?;
        let events: Vec<Event> =
            sqlx::query_as("select * from event where document_id=$1 and seq <= $2 order by seq")
                .bind(document.0)
                .bind(seq)
                .fetch_all(&pool)
                .await?;
        let expected = Materializer::fold(&events)?;
        assert_eq!(loaded, expected);
    }
    Ok(())
}

async fn checkpoint_root(pool: &PgPool, document: DocumentId, seq: i64) -> Address {
    let root: String = sqlx::query_scalar(
        "select state_root from shared_checkpoint where document_id=$1 and through_seq=$2",
    )
    .bind(document.0)
    .bind(seq)
    .fetch_one(pool)
    .await
    .unwrap();
    Address::try_from(root).unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn retention_report_keeps_what_a_kept_incremental_checkpoint_reaches(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    let snapshot = SnapshotEngine::new(pool.clone())
        .with_named_storage(NamedStorage::SharedV2)
        .take(document, SnapshotReason::Deployed)
        .await?;
    let edit = EventPayload::FieldEdited {
        node_id: node,
        field: "label".into(),
        value: json!("rev 2 edit"),
    };
    append(&pool, document, &edit, actor).await?;
    postgres::take_incremental_v3(&pool, document, 1, Limits::default()).await?;
    let increment = postgres::take_incremental_v3(&pool, document, 2, Limits::default()).await?;
    assert_eq!(increment.base_seq, Some(1));

    let limits = Limits::default();
    sqlx::query(
        "insert into workspace_draft(document_id,name,base_seq,base_state,created_by)
         select $1::uuid,'draft',1,jsonb_build_object('$dynodoc_state',2,'root',state_root),$2::uuid
         from shared_checkpoint where document_id=$1 and through_seq=1",
    )
    .bind(document.0)
    .bind(actor.0)
    .execute(&pool)
    .await?;
    let pinned = postgres::retention_report(&pool, document, &[2], limits).await?;
    assert!(
        pinned.outside_keep.is_empty(),
        "a draft base keeps the objects it reaches"
    );
    sqlx::query("delete from workspace_draft where document_id=$1")
        .bind(document.0)
        .execute(&pool)
        .await?;

    let both = postgres::retention_report(&pool, document, &[1, 2], limits).await?;
    assert!(both.outside_keep.is_empty() && both.unreferenced.is_empty());
    let report = postgres::retention_report(&pool, document, &[2], limits).await?;
    assert!(
        !report.outside_keep.is_empty(),
        "objects only the base used are outside the keep set"
    );
    assert!(
        report.unreferenced.is_empty(),
        "the base checkpoint row still reaches them"
    );
    let snapshot_root: String = sqlx::query_scalar("select state_root from snapshot where id=$1")
        .bind(snapshot.id.0)
        .fetch_one(&pool)
        .await?;
    assert!(!report
        .outside_keep
        .contains(&Address::try_from(snapshot_root)?));
    assert!(matches!(
        postgres::retention_report(&pool, document, &[9], limits).await,
        Err(Error::Invalid("checkpoint not found"))
    ));

    // Prune exactly what is outside the keep set, as a database owner outside the
    // runtime role would, then read the increment without its base.
    let mut tx = pool.begin().await?;
    sqlx::query("set local session_replication_role=replica")
        .execute(&mut *tx)
        .await?;
    sqlx::query("delete from shared_checkpoint where document_id=$1 and through_seq=1")
        .bind(document.0)
        .execute(&mut *tx)
        .await?;
    sqlx::query("delete from checkpoint_object where document_id=$1 and address=any($2)")
        .bind(document.0)
        .bind(
            report
                .outside_keep
                .iter()
                .map(Address::as_str)
                .collect::<Vec<_>>(),
        )
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 and seq <= 2 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;
    let loaded = postgres::load(&pool, document, 2, limits).await?;
    assert_eq!(loaded, Materializer::fold(&events)?);
    let after = postgres::retention_report(&pool, document, &[2], limits).await?;
    assert!(after.outside_keep.is_empty() && after.unreferenced.is_empty());
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn retention_report_honours_pins_orphans_limits_and_inventory_pages(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    for n in 2..=3 {
        let edit = EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!(format!("rev {n} edit")),
        };
        append(&pool, document, &edit, actor).await?;
    }
    let limits = Limits::default();
    for (seq, codec) in [
        (1, postgres::Codec::V1),
        (2, postgres::Codec::V2),
        (3, postgres::Codec::V3),
    ] {
        postgres::take_with_codec(&pool, document, seq, limits, codec).await?;
    }
    let (root1, root2) = (
        checkpoint_root(&pool, document, 1).await,
        checkpoint_root(&pool, document, 2).await,
    );

    // Older v1 and v2 roots are outside a keep set of the v3 head, yet still stored roots.
    let report = postgres::retention_report(&pool, document, &[3], limits).await?;
    assert!(report.outside_keep.contains(&root1) && report.outside_keep.contains(&root2));
    assert!(report.unreferenced.is_empty());

    // Staged and published project objects pin an object and everything it reaches.
    let project: uuid::Uuid = sqlx::query_scalar(
        "insert into access_space(name,kind,created_by) values('Pins','project',$1) returning id",
    )
    .bind(actor.0)
    .fetch_one(&pool)
    .await?;
    sqlx::query("insert into project_settings(space_id) values($1)")
        .bind(project)
        .execute(&pool)
        .await?;
    sqlx::query(
        "insert into project_published_object(project_id,state_root,document_id,address)
         values($1,$2,$3,$2)",
    )
    .bind(project)
    .bind(root1.as_str())
    .bind(document.0)
    .execute(&pool)
    .await?;
    sqlx::query(
        "insert into project_staged_object(identity_id,project_id,document_id,address,charged_bytes)
         values($1,$2,$3,$4,1)",
    )
    .bind(actor.0)
    .bind(project)
    .bind(document.0)
    .bind(root2.as_str())
    .execute(&pool)
    .await?;
    let report = postgres::retention_report(&pool, document, &[3], limits).await?;
    assert!(!report.outside_keep.contains(&root1) && !report.outside_keep.contains(&root2));

    // Orphans from nowhere are unreferenced; 2,500 of them span three inventory pages.
    sqlx::query(
        "insert into checkpoint_object(document_id,address,bytes)
         select $1, md5(i::text)||md5((i+1000000)::text), '\\x00'::bytea from generate_series(1,2500) i",
    )
    .bind(document.0)
    .execute(&pool)
    .await?;
    let report = postgres::retention_report(&pool, document, &[3], limits).await?;
    assert_eq!(report.unreferenced.len(), 2500);
    assert!(report.outside_keep.is_superset(&report.unreferenced));

    for tight in [
        Limits {
            max_objects: 1,
            ..limits
        },
        Limits {
            max_bytes: 1,
            ..limits
        },
    ] {
        let err = postgres::retention_report(&pool, document, &[3], tight).await;
        assert!(matches!(err, Err(Error::Limit(_))), "{err:?}");
    }

    // A reachable object that is altered or gone fails the report instead of shrinking it.
    let root3 = checkpoint_root(&pool, document, 3).await;
    let mut tx = pool.begin().await?;
    sqlx::query("set local session_replication_role=replica")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "update checkpoint_object set bytes=decode('00','hex') where document_id=$1 and address=$2",
    )
    .bind(document.0)
    .bind(root3.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    assert!(postgres::retention_report(&pool, document, &[3], limits)
        .await
        .is_err());
    let mut tx = pool.begin().await?;
    sqlx::query("set local session_replication_role=replica")
        .execute(&mut *tx)
        .await?;
    sqlx::query("delete from checkpoint_object where document_id=$1 and address=$2")
        .bind(document.0)
        .bind(root3.as_str())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let err = postgres::retention_report(&pool, document, &[3], limits).await;
    assert!(matches!(err, Err(Error::Missing(_))), "{err:?}");
    Ok(())
}

/// A staged commit may name a state the server already held (no staged-object row of
/// its own); the shared object collector marks it, so the report must keep it too.
#[sqlx::test(migrations = "../../migrations")]
async fn retention_report_pins_the_file_states_of_staged_commits(
    pool: PgPool,
) -> anyhow::Result<()> {
    use engine_core::repository::{Commit, FileEntry, SignedCommit};
    let (actor, document, node) = seed(&pool).await?;
    let edit = EventPayload::FieldEdited {
        node_id: node.clone(),
        field: "label".into(),
        value: json!("rev 2 edit"),
    };
    append(&pool, document, &edit, actor).await?;
    let limits = Limits::default();
    for seq in [1, 2] {
        postgres::take_with_codec(&pool, document, seq, limits, postgres::Codec::V2).await?;
    }
    let root1 = checkpoint_root(&pool, document, 1).await;
    let report = postgres::retention_report(&pool, document, &[2], limits).await?;
    assert!(report.outside_keep.contains(&root1));

    let project: uuid::Uuid = sqlx::query_scalar(
        "insert into access_space(name,kind,created_by) values('Staged','project',$1) returning id",
    )
    .bind(actor.0)
    .fetch_one(&pool)
    .await?;
    sqlx::query("insert into project_settings(space_id) values($1)")
        .bind(project)
        .execute(&pool)
        .await?;
    let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[3; 32]).unwrap();
    let stage = |files: Vec<(&str, DocumentId)>, scope: Vec<uuid::Uuid>| {
        let commit = Commit {
            sealed: None,
            zk_delta: None,
            version: 1,
            project,
            parents: Vec::new(),
            files: files
                .into_iter()
                .map(|(path, document)| {
                    let file = FileEntry {
                        document,
                        state: root1.clone(),
                    };
                    (path.to_string(), file)
                })
                .collect(),
            author_key: String::new(),
            authored_at_ms: 1_700_000_000_000,
            message: "staged".into(),
            recovery: None,
            same_file_resolutions: Vec::new(),
            project_resolutions: Vec::new(),
            relocations: Vec::new(),
            merge_policy: None,
        };
        let signed = SignedCommit::sign(commit, &key).unwrap();
        let pool = pool.clone();
        async move {
            // Only the row matters to this read-only report; skip the staging triggers.
            let mut tx = pool.begin().await?;
            sqlx::query("set local session_replication_role=replica")
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "insert into project_staged_commit(identity_id,project_id,address,body,scope,height,device_id)
                 values($1,$2,$3,$4,$5,0,$6)",
            )
            .bind(actor.0)
            .bind(project)
            .bind(signed.commit.address()?.as_str())
            .bind(serde_json::to_vec(&signed)?)
            .bind(scope)
            .bind(uuid::Uuid::new_v4())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            anyhow::Ok(())
        }
    };

    // Another document's staged commit pins nothing here.
    let other = DocumentId(uuid::Uuid::new_v4());
    stage(vec![("other.docx", other)], vec![other.0]).await?;
    let report = postgres::retention_report(&pool, document, &[2], limits).await?;
    assert!(report.outside_keep.contains(&root1));

    stage(vec![("doc.docx", document)], vec![document.0]).await?;
    let report = postgres::retention_report(&pool, document, &[2], limits).await?;
    assert!(!report.outside_keep.contains(&root1));
    assert!(report.unreferenced.is_empty());
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn retention_report_is_one_snapshot_and_refuses_a_weaker_isolation(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    let edit = EventPayload::FieldEdited {
        node_id: node,
        field: "label".into(),
        value: json!("rev 2 edit"),
    };
    append(&pool, document, &edit, actor).await?;
    let limits = Limits::default();
    postgres::take_incremental_v3(&pool, document, 1, limits).await?;

    let mut weak = pool.acquire().await?;
    let refused = postgres::retention_report_in(&mut weak, document, &[1], limits).await;
    assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
    drop(weak);

    // A publication that commits after the snapshot is not seen, so its objects are
    // not mistaken for orphans of roots the report never read.
    let mut tx = pool.begin().await?;
    sqlx::query("set transaction isolation level repeatable read")
        .execute(&mut *tx)
        .await?;
    sqlx::query("select 1").fetch_one(&mut *tx).await?;
    postgres::take_incremental_v3(&pool, document, 2, limits).await?;
    let report = postgres::retention_report_in(&mut tx, document, &[1], limits).await?;
    assert!(report.unreferenced.is_empty() && report.outside_keep.is_empty());
    tx.rollback().await?;
    let later = postgres::retention_report(&pool, document, &[1], limits).await?;
    assert!(!later.outside_keep.is_empty() && later.unreferenced.is_empty());
    Ok(())
}

async fn table_digests(pool: &PgPool) -> serde_json::Value {
    sqlx::query_scalar(
        "select jsonb_build_object(
            'objects',(select md5(string_agg(t::text,'|' order by t::text)) from checkpoint_object t),
            'checkpoints',(select md5(string_agg(t::text,'|' order by t::text)) from shared_checkpoint t),
            'snapshots',(select md5(string_agg(t::text,'|' order by t::text)) from snapshot t),
            'receipts',(select md5(string_agg(t::text,'|' order by t::text)) from snapshot_verification t),
            'events',(select md5(string_agg(t::text,'|' order by t::text)) from event t),
            'documents',(select md5(string_agg(t::text,'|' order by t::text)) from document t))",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn reencode_check_previews_every_codec_and_changes_nothing(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    // An old-style identity and an annotation, so the state is not only canonical ids.
    sqlx::query(
        "insert into node(id,document_id,type,pos,current_fields) values('legacy-form-1',$1,'form','b0','{}')",
    )
    .bind(document.0)
    .execute(&pool)
    .await?;
    let payloads = [
        EventPayload::NodeCreated {
            node_id: NodeId("legacy-form-1".into()),
            node_type: NodeType::Form,
            parent_id: None,
            pos: "b0".into(),
            fields: json!({"label": "Old"}),
            var_name: None,
        },
        EventPayload::CommentAdded {
            node_id: Some(node.clone()),
            body: "Retained review".into(),
        },
        EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!("Edited"),
        },
    ];
    for payload in &payloads {
        append(&pool, document, payload, actor).await?;
    }
    let limits = Limits::default();
    for (seq, codec) in [
        (1, postgres::Codec::V1),
        (2, postgres::Codec::V2),
        (3, postgres::Codec::V3),
    ] {
        postgres::take_with_codec(&pool, document, seq, limits, codec).await?;
    }
    postgres::take_incremental_v3(&pool, document, 4, limits).await?;

    let before = table_digests(&pool).await;
    for (seq, codec_version) in [(1, 1), (2, 2), (3, 3), (4, 3)] {
        let check = postgres::reencode_check(&pool, document, seq, limits).await?;
        assert_eq!(check.codec_version, codec_version, "revision {seq}");
        assert_eq!(
            check.source_root,
            checkpoint_root(&pool, document, seq).await
        );
        assert!(check.v3.visited_objects > 0 && check.v3.encoded_bytes > 0);
        // Roots differ across codecs by design; a v3 source previews as itself.
        assert_eq!(
            check.v3_root == check.source_root,
            codec_version == 3,
            "revision {seq}"
        );
    }
    assert_eq!(
        table_digests(&pool).await,
        before,
        "the preview wrote nothing"
    );

    // No checkpoint at a revision means nothing to preview; a tight budget is refused.
    let missing = postgres::reencode_check(&pool, document, 5, limits).await;
    assert!(
        matches!(missing, Err(Error::Invalid("checkpoint not found"))),
        "{missing:?}"
    );
    let tight = Limits {
        max_objects: 1,
        ..limits
    };
    assert!(postgres::reencode_check(&pool, document, 4, tight)
        .await
        .is_err());

    // A checkpoint holding another revision's state passes its own chain check, so `load`
    // accepts it, but it is not event replay and the preview says so.
    append(&pool, document, &payloads[2], actor).await?;
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         select document_id,5,codec_version,state_root,
                (select chain_hash from event where document_id=$1 and seq=5)
         from shared_checkpoint where document_id=$1 and through_seq=3",
    )
    .bind(document.0)
    .execute(&pool)
    .await?;
    postgres::load(&pool, document, 5, limits).await?;
    let stale = postgres::reencode_check(&pool, document, 5, limits).await;
    assert!(
        matches!(
            stale,
            Err(Error::Invalid("checkpoint differs from the event history"))
        ),
        "{stale:?}"
    );

    // A corrupted source object fails the preview instead of being re-encoded.
    let mut tx = pool.begin().await?;
    sqlx::query("set local session_replication_role=replica")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "update checkpoint_object set bytes=decode('00','hex') where document_id=$1 and address=$2",
    )
    .bind(document.0)
    .bind(checkpoint_root(&pool, document, 4).await.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    assert!(postgres::reencode_check(&pool, document, 4, limits)
        .await
        .is_err());
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_v3_occupied_target_revision_rejects_conversion(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("rev 2 edit"),
        },
        actor,
    )
    .await?;

    // Publish rev 2 with V2
    let p2_v2 = postgres::take_incremental(&pool, document, 2, Limits::default()).await?;
    assert_eq!(p2_v2.through_seq, 2);

    // Attempting to publish at rev 2 with V3 incremental: rejected with "different checkpoint already published at revision"
    let err = postgres::take_incremental_v3(&pool, document, 2, Limits::default())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Invalid("different checkpoint already published at revision")
    ));

    // Attempting to publish at rev 2 with full V3: rejected as well
    let err = postgres::take_with_codec(&pool, document, 2, Limits::default(), postgres::Codec::V3)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Invalid("different checkpoint already published at revision")
    ));

    // Verify rev 2 in database remains Codec::V2
    let (codec_version, state_root): (i16, String) = sqlx::query_as(
        "select codec_version, state_root from shared_checkpoint where document_id=$1 and through_seq=2",
    )
    .bind(document.0)
    .fetch_one(&pool)
    .await?;
    assert_eq!(codec_version, 2);
    assert_eq!(state_root, p2_v2.root.as_str());
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_v3_invalid_future_and_corrupt_base_fails_closed(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("rev 2 edit"),
        },
        actor,
    )
    .await?;

    // Future explicit base requested (seq 999 > 2): rejected
    let err =
        postgres::take_incremental_v3_with_base(&pool, document, 2, Some(999), Limits::default())
            .await
            .unwrap_err();
    assert!(matches!(err, Error::Invalid("base checkpoint not found")));

    // Equal explicit base requested (seq 2 >= 2): rejected
    let err =
        postgres::take_incremental_v3_with_base(&pool, document, 2, Some(2), Limits::default())
            .await
            .unwrap_err();
    assert!(matches!(err, Error::Invalid("base checkpoint not found")));

    // Simulate corrupted base checkpoint object at rev 1
    let dummy_root = "d".repeat(64);
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(document.0)
        .bind(&dummy_root)
        .bind(b"corrupted_v3_bytes".as_slice())
        .execute(&pool)
        .await?;
    let chain = postgres::chain_at(&mut *pool.acquire().await?, document, 1).await?;
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         values($1,1,3,$2,$3)",
    )
    .bind(document.0)
    .bind(&dummy_root)
    .bind(&chain)
    .execute(&pool)
    .await?;

    // Publishing rev 2 incrementally fails closed
    let err = postgres::take_incremental_v3(&pool, document, 2, Limits::default())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Invalid(_) | Error::HashMismatch));

    // Revision 2 was not published
    let count_2: i64 = sqlx::query_scalar(
        "select count(*) from shared_checkpoint where document_id=$1 and through_seq=2",
    )
    .bind(document.0)
    .fetch_one(&pool)
    .await?;
    assert_eq!(count_2, 0);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_v3_quota_failure_rolls_back_atomically(pool: PgPool) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("New v3 label"),
        },
        actor,
    )
    .await?;

    postgres::take_incremental_v3(&pool, document, 1, Limits::default()).await?;

    let impossible = Limits {
        max_objects: 1,
        max_bytes: 5,
    };
    let err = postgres::take_incremental_v3(&pool, document, 2, impossible)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Limit(_)));

    let count_2: i64 = sqlx::query_scalar(
        "select count(*) from shared_checkpoint where document_id=$1 and through_seq=2",
    )
    .bind(document.0)
    .fetch_one(&pool)
    .await?;
    assert_eq!(count_2, 0);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_v3_concurrent_same_revision(pool: PgPool) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("Concurrent v3 update"),
        },
        actor,
    )
    .await?;

    postgres::take_incremental_v3(&pool, document, 1, Limits::default()).await?;

    let pool1 = pool.clone();
    let pool2 = pool.clone();
    let h1 = tokio::spawn(async move {
        postgres::take_incremental_v3(&pool1, document, 2, Limits::default()).await
    });
    let h2 = tokio::spawn(async move {
        postgres::take_incremental_v3(&pool2, document, 2, Limits::default()).await
    });

    let (r1, r2) = tokio::join!(h1, h2);
    let p1 = r1??;
    let p2 = r2??;

    assert_eq!(p1.root, p2.root);
    assert_eq!(p1.through_seq, 2);
    assert_eq!(p2.through_seq, 2);

    let (codec_version, state_root): (i16, String) = sqlx::query_as(
        "select codec_version, state_root from shared_checkpoint where document_id=$1 and through_seq=2",
    )
    .bind(document.0)
    .fetch_one(&pool)
    .await?;
    assert_eq!(codec_version, 3);
    assert_eq!(state_root, p1.root.as_str());
    Ok(())
}

/// Decision 034: periodic shared-v3 publication writes only the nodes a tail
/// changed, and the result equals a full v3 write of the replayed state.
#[sqlx::test(migrations = "../../migrations")]
async fn changed_node_publication_matches_full_replay(pool: PgPool) -> anyhow::Result<()> {
    use engine_core::shared_checkpoint::MemoryStore;
    let (actor, document, root) = seed(&pool).await?;
    // Events name their node; the node row must exist first.
    let row = |id: NodeId| {
        let pool = pool.clone();
        async move {
            sqlx::query("insert into node(id,document_id,type,pos) values($1,$2,'item','b')")
                .bind(&id.0)
                .bind(document.0)
                .execute(&pool)
                .await
        }
    };
    let mut ids = Vec::new();
    for i in 0..300 {
        let id = NodeId(ulid::Ulid::generate().to_string());
        row(id.clone()).await?;
        append(
            &pool,
            document,
            &EventPayload::NodeCreated {
                node_id: id.clone(),
                node_type: NodeType::Item,
                parent_id: Some(root.clone()),
                pos: format!("b{i:05}"),
                fields: json!({"label": format!("Paragraph {i}"), "content": {"type":"paragraph","content":[{"type":"text","text":format!("Paragraph {i}")}]}}),
                var_name: None,
            },
            actor,
        )
        .await?;
        ids.push(id);
    }
    let engine = SnapshotEngine::new(pool.clone()).with_periodic_storage(PeriodicStorage::SharedV3);
    engine.ensure_recent(document, 0).await?; // no v3 base yet: a full v3 write
    let before = object_count(&pool, document).await;
    let created = NodeId(ulid::Ulid::generate().to_string());
    row(created.clone()).await?;
    let tail = [
        EventPayload::FieldEdited {
            node_id: ids[3].clone(),
            field: "label".into(),
            value: json!("Edited"),
        },
        EventPayload::NodeMoved {
            node_id: ids[4].clone(),
            new_parent_id: Some(root.clone()),
            new_pos: "a5".into(),
        },
        EventPayload::NodeDeleted {
            node_id: ids[5].clone(),
        },
        EventPayload::NodeCreated {
            node_id: created,
            node_type: NodeType::Item,
            parent_id: Some(root.clone()),
            pos: "z0".into(),
            fields: json!({"label": "New"}),
            var_name: None,
        },
    ];
    for payload in &tail {
        append(&pool, document, payload, actor).await?;
    }
    engine.ensure_recent(document, 0).await?;
    let seq = 301 + tail.len() as i64;
    let (codec, root_address): (i16, String) = sqlx::query_as(
        "select codec_version,state_root from shared_checkpoint where document_id=$1 and through_seq=$2",
    )
    .bind(document.0)
    .bind(seq)
    .fetch_one(&pool)
    .await?;
    assert_eq!(codec, 3);
    let events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;
    let replayed = Materializer::fold(&events)?;
    let (full, _) = postgres::Codec::V3
        .write(
            &mut MemoryStore::default(),
            document,
            &replayed,
            Limits::default(),
        )
        .await?;
    assert_eq!(root_address, full.as_str());
    let mut connection = pool.acquire().await?;
    let history = read_state_at(&mut connection, document, seq).await?;
    assert_eq!(history.checkpoint_format, CheckpointFormat::SharedV3);
    assert_eq!(history.state, replayed);
    // Four changed nodes, their map path and the state root, not the document.
    let added = object_count(&pool, document).await - before;
    assert!(
        added > 0 && added < 60,
        "{added} objects for a four-node change"
    );
    // A tail with a comment takes the full incremental path, with the same result.
    append(
        &pool,
        document,
        &EventPayload::CommentAdded {
            node_id: Some(ids[1].clone()),
            body: "Check this".into(),
        },
        actor,
    )
    .await?;
    let published = postgres::take_changed_v3(&pool, document, seq + 1, Limits::default()).await?;
    assert!(published.fallback_ran);
    let history = read_state_at(&mut connection, document, seq + 1).await?;
    assert_eq!(history.state.comments.len(), 1);
    Ok(())
}

/// Decision 034: a periodic shared write over the stored object budget is rolled back
/// and a legacy checkpoint is kept, instead of failing the caller.
#[sqlx::test(migrations = "../../migrations")]
async fn periodic_publication_over_the_object_budget_keeps_a_legacy_checkpoint(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    let defaults: (i64, i64) = sqlx::query_as(
        "select (select column_default::bigint from information_schema.columns where table_name='checkpoint_storage_document' and column_name='object_limit'),
                (select column_default::bigint from information_schema.columns where table_name='checkpoint_storage_account' and column_name='object_limit')",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(defaults, (16_000_000, 64_000_000));
    sqlx::query(
        "insert into checkpoint_storage_account(identity_id) values($1) on conflict do nothing",
    )
    .bind(actor.0)
    .execute(&pool)
    .await?;
    sqlx::query("insert into checkpoint_storage_document(document_id,identity_id,object_limit) values($1,$2,3)")
        .bind(document.0)
        .bind(actor.0)
        .execute(&pool)
        .await?;
    append(
        &pool,
        document,
        &EventPayload::FieldEdited {
            node_id: node,
            field: "label".into(),
            value: json!("Over budget"),
        },
        actor,
    )
    .await?;
    SnapshotEngine::new(pool.clone())
        .with_periodic_storage(PeriodicStorage::SharedV3)
        .ensure_recent(document, 0)
        .await?;
    assert_eq!(
        object_count(&pool, document).await,
        0,
        "the shared write rolled back"
    );
    let legacy: i64 =
        sqlx::query_scalar("select count(*) from snapshot where document_id=$1 and through_seq=2")
            .bind(document.0)
            .fetch_one(&pool)
            .await?;
    assert_eq!(legacy, 1);
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn incremental_v3_multi_codec_selection_and_replay_equivalence(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;

    for i in 2..=35 {
        append(
            &pool,
            document,
            &EventPayload::FieldEdited {
                node_id: node.clone(),
                field: "label".into(),
                value: json!(format!("Rev {i} edit")),
            },
            actor,
        )
        .await?;
    }

    // Rev 10: publish Codec::V1
    let p1 = postgres::take_with_codec(&pool, document, 10, Limits::default(), postgres::Codec::V1)
        .await?;
    assert_eq!(p1.through_seq, 10);

    // Rev 20: publish Codec::V2 (incremental)
    let p2 = postgres::take_incremental(&pool, document, 20, Limits::default()).await?;
    assert_eq!(p2.through_seq, 20);

    // Rev 30: publish Codec::V3 (incremental)
    let p3 = postgres::take_incremental_v3(&pool, document, 30, Limits::default()).await?;
    assert_eq!(p3.through_seq, 30);

    let all_events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;

    let mut connection = pool.acquire().await?;

    // Verify historical reads at exact checkpoint boundaries
    let h10 = read_state_at(&mut connection, document, 10).await?;
    assert_eq!(h10.checkpoint_format, CheckpointFormat::SharedV1);
    assert_eq!(h10.snapshot_seq, 10);
    assert_eq!(h10.replayed_events, 0);
    assert_eq!(h10.state, Materializer::fold(&all_events[..10])?);

    let h20 = read_state_at(&mut connection, document, 20).await?;
    assert_eq!(h20.checkpoint_format, CheckpointFormat::SharedV2);
    assert_eq!(h20.snapshot_seq, 20);
    assert_eq!(h20.replayed_events, 0);
    assert_eq!(h20.state, Materializer::fold(&all_events[..20])?);

    let h30 = read_state_at(&mut connection, document, 30).await?;
    assert_eq!(h30.checkpoint_format, CheckpointFormat::SharedV3);
    assert_eq!(h30.snapshot_seq, 30);
    assert_eq!(h30.replayed_events, 0);
    assert_eq!(h30.state, Materializer::fold(&all_events[..30])?);

    // Verify historical reads at intermediate revisions (tail folding on top of closest checkpoint)
    let h15 = read_state_at(&mut connection, document, 15).await?;
    assert_eq!(h15.checkpoint_format, CheckpointFormat::SharedV1);
    assert_eq!(h15.snapshot_seq, 10);
    assert_eq!(h15.replayed_events, 5);
    assert_eq!(h15.state, Materializer::fold(&all_events[..15])?);

    let h25 = read_state_at(&mut connection, document, 25).await?;
    assert_eq!(h25.checkpoint_format, CheckpointFormat::SharedV2);
    assert_eq!(h25.snapshot_seq, 20);
    assert_eq!(h25.replayed_events, 5);
    assert_eq!(h25.state, Materializer::fold(&all_events[..25])?);

    let h35 = read_state_at(&mut connection, document, 35).await?;
    assert_eq!(h35.checkpoint_format, CheckpointFormat::SharedV3);
    assert_eq!(h35.snapshot_seq, 30);
    assert_eq!(h35.replayed_events, 5);
    assert_eq!(h35.state, Materializer::fold(&all_events[..35])?);

    // Verify background periodic snapshot selection with SharedV3
    let engine = SnapshotEngine::new(pool.clone()).with_periodic_storage(PeriodicStorage::SharedV3);
    engine.ensure_recent(document, 0).await?;
    let latest_v3: (i16, i64) = sqlx::query_as(
        "select codec_version, through_seq from shared_checkpoint where document_id=$1 and through_seq=35",
    )
    .bind(document.0)
    .fetch_one(&pool)
    .await?;
    assert_eq!(latest_v3.0, 3);
    assert_eq!(latest_v3.1, 35);

    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn corrupted_checkpoint_transparent_fallback_to_prior_valid_codec(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;

    for i in 2..=35 {
        append(
            &pool,
            document,
            &EventPayload::FieldEdited {
                node_id: node.clone(),
                field: "label".into(),
                value: json!(format!("Rev {i} edit")),
            },
            actor,
        )
        .await?;
    }

    // Rev 10: publish Codec::V1
    postgres::take_with_codec(&pool, document, 10, Limits::default(), postgres::Codec::V1).await?;

    // Rev 20: publish Codec::V2 (incremental)
    postgres::take_incremental(&pool, document, 20, Limits::default()).await?;

    // Rev 30: publish Codec::V3 (incremental)
    postgres::take_incremental_v3(&pool, document, 30, Limits::default()).await?;

    let all_events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;

    let mut connection = pool.acquire().await?;

    // Inject a corrupted checkpoint candidate at rev 32 with Codec::V3
    let corrupt_root_32 = "e".repeat(64);
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(document.0)
        .bind(&corrupt_root_32)
        .bind(b"corrupt_v3_data".as_slice())
        .execute(&pool)
        .await?;
    let chain_32 = postgres::chain_at(&mut connection, document, 32).await?;
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         values($1,32,3,$2,$3)",
    )
    .bind(document.0)
    .bind(&corrupt_root_32)
    .bind(&chain_32)
    .execute(&pool)
    .await?;

    // Reading at rev 35: candidate 32 is corrupt, so it falls back to valid candidate 30 (V3)
    let h35 = read_state_at(&mut connection, document, 35).await?;
    assert_eq!(h35.checkpoint_format, CheckpointFormat::SharedV3);
    assert_eq!(h35.snapshot_seq, 30);
    assert_eq!(h35.replayed_events, 5);
    assert_eq!(h35.state, Materializer::fold(&all_events[..35])?);

    // Now inject another corrupted candidate at rev 31 with Codec::V2
    let corrupt_root_31 = "f".repeat(64);
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(document.0)
        .bind(&corrupt_root_31)
        .bind(b"corrupt_v2_data".as_slice())
        .execute(&pool)
        .await?;
    let chain_31 = postgres::chain_at(&mut connection, document, 31).await?;
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         values($1,31,2,$2,$3)",
    )
    .bind(document.0)
    .bind(&corrupt_root_31)
    .bind(&chain_31)
    .execute(&pool)
    .await?;

    // Reading at rev 31: candidate 31 (corrupt V2) fails, falls back to candidate 30 (valid V3)
    let h31 = read_state_at(&mut connection, document, 31).await?;
    assert_eq!(h31.checkpoint_format, CheckpointFormat::SharedV3);
    assert_eq!(h31.snapshot_seq, 30);
    assert_eq!(h31.replayed_events, 1);
    assert_eq!(h31.state, Materializer::fold(&all_events[..31])?);

    // Reading at rev 25: candidate 25 (if corrupt) falls back to candidate 20 (valid V2)
    let corrupt_root_25 = "a".repeat(64);
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(document.0)
        .bind(&corrupt_root_25)
        .bind(b"corrupt_v2_at_25".as_slice())
        .execute(&pool)
        .await?;
    let chain_25 = postgres::chain_at(&mut connection, document, 25).await?;
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         values($1,25,2,$2,$3)",
    )
    .bind(document.0)
    .bind(&corrupt_root_25)
    .bind(&chain_25)
    .execute(&pool)
    .await?;

    let h25 = read_state_at(&mut connection, document, 25).await?;
    assert_eq!(h25.checkpoint_format, CheckpointFormat::SharedV2);
    assert_eq!(h25.snapshot_seq, 20);
    assert_eq!(h25.replayed_events, 5);
    assert_eq!(h25.state, Materializer::fold(&all_events[..25])?);

    // If candidate at 15 is corrupt: falls back to 10 (V1)
    let corrupt_root_15 = "b".repeat(64);
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(document.0)
        .bind(&corrupt_root_15)
        .bind(b"corrupt_v1_at_15".as_slice())
        .execute(&pool)
        .await?;
    let chain_15 = postgres::chain_at(&mut connection, document, 15).await?;
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         values($1,15,1,$2,$3)",
    )
    .bind(document.0)
    .bind(&corrupt_root_15)
    .bind(&chain_15)
    .execute(&pool)
    .await?;

    let h15 = read_state_at(&mut connection, document, 15).await?;
    assert_eq!(h15.checkpoint_format, CheckpointFormat::SharedV1);
    assert_eq!(h15.snapshot_seq, 10);
    assert_eq!(h15.replayed_events, 5);
    assert_eq!(h15.state, Materializer::fold(&all_events[..15])?);

    Ok(())
}

/// A periodic checkpoint at `seq` that fails to read: its root object is not a graph.
async fn inject_corrupt_checkpoint(pool: &PgPool, document: DocumentId, seq: i64, bad_chain: bool) {
    let root = format!("{seq:02x}").repeat(32);
    sqlx::query("insert into checkpoint_object(document_id,address,bytes) values($1,$2,$3)")
        .bind(document.0)
        .bind(&root)
        .bind(b"corrupt_v3_data".as_slice())
        .execute(pool)
        .await
        .unwrap();
    // A wrong chain hash is corrupt metadata over otherwise readable data.
    let chain: Vec<u8> = if bad_chain {
        vec![0; 32]
    } else {
        sqlx::query_scalar("select chain_hash from event where document_id=$1 and seq=$2")
            .bind(document.0)
            .bind(seq)
            .fetch_one(pool)
            .await
            .unwrap()
    };
    sqlx::query(
        "insert into shared_checkpoint(document_id,through_seq,codec_version,state_root,event_chain_hash)
         values($1,$2,3,$3,$4)",
    )
    .bind(document.0)
    .bind(seq)
    .bind(&root)
    .bind(&chain)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_historical_read_skips_only_a_bounded_number_of_corrupt_periodic_checkpoints(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    for n in 2..=7 {
        let edit = EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!(format!("rev {n}")),
        };
        append(&pool, document, &edit, actor).await?;
    }
    for seq in [2, 3] {
        postgres::take_with_codec(&pool, document, seq, Limits::default(), postgres::Codec::V3)
            .await?;
    }
    // Corrupt bytes, a wrong chain position, and corrupt bytes again, newest valid below.
    inject_corrupt_checkpoint(&pool, document, 4, false).await;
    inject_corrupt_checkpoint(&pool, document, 5, true).await;
    inject_corrupt_checkpoint(&pool, document, 6, false).await;
    let events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;

    let mut connection = pool.acquire().await?;
    let read = read_state_at(&mut connection, document, 7).await?;
    assert_eq!(
        (read.snapshot_seq, read.checkpoint_format),
        (3, CheckpointFormat::SharedV3)
    );
    assert_eq!(read.state, Materializer::fold(&events[..7])?);

    // One more corrupt checkpoint exceeds the bound: an error, not an unbounded search
    // down to genesis.
    inject_corrupt_checkpoint(&pool, document, 7, false).await;
    let err = read_state_at(&mut connection, document, 7)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("too many corrupt periodic checkpoints"),
        "{err}"
    );
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_named_snapshot_serves_its_sequence_but_is_never_skipped_for_an_older_checkpoint(
    pool: PgPool,
) -> anyhow::Result<()> {
    let (actor, document, node) = seed(&pool).await?;
    for n in 2..=4 {
        let edit = EventPayload::FieldEdited {
            node_id: node.clone(),
            field: "label".into(),
            value: json!(format!("rev {n}")),
        };
        append(&pool, document, &edit, actor).await?;
    }
    // A valid older periodic checkpoint, and a named v2 snapshot at the head.
    postgres::take_with_codec(&pool, document, 2, Limits::default(), postgres::Codec::V3).await?;
    let snapshot = SnapshotEngine::new(pool.clone())
        .with_named_storage(engine_core::snapshot::NamedStorage::SharedV2)
        .take(document, SnapshotReason::Deployed)
        .await?;
    let events: Vec<Event> =
        sqlx::query_as("select * from event where document_id=$1 order by seq")
            .bind(document.0)
            .fetch_all(&pool)
            .await?;
    let mut connection = pool.acquire().await?;

    let read = read_state_at(&mut connection, document, 4).await?;
    assert_eq!(
        (read.snapshot_seq, read.checkpoint_format),
        (4, CheckpointFormat::SharedV2)
    );

    // A corrupt periodic checkpoint at the same sequence sorts first and is skipped; the
    // named snapshot at that sequence serves the read with nothing replayed.
    inject_corrupt_checkpoint(&pool, document, 4, false).await;
    let read = read_state_at(&mut connection, document, 4).await?;
    assert_eq!(
        (
            read.snapshot_seq,
            read.checkpoint_format,
            read.replayed_events
        ),
        (4, CheckpointFormat::SharedV2, 0)
    );
    assert_eq!(read.state, Materializer::fold(&events)?);

    // Corrupt the named snapshot's graph: that is an error, not a reason to read the older
    // valid periodic checkpoint at revision 2 and replay.
    let root: String = sqlx::query_scalar("select state_root from snapshot where id=$1")
        .bind(snapshot.id.0)
        .fetch_one(&pool)
        .await?;
    let mut tx = pool.begin().await?;
    sqlx::query("set local session_replication_role=replica")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "update checkpoint_object set bytes=decode('00','hex') where document_id=$1 and address=$2",
    )
    .bind(document.0)
    .bind(&root)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    assert!(read_state_at(&mut connection, document, 4).await.is_err());
    Ok(())
}
