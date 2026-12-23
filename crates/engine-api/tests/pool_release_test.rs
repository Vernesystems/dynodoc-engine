//! A request cancelled while `begin()` waits for the server (the client went away, or a deadline
//! passed) must not leave its pooled connection inside a transaction: every later statement on it
//! would stay uncommitted and invisible to the other connections.
use sqlx::{postgres::PgPoolOptions, Executor, PgPool};

#[sqlx::test(migrations = "../../migrations")]
async fn a_connection_left_in_a_transaction_does_not_hide_later_writes(owner: PgPool) {
    sqlx::query("create table release_probe(v int)")
        .execute(&owner)
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .after_release(engine_api::outside_transaction)
        .connect_with(owner.connect_options().as_ref().clone())
        .await
        .unwrap();
    for attempt in 0..5 {
        // What a begin() cancelled after sending BEGIN leaves behind: a transaction the server
        // opened and sqlx never counted, so dropping the connection rolls nothing back. (Racing a
        // real cancellation is not deterministic: on a fast link begin() can finish in one poll.)
        let mut connection = pool.acquire().await.unwrap();
        connection.execute("begin").await.unwrap();
        drop(connection);
        sqlx::query("insert into release_probe values($1)")
            .bind(attempt)
            .execute(&pool)
            .await
            .unwrap();
        let seen: i64 = sqlx::query_scalar("select count(*) from release_probe where v=$1")
            .bind(attempt)
            .fetch_one(&owner)
            .await
            .unwrap();
        assert_eq!(
            seen, 1,
            "attempt {attempt}: an acknowledged write was not committed"
        );
    }
    pool.close().await;
}

/// The check must not close healthy connections: queries, prepared statements and committed or
/// rolled-back transactions all hand the same server session back.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ordinary_release_keeps_the_connection(owner: PgPool) {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .after_release(engine_api::outside_transaction)
        .connect_with(owner.connect_options().as_ref().clone())
        .await
        .unwrap();
    let pid = || async {
        sqlx::query_scalar::<_, i32>("select pg_backend_pid()")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let first = pid().await;
    for _ in 0..5 {
        assert_eq!(pid().await, first);
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("select 1").execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(pid().await, first);
        let tx = pool.begin().await.unwrap();
        drop(tx);
        assert_eq!(pid().await, first);
    }
    pool.close().await;
}
