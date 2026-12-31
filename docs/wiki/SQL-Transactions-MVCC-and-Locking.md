# Transactions, MVCC, and Locking

`dinkydb` provides multi-writer MVCC transactions with Snapshot Isolation (`SI`), opt-in Serializable Snapshot Isolation (`SSI`), savepoints, deferred foreign key checks, and explicit pessimistic row locks. Transaction state is managed in `crates/dinkydb-exec/src/engine.rs`, and wire-level transaction aliases are normalized in `crates/dinkydb-server/src/wire_sql.rs`.

## Common Examples

Run a multi-statement transfer under Snapshot Isolation:
```sql
BEGIN SI;
UPDATE accounts SET balance = balance-100 WHERE id = 1;
UPDATE accounts SET balance = balance+100 WHERE id = 2;
COMMIT;
```

Start a Serializable Snapshot Isolation transaction to guard against write skew:
```sql
BEGIN SSI TRANSACTION;
SELECT COUNT(*) FROM on_call WHERE shift_date = '2026-12-31';
UPDATE on_call SET active = FALSE WHERE user_id = 7 AND shift_date = '2026-12-31';
COMMIT;
```

Partially undo work inside an active transaction using a savepoint:
```sql
BEGIN;
INSERT INTO events (tenant_id, kind) VALUES (1, 'step1');
SAVEPOINT before_optional;
INSERT INTO events (tenant_id, kind) VALUES (1, 'step2');
ROLLBACK TO SAVEPOINT before_optional;
RELEASE SAVEPOINT before_optional;
COMMIT;
```

Defer foreign key checks for cyclic inserts until commit:
```sql
BEGIN;
SET CONSTRAINTS ALL DEFERRED;
INSERT INTO nodes (id, parent_id) VALUES (1, 2);
INSERT INTO nodes (id, parent_id) VALUES (2, 1);
COMMIT;
```

Claim a queued job without blocking concurrent workers:
```sql
BEGIN;
SELECT id, payload
FROM jobs
WHERE state = 'pending'
ORDER BY id ASC
LIMIT 1
FOR UPDATE SKIP LOCKED;
UPDATE jobs SET state = 'running' WHERE id = 42;
COMMIT;
```

## Syntax

```sql
BEGIN [SI | SSI] [TRANSACTION]
COMMIT [TRANSACTION]
ROLLBACK [TRANSACTION]
SAVEPOINT <name>
ROLLBACK TO [SAVEPOINT] <name>
RELEASE [SAVEPOINT] <name>
SET CONSTRAINTS ALL (DEFERRED | IMMEDIATE)
```

Wire-server compatibility aliases accepted by `dinkydb-server` (`wire_sql.rs`):

```sql
START TRANSACTION   -- normalized to BEGIN
BEGIN WORK          -- normalized to BEGIN
COMMIT WORK         -- normalized to COMMIT
ROLLBACK WORK       -- normalized to ROLLBACK
```

Row-level locking clause on single-table `SELECT` queries:

```sql
SELECT ... FROM <table> [WHERE ...] [ORDER BY ...] [LIMIT ...]
FOR (UPDATE | SHARE) [NOWAIT | SKIP LOCKED]
```

## Evaluation Order and Mechanics

When no explicit `BEGIN` is active in embedded `QueryEngine`, each statement executes in its own autocommit transaction. In `dinkydb-server`, `session.autocommit` defaults to enabled and can be toggled with `SET autocommit = 0` or `SET autocommit = 1`.

On `BEGIN`, the engine snapshots in-memory catalog metadata, secondary indexes, triggers, sequences, and R-Tree state via `Arc` clones alongside an MVCC read snapshot from storage. Nested `BEGIN` calls fail with `ExecError::TxState("transaction already active")`.

During `COMMIT`:
1. Pending deferred foreign key checks are validated. If any deferred check fails, the commit is rejected.
2. Storage validates SI write-write conflicts (or SSI read-write anti-dependency cycles).
3. On conflict, the engine restores the pre-transaction catalog, indexes, triggers, and `next_trigger_seq` using `O(1)` `Arc` restores and returns a serialization conflict error.
4. On success, changes commit durably through the WAL according to `durability.mode` in `dinkydb.toml`.

`ROLLBACK` discards uncommitted writes and restores the pre-transaction `Arc` snapshots. `ROLLBACK TO [SAVEPOINT] <name>` restores both MVCC writes and in-memory metadata snapshots recorded at that `SAVEPOINT` without ending the outer transaction. `RELEASE [SAVEPOINT] <name>` removes the named savepoint and any savepoints nested inside it while keeping all changes made since it was created.

`SET CONSTRAINTS ALL DEFERRED` and `IMMEDIATE` require an active transaction. Switching from `DEFERRED` to `IMMEDIATE` validates all pending deferred foreign key checks immediately.

## Clauses and Options

| Statement / Option | Default | Behavior and Notes |
| :--- | :--- | :--- |
| `BEGIN [SI \| SSI] [TRANSACTION]` | Config `concurrency.isolation` (`si` on most profiles, `ssi` on `strict-acid`) | Starts an explicit MVCC transaction. Overrides the default isolation level for that transaction only. |
| `COMMIT [TRANSACTION]` | None | Validates deferred FKs, runs SI/SSI validation, and commits via WAL. Wire alias: `COMMIT WORK`. |
| `ROLLBACK [TRANSACTION]` | None | Aborts the active transaction and restores metadata snapshots. Wire alias: `ROLLBACK WORK`. |
| `SAVEPOINT <name>` | None | Records a rollback point inside an active transaction. |
| `ROLLBACK TO [SAVEPOINT] <name>` | None | Reverts writes and metadata to the named savepoint while keeping the transaction open. |
| `RELEASE [SAVEPOINT] <name>` | None | Drops the named savepoint and retains subsequent changes. |
| `SET CONSTRAINTS ALL DEFERRED \| IMMEDIATE` | Schema default (`IMMEDIATE` unless `DEFERRABLE INITIALLY DEFERRED`) | Toggles foreign key check timing within the active transaction. |

### `RowLockMode` Variants

All six `RowLockMode` enum variants (`crates/dinkydb-sql/src/ast.rs`):

| AST Variant | SQL Clause | Behavior |
| :--- | :--- | :--- |
| `ForUpdate` | `FOR UPDATE` | Exclusive row lock; blocks up to `5s` waiting for conflicting `FOR UPDATE` or `FOR SHARE` locks. |
| `ForUpdateNowait` | `FOR UPDATE NOWAIT` | Exclusive row lock; fails immediately if any matching row is locked. |
| `ForUpdateSkipLocked` | `FOR UPDATE SKIP LOCKED` | Exclusive row lock; skips rows currently locked by other transactions. |
| `ForShare` | `FOR SHARE` | Shared row lock; compatible with other `FOR SHARE` locks, blocks up to `5s` on `FOR UPDATE`. |
| `ForShareNowait` | `FOR SHARE NOWAIT` | Shared row lock; fails immediately if a matching row holds `FOR UPDATE`. |
| `ForShareSkipLocked` | `FOR SHARE SKIP LOCKED` | Shared row lock; skips rows holding `FOR UPDATE`. |

## Isolation Matrix: SI vs SSI

| Anomaly / Behavior | Snapshot Isolation (`SI`) | Serializable Snapshot Isolation (`SSI`) |
| :--- | :--- | :--- |
| Dirty reads | Prevented | Prevented |
| Non-repeatable reads | Prevented | Prevented |
| Phantom reads | Prevented | Prevented |
| Lost updates (write-write conflict) | Prevented (first-committer-wins abort) | Prevented |
| Write skew (disjoint read-modify-write) | Allowed | Prevented (abort with serialization conflict) |
| Read-only snapshot blocking writers | Never | Never |
| Relative overhead | Lower (no predicate/rw-dependency tracking) | Higher (tracks read/write conflicts at commit) |

Write skew happens when two concurrent transactions read overlapping sets, decide based on what they read, and update disjoint rows (for example, two doctors both checking that at least 2 staff are on call, then each marking their own row inactive). Use `BEGIN SSI` or `concurrency.isolation = "ssi"` whenever an invariant spans multiple rows.

### Conflict Retry Pattern

Both `SI` (on write-write conflict) and `SSI` (on serialization failure) abort the conflicting transaction cleanly instead of silently corrupting state. Wrap transactional units of work in a bounded retry loop with brief jittered backoff:

```php
// PHP (dinkydb.so) retry skeleton
for ($attempt = 1; $attempt <= 5; $attempt++) {
    $db->exec('BEGIN SSI');
    try {
        // read and write invariant-guarded rows
        $db->exec('COMMIT');
        break;
    } catch (RuntimeException $e) {
        $db->exec('ROLLBACK');
        if ($attempt === 5) {
            throw $e;
        }
        usleep(random_int(1_000, 10_000) * $attempt);
    }
}
```

## Configuration Coupling (`dinkydb.toml`)

Transaction defaults and WAL durability are controlled by two keys in `dinkydb.toml`:
- `concurrency.isolation`: `"si"` or `"ssi"` (default `"si"` on `edge-flash`, `htap-fast`, and `ephemeral-cache`; `"ssi"` on `strict-acid`).
- `durability.mode`: `"group_commit"`, `"strict_fsync"`, or `"checkpoint_sync"` (default `"group_commit"` on `htap-fast`, `"strict_fsync"` on `strict-acid`, `"checkpoint_sync"` on `edge-flash` and `ephemeral-cache`).

See [[Configuration and Auto-Tune|Configuration-and-AutoTune]] and [toml-config.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/toml-config.md) for profile defaults and full configuration options.

## Behavior, NULLs, and Edge Cases

`TEMP` and `TEMPORARY` tables live in session memory only and are not persisted to disk or shared across connections.

`ATTACH DATABASE` and `DETACH DATABASE` cannot run inside an active transaction. Attached databases run in their own `QueryEngine` instance: DML statements targeting `<attached>.<table>` delegate directly to the attached engine and commit under that engine's own transaction boundary rather than a distributed two-phase commit.

`VACUUM` and `ANALYZE` are also rejected while a transaction is active.

The following transaction and locking statements are not supported:
- `SET TRANSACTION ISOLATION LEVEL ...`
- `BEGIN IMMEDIATE`, `BEGIN DEFERRED`, `BEGIN EXCLUSIVE`, and `BEGIN READ ONLY`
- `LOCK TABLES` and `UNLOCK TABLES`
- `SELECT ... FOR UPDATE OF <table>`, `FOR NO KEY UPDATE`, `FOR KEY SHARE`, and `LOCK IN SHARE MODE`

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| Nested `BEGIN` while a transaction is active | `ExecError::TxState` | Use `SAVEPOINT` for nested rollback boundaries, or `COMMIT`/`ROLLBACK` first. |
| `SET CONSTRAINTS ALL DEFERRED\|IMMEDIATE` outside a transaction | `ExecError::TxState` | Run `BEGIN` first. |
| `COMMIT` fails a deferred foreign key check | Constraint error | Fix or remove the dangling referencing row before committing. |
| Concurrent `SI` write-write conflict or `SSI` write skew | Serialization conflict error | `ROLLBACK` and retry the transaction from `BEGIN`. |
| `FOR UPDATE` on a join, view, CTE, or attached database | Unsupported / execution error | Lock a single base table in the `main` schema. |
| `FOR UPDATE` waits longer than 5 seconds | Lock timeout error | Shorten holding transactions or use `NOWAIT` / `SKIP LOCKED`. |
| `VACUUM`, `ANALYZE`, `ATTACH`, or `DETACH` inside a transaction | Transaction state error | `COMMIT` or `ROLLBACK` before running maintenance or attach commands. |

## Indexes and Performance

Under `SI` and `SSI`, plain `SELECT` queries never acquire row locks and never block concurrent writers. Only explicit `FOR UPDATE` and `FOR SHARE` clauses acquire pessimistic row locks.

Use `group_commit` when concurrent writers share the WAL to amortize `fsync` latency across transactions. Switch to `strict_fsync` when every individual commit must flush synchronously before returning. Keep transactions short so MVCC snapshots do not retain old row versions unnecessarily.

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| Default isolation | `SI` (configurable to `SSI`) | `REPEATABLE READ` | `SERIALIZABLE` (single writer) | `READ COMMITTED` |
| Per-tx isolation syntax | `BEGIN SI` / `BEGIN SSI` | `SET TRANSACTION ISOLATION LEVEL` | Not supported | `BEGIN ISOLATION LEVEL ...` |
| Write skew protection | `BEGIN SSI` | Locking reads (`FOR UPDATE`) | Single-writer locking | `SERIALIZABLE` (SSI) |
| Savepoints | `SAVEPOINT`, `ROLLBACK TO`, `RELEASE` | Supported | Supported | Supported |
| Wire tx aliases | `START TRANSACTION`, `BEGIN/COMMIT/ROLLBACK WORK` | Supported | Not applicable | `START TRANSACTION`, `WORK` |
| Row lock modes | `FOR UPDATE\|SHARE [NOWAIT\|SKIP LOCKED]` | Supported | Not supported | Supported (+ `NO KEY UPDATE`/`KEY SHARE`) |
| Deferred FK checks | `SET CONSTRAINTS ALL DEFERRED\|IMMEDIATE` | Not supported | `PRAGMA defer_foreign_keys` | `SET CONSTRAINTS` |
| Multi-DB atomic commit | Per-engine boundary (no 2PC) | XA transactions | `ATTACH` shares WAL/journal | Separate DBs / 2PC |

## See Also

- [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]]
- [[DML: INSERT, UPDATE, DELETE|SQL-DML-INSERT-UPDATE-DELETE]]
- [[SELECT and Queries|SQL-Queries-and-SELECT]]
- [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]]
- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [toml-config.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/toml-config.md)
