-- One database per UTC day. Applied on every open; every statement is idempotent.
--
-- Durability: WAL + synchronous=NORMAL. A commit is written to the WAL but not
-- fsynced; the WAL is fsynced at checkpoints. Process crash: nothing committed
-- is lost. Power loss or kernel panic: the database stays consistent, but the
-- most recent commits (roughly the last checkpoint interval) can roll back.
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

-- `ts` and `first_seen`/`last_seen` are Unix nanoseconds (UTC).
CREATE TABLE IF NOT EXISTS processes (
    entity_id        TEXT PRIMARY KEY,
    pid              INTEGER NOT NULL,
    parent_entity_id TEXT,
    start_ns         INTEGER NOT NULL,
    exe              TEXT NOT NULL,
    args_json        TEXT NOT NULL,
    tags             TEXT NOT NULL,
    orphan_of        TEXT NOT NULL,
    agent_session    TEXT,
    first_seen       INTEGER NOT NULL,
    last_seen        INTEGER NOT NULL
) WITHOUT ROWID;

-- `kind` is `event.action` (exec, exit, policy_match, coverage).
CREATE TABLE IF NOT EXISTS events (
    event_id  TEXT PRIMARY KEY,
    ts        INTEGER NOT NULL,
    entity_id TEXT,
    kind      TEXT NOT NULL,
    rule_id   TEXT,
    json      TEXT NOT NULL
) WITHOUT ROWID;

-- A new file also gets `events_alert`, a partial index; see `open_day`.
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_entity_ts ON events (entity_id, ts);
