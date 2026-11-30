CREATE TABLE principals (
    organization TEXT NOT NULL,
    username TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    PRIMARY KEY (organization, username)
);
CREATE TABLE grants (
    organization TEXT NOT NULL,
    project TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    PRIMARY KEY (organization, project, username),
    FOREIGN KEY (organization, username) REFERENCES principals
);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    organization TEXT NOT NULL,
    username TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (organization, username) REFERENCES principals
);
CREATE INDEX sessions_expiry ON sessions (expires_at);

CREATE TABLE attempts (
    bucket TEXT PRIMARY KEY,
    started INTEGER NOT NULL,
    count INTEGER NOT NULL
);
CREATE TABLE records (
    organization TEXT NOT NULL,
    project TEXT NOT NULL,
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    tag TEXT NOT NULL,
    version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (organization, project, kind, id),
    UNIQUE (organization, project, kind, tag, version)
);
CREATE INDEX records_index ON records (organization, project, kind, created_at DESC);

CREATE TABLE audit (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    organization TEXT NOT NULL,
    project TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    at TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX audit_project ON audit (organization, project, sequence DESC);

CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    organization TEXT NOT NULL,
    project TEXT NOT NULL,
    profile TEXT NOT NULL,
    actor TEXT NOT NULL,
    kind TEXT NOT NULL,
    reference TEXT,
    status TEXT NOT NULL,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    detail TEXT,
    active_operation TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    result_id TEXT
);
CREATE INDEX tasks_project ON tasks (organization, project, created_at DESC);
CREATE UNIQUE INDEX tasks_plan_action ON tasks (organization, project, kind, reference)
    WHERE kind IN ('apply', 'rollback');
CREATE UNIQUE INDEX tasks_pending_discovery ON tasks (organization, project, profile)
    WHERE kind = 'discovery' AND status IN ('QUEUED', 'RUNNING');

CREATE TABLE receipts (
    task_id TEXT NOT NULL REFERENCES tasks(id),
    sequence INTEGER NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (task_id, sequence)
);
