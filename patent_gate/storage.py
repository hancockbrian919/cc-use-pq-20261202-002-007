"""初始化事务数据库，约束记录之间的业务关联。"""

from contextlib import contextmanager
from pathlib import Path
import sqlite3

from .contracts import Problem

VERSION = 2
SCHEMA = """
CREATE TABLE organisations (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('enterprise', 'agency', 'service')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at INTEGER NOT NULL
);
CREATE TABLE people (
    id TEXT PRIMARY KEY,
    organisation TEXT NOT NULL REFERENCES organisations(id),
    label TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('controller','agent','clerk','auditor')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    epoch INTEGER NOT NULL DEFAULT 1,
    salt BLOB NOT NULL,
    verifier BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX people_by_organisation ON people(organisation, id);
CREATE TABLE signin_attempts (
    principal TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL,
    failures INTEGER NOT NULL CHECK (failures > 0),
    cooldown_until INTEGER NOT NULL
);
CREATE INDEX signin_by_time ON signin_attempts(started_at, cooldown_until);
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    person TEXT NOT NULL REFERENCES people(id),
    person_epoch INTEGER NOT NULL,
    secret_digest TEXT NOT NULL UNIQUE,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    revoked_at INTEGER,
    last_proof_at INTEGER
);
CREATE INDEX sessions_by_person ON sessions(person, revoked_at);
CREATE INDEX sessions_by_expiry ON sessions(expires_at);
CREATE TABLE desks (
    id TEXT PRIMARY KEY,
    organisation TEXT NOT NULL REFERENCES organisations(id),
    label TEXT NOT NULL,
    region TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('precheck', 'mediation', 'court_referral')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    opened_at INTEGER NOT NULL
);
CREATE INDEX desks_by_organisation ON desks(organisation, action, active);
CREATE TABLE cases (
    id TEXT PRIMARY KEY,
    enterprise TEXT NOT NULL REFERENCES organisations(id),
    title TEXT NOT NULL,
    region TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('draft', 'accepted', 'mediated', 'referred')),
    document_digest TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    opened_at INTEGER NOT NULL,
    changed_at INTEGER NOT NULL,
    closed_at INTEGER
);
CREATE INDEX cases_by_enterprise ON cases(enterprise, id);
CREATE TABLE delegations (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    sponsor TEXT NOT NULL REFERENCES people(id),
    agent TEXT NOT NULL REFERENCES people(id),
    scopes TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('offered','active','revoked','disposed')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    accepted_at INTEGER,
    revoked_at INTEGER,
    revoke_reason TEXT
);
CREATE INDEX delegation_by_case ON delegations(case_id, state, expires_at);
CREATE INDEX delegation_by_agent ON delegations(agent, state, expires_at);
CREATE UNIQUE INDEX delegation_unclosed ON delegations(case_id, agent)
WHERE state IN ('offered','active');
CREATE TABLE handoffs (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    command_digest TEXT NOT NULL,
    actor TEXT NOT NULL REFERENCES people(id),
    session_id TEXT NOT NULL REFERENCES sessions(id),
    person_epoch INTEGER NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id),
    case_revision INTEGER NOT NULL,
    desk TEXT NOT NULL REFERENCES desks(id),
    desk_organisation TEXT NOT NULL REFERENCES organisations(id),
    action TEXT NOT NULL,
    delegation TEXT REFERENCES delegations(id),
    document_digest TEXT NOT NULL,
    secret_digest TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('issued','consumed','canceled')),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    changed_at INTEGER NOT NULL,
    cancel_reason TEXT,
    UNIQUE(actor, request_id)
);
CREATE INDEX handoff_by_case ON handoffs(case_id, state, expires_at);
CREATE INDEX handoff_by_session ON handoffs(session_id, state, expires_at);
CREATE INDEX handoff_by_delegation ON handoffs(delegation, state, expires_at);
CREATE INDEX handoff_by_desk ON handoffs(desk, state, expires_at);
CREATE TABLE receipts (
    sequence INTEGER PRIMARY KEY,
    handoff TEXT NOT NULL UNIQUE REFERENCES handoffs(id),
    confirmation_id TEXT NOT NULL,
    confirmation_digest TEXT NOT NULL,
    actor TEXT NOT NULL REFERENCES people(id),
    actor_organisation TEXT NOT NULL REFERENCES organisations(id),
    clerk TEXT NOT NULL REFERENCES people(id),
    desk TEXT NOT NULL REFERENCES desks(id),
    desk_organisation TEXT NOT NULL REFERENCES organisations(id),
    enterprise TEXT NOT NULL REFERENCES organisations(id),
    case_id TEXT NOT NULL REFERENCES cases(id),
    accepted_revision INTEGER NOT NULL,
    resulting_revision INTEGER NOT NULL,
    prior_phase TEXT NOT NULL,
    resulting_phase TEXT NOT NULL,
    action TEXT NOT NULL,
    document_digest TEXT NOT NULL,
    delegation TEXT REFERENCES delegations(id),
    received_at INTEGER NOT NULL,
    UNIQUE(desk, confirmation_id),
    UNIQUE(case_id, resulting_revision)
);
CREATE INDEX receipts_by_enterprise ON receipts(enterprise, sequence);
CREATE INDEX receipts_by_actor ON receipts(actor, sequence);
CREATE INDEX receipts_by_desk_org ON receipts(desk_organisation, sequence);
CREATE INDEX receipts_by_case ON receipts(case_id, sequence);
CREATE TABLE audit (
    sequence INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    case_id TEXT REFERENCES cases(id),
    event TEXT NOT NULL,
    subject TEXT NOT NULL,
    audience TEXT NOT NULL,
    payload TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX audit_by_case ON audit(case_id, sequence);
CREATE TABLE audit_audience (
    audit_sequence INTEGER NOT NULL REFERENCES audit(sequence),
    organisation TEXT NOT NULL REFERENCES organisations(id),
    PRIMARY KEY(organisation, audit_sequence)
) WITHOUT ROWID;
CREATE TABLE preservations (
    sequence INTEGER PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    organisation TEXT NOT NULL REFERENCES organisations(id),
    actor TEXT NOT NULL REFERENCES people(id),
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    released_at INTEGER,
    release_reason TEXT
);
CREATE INDEX preservations_by_org ON preservations(organisation, released_at, expires_at);
CREATE TABLE preservation_cases (
    preservation TEXT NOT NULL REFERENCES preservations(id),
    case_id TEXT NOT NULL REFERENCES cases(id),
    PRIMARY KEY (preservation, case_id)
) WITHOUT ROWID;
CREATE TABLE dispositions (
    id TEXT PRIMARY KEY,
    delegation TEXT NOT NULL UNIQUE REFERENCES delegations(id),
    case_id TEXT NOT NULL REFERENCES cases(id),
    enterprise TEXT NOT NULL REFERENCES organisations(id),
    agency_organisation TEXT NOT NULL REFERENCES organisations(id),
    original_agent TEXT NOT NULL REFERENCES people(id),
    tombstone TEXT NOT NULL UNIQUE REFERENCES people(id),
    link_digest TEXT NOT NULL,
    removed_handoffs INTEGER NOT NULL,
    invalidated_credentials INTEGER NOT NULL,
    retention_seconds INTEGER NOT NULL,
    basis_at INTEGER NOT NULL,
    disposed_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    journal_seq INTEGER,
    journal_head TEXT,
    audit_sequence INTEGER REFERENCES audit(sequence),
    payload TEXT NOT NULL
);
CREATE INDEX dispositions_by_case ON dispositions(case_id);
CREATE TRIGGER receipts_no_update BEFORE UPDATE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipt is immutable'); END;
CREATE TRIGGER receipts_no_delete BEFORE DELETE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipt is immutable'); END;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
"""

# 第 007 题：未受理委托到期处置与保全。delegations.state 增加 disposed 终态，
# 并新增保全登记与处置台账；旧库在同一事务内重建 delegations 表。
MIGRATION_V1_TO_V2 = """
CREATE TABLE delegations_new (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    sponsor TEXT NOT NULL REFERENCES people(id),
    agent TEXT NOT NULL REFERENCES people(id),
    scopes TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('offered','active','revoked','disposed')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    accepted_at INTEGER,
    revoked_at INTEGER,
    revoke_reason TEXT
);
INSERT INTO delegations_new (id, case_id, sponsor, agent, scopes, state, created_at, expires_at,
                             accepted_at, revoked_at, revoke_reason)
SELECT id, case_id, sponsor, agent, scopes, state, created_at, expires_at,
       accepted_at, revoked_at, revoke_reason FROM delegations;
DROP TABLE delegations;
ALTER TABLE delegations_new RENAME TO delegations;
CREATE INDEX delegation_by_case ON delegations(case_id, state, expires_at);
CREATE INDEX delegation_by_agent ON delegations(agent, state, expires_at);
CREATE UNIQUE INDEX delegation_unclosed ON delegations(case_id, agent)
WHERE state IN ('offered','active');
CREATE TABLE preservations (
    sequence INTEGER PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    organisation TEXT NOT NULL REFERENCES organisations(id),
    actor TEXT NOT NULL REFERENCES people(id),
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    released_at INTEGER,
    release_reason TEXT
);
CREATE INDEX preservations_by_org ON preservations(organisation, released_at, expires_at);
CREATE TABLE preservation_cases (
    preservation TEXT NOT NULL REFERENCES preservations(id),
    case_id TEXT NOT NULL REFERENCES cases(id),
    PRIMARY KEY (preservation, case_id)
) WITHOUT ROWID;
CREATE TABLE dispositions (
    id TEXT PRIMARY KEY,
    delegation TEXT NOT NULL UNIQUE REFERENCES delegations(id),
    case_id TEXT NOT NULL REFERENCES cases(id),
    enterprise TEXT NOT NULL REFERENCES organisations(id),
    agency_organisation TEXT NOT NULL REFERENCES organisations(id),
    original_agent TEXT NOT NULL REFERENCES people(id),
    tombstone TEXT NOT NULL UNIQUE REFERENCES people(id),
    link_digest TEXT NOT NULL,
    removed_handoffs INTEGER NOT NULL,
    invalidated_credentials INTEGER NOT NULL,
    retention_seconds INTEGER NOT NULL,
    basis_at INTEGER NOT NULL,
    disposed_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    journal_seq INTEGER,
    journal_head TEXT,
    audit_sequence INTEGER REFERENCES audit(sequence),
    payload TEXT NOT NULL
);
CREATE INDEX dispositions_by_case ON dispositions(case_id);
"""


def execute_script_statements(connection, script):
    """按完整语句逐条执行，避免 executescript 的隐式提交。"""
    statement = ""
    for line in script.splitlines():
        statement += line + "\n"
        if sqlite3.complete_statement(statement):
            connection.execute(statement)
            statement = ""
    if statement.strip():
        connection.execute(statement)


class Database:
    """每个业务操作使用一个连接和明确的读写事务。"""

    def __init__(self, path, *, timeout=3):
        self.path = Path(path).resolve()
        self.timeout = timeout

    def connect(self, *, create=False):
        mode = "rwc" if create else "rw"
        connection = sqlite3.connect(
            f"{self.path.as_uri()}?mode={mode}", uri=True,
            timeout=self.timeout, isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        return connection

    def initialize(self):
        # 迁移需要重建被外键引用的 delegations 表，初始化连接关闭外键强制；
        # 业务连接仍统一开启 foreign_keys。
        connection = sqlite3.connect(
            f"{self.path.as_uri()}?mode=rwc", uri=True,
            timeout=self.timeout, isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = OFF")
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA journal_mode = WAL")
            # executescript 在版本检查前单独完成，避免隐式提交已取得的锁。
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, VERSION):
                raise RuntimeError(f"不支持数据库版本 {version}")
            if version == 0:
                execute_script_statements(connection, SCHEMA)
                connection.execute(f"PRAGMA user_version = {VERSION}")
            elif version == 1:
                execute_script_statements(connection, MIGRATION_V1_TO_V2)
                connection.execute(f"PRAGMA user_version = {VERSION}")
            connection.commit()
        finally:
            connection.close()

    @contextmanager
    def transaction(self, *, write=False):
        connection = self.connect()
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version != VERSION:
                raise RuntimeError(f"数据库未初始化或版本不兼容：{version}")
            if not write:
                connection.execute("PRAGMA query_only = ON")
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield connection
            connection.commit()
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorcode", 0) & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise Problem("database_busy", "数据库忙，请保留请求标识后重试", 503) from exc
            raise
        finally:
            connection.close()
