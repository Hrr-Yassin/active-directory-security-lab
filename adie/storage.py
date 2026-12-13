from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import stat
import time
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path
from typing import NamedTuple

from .models import new_id, utcnow
from .planning import canonical


class Binding(NamedTuple):
    organization: str
    project: str


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt if salt is not None else secrets.token_bytes(16)
    candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024**2)
    return salt.hex() + ":" + candidate.hex()


def matches(password: str, expected: str) -> bool:
    salt = bytes.fromhex(expected.split(":", 1)[0])
    return hmac.compare_digest(expected, password_hash(password, salt))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, root: Path):
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise PermissionError("ADIE runtime directory must be private and owned by its service user")
        self.root = root
        self.path = root / "adie.sqlite3"
        if self.path.is_symlink():
            raise PermissionError("ADIE database cannot be a symbolic link")
        self.migrate()

    @contextmanager
    def db(self, *, write=False):
        conn = sqlite3.connect(self.path, isolation_level=None, timeout=12)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if write:
                conn.commit()
        except BaseException:
            if write:
                conn.rollback()
            raise
        finally:
            conn.close()

    def migrate(self):
        with self.db() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
        with self.db(write=True) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            migrations = (
                "001_initial.sql", "002_model_usage.sql", "003_model_request_evidence.sql",
                "004_oidc_flow.sql", "005_native_snapshot_index.sql",
            )
            if not 0 <= version <= len(migrations):
                raise RuntimeError("Unsupported database schema. Restore a compatible backup before starting.")
            for number, name in enumerate(migrations[version:], version + 1):
                sql = files("adie.migrations").joinpath(name).read_text()
                # Migrations contain no triggers or SQL string literals with semicolons.
                for statement in sql.split(";"):
                    if statement.strip():
                        conn.execute(statement)
                conn.execute(f"PRAGMA user_version={number}")

    def model_usage(self, conn, binding: Binding, provider: str) -> dict:
        row = conn.execute("""
            SELECT COUNT(*) AS attempts,
                COALESCE(SUM(CASE WHEN input_tokens IS NULL THEN reserved_tokens ELSE input_tokens+output_tokens END),0) AS tokens,
                COALESCE(SUM(COALESCE(cost_micros,reserved_cost_micros)),0) AS cost_micros,
                SUM(CASE WHEN input_tokens IS NULL THEN 1 ELSE 0 END) AS estimated_attempts,
                COALESCE(SUM(duration_ms),0) AS duration_ms,
                SUM(CASE WHEN status='COMPLETED' THEN 1 ELSE 0 END) AS completed
            FROM model_usage WHERE organization=? AND project=? AND provider=? AND day=?
        """, (*binding, provider, utcnow().date().isoformat())).fetchone()
        return dict(row) | {"estimated_attempts": row["estimated_attempts"] or 0, "completed": row["completed"] or 0}

    def reserve_model(self, binding: Binding, actor: str, provider: str, tokens: int, cost: int,
                      token_limit: int, cost_limit: int, *, request_id=None, document_id=None) -> str | None:
        with self.db(write=True) as conn:
            usage = self.model_usage(conn, binding, provider)
            if usage["tokens"] + tokens > token_limit or usage["cost_micros"] + cost > cost_limit:
                return None
            identifier = new_id()
            conn.execute("""
                INSERT INTO model_usage(id,organization,project,actor,provider,day,status,reserved_tokens,
                    reserved_cost_micros,request_id,document_id)
                VALUES (?,?,?,?,?,?,'RESERVED',?,?,?,?)
            """, (identifier, *binding, actor, provider, utcnow().date().isoformat(), tokens, cost, request_id, document_id))
            return identifier

    def finish_model(self, binding: Binding, identifier: str, status: str, *, tokens=None, cost=None, duration_ms=None):
        with self.db(write=True) as conn:
            conn.execute("""
                UPDATE model_usage SET status=?,input_tokens=?,output_tokens=?,cost_micros=?,duration_ms=?
                WHERE organization=? AND project=? AND id=? AND status='RESERVED'
            """, (status, *(tokens or (None, None)), cost, duration_ms, *binding, identifier))

    def set_user(self, binding: Binding, username: str, password: str | None, role: str):
        with self.db(write=True) as conn:
            user = conn.execute(
                "SELECT 1 FROM principals WHERE organization=? AND username=?", (binding.organization, username)
            ).fetchone()
            if not user and not password:
                raise ValueError("A password is required to create a user")
            if password:
                conn.execute("""
                    INSERT INTO principals VALUES (?, ?, ?)
                    ON CONFLICT(organization, username) DO UPDATE SET password_hash=excluded.password_hash
                """, (binding.organization, username, password_hash(password)))
                conn.execute("DELETE FROM sessions WHERE organization=? AND username=?", (binding.organization, username))
            conn.execute("""
                INSERT INTO grants VALUES (?, ?, ?, ?)
                ON CONFLICT(organization, project, username) DO UPDATE SET role=excluded.role
            """, (*binding, username, role))
            self.audit(conn, binding, "local-admin", "principal.granted", username, {"role": role})

    def password_for(self, organization: str, username: str) -> str | None:
        with self.db() as conn:
            result = conn.execute(
                "SELECT password_hash FROM principals WHERE organization=? AND username=?", (organization, username)
            ).fetchone()
        return result[0] if result else None

    def quota(self, bucket: str, limit: int, window: int) -> bool:
        now = int(time.time())
        with self.db(write=True) as conn:
            conn.execute("DELETE FROM attempts WHERE started < ?", (now - 7200,))
            item = conn.execute("SELECT started,count FROM attempts WHERE bucket=?", (bucket,)).fetchone()
            if not item or item["started"] <= now - window:
                conn.execute("INSERT OR REPLACE INTO attempts VALUES (?, ?, 1)", (bucket, now))
                return True
            if item["count"] >= limit:
                return False
            conn.execute("UPDATE attempts SET count=count+1 WHERE bucket=?", (bucket,))
            return True

    def issue_session(self, organization: str, username: str, duration: int) -> str:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.db(write=True) as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            conn.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)", (token_hash(token), organization, username, now + duration))
        return token

    def session(self, token: str) -> sqlite3.Row | None:
        with self.db() as conn:
            return conn.execute("""
                SELECT organization,username FROM sessions WHERE token_hash=? AND expires_at>?
            """, (token_hash(token), int(time.time()))).fetchone()

    def permissions(self, organization: str, username: str) -> dict[str, str]:
        with self.db() as conn:
            return dict(conn.execute("SELECT project,role FROM grants WHERE organization=? AND username=?",
                                     (organization, username)).fetchall())

    def revoke_session(self, token: str):
        with self.db(write=True) as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))

    def put(self, conn, binding: Binding, kind: str, record_id: str, value: dict, *, tag: str = "",
            assign_version: bool = True) -> dict:
        row = conn.execute("""
            SELECT COALESCE(MAX(version), 0)+1 FROM records WHERE organization=? AND project=? AND kind=? AND tag=?
        """, (*binding, kind, tag)).fetchone()
        version = row[0]
        if assign_version and "version" in value:
            value = value | {"version": version}
        conn.execute("INSERT INTO records VALUES (?,?,?,?,?,?,?,?)",
                     (*binding, kind, record_id, tag, version, utcnow().isoformat(), canonical(value)))
        return value

    def update(self, conn, binding: Binding, kind: str, record_id: str, value: dict):
        result = conn.execute("UPDATE records SET payload=? WHERE organization=? AND project=? AND kind=? AND id=?",
                              (canonical(value), *binding, kind, record_id))
        if result.rowcount != 1:
            raise KeyError(record_id)

    def get(self, conn, binding: Binding, kind: str, record_id: str) -> dict:
        row = conn.execute("SELECT payload FROM records WHERE organization=? AND project=? AND kind=? AND id=?",
                           (*binding, kind, record_id)).fetchone()
        if row is None:
            raise KeyError(record_id)
        return json.loads(row["payload"])

    def list(self, conn, binding: Binding, kind: str, *, tag: str | None = None, limit: int = 300) -> list[dict]:
        if tag is None:
            sql = "SELECT payload FROM records WHERE organization=? AND project=? AND kind=? ORDER BY created_at DESC LIMIT ?"
            args = (*binding, kind, limit)
        else:
            sql = "SELECT payload FROM records WHERE organization=? AND project=? AND kind=? AND tag=? ORDER BY version DESC LIMIT ?"
            args = (*binding, kind, tag, limit)
        return [json.loads(row["payload"]) for row in conn.execute(sql, args)]

    def latest_native_snapshot(self, conn, binding: Binding, profile: str) -> dict | None:
        row = conn.execute("""
            SELECT payload FROM records
            WHERE organization=? AND project=? AND tag=? AND kind='snapshot'
              AND json_extract(payload, '$.mode')='native'
              AND json_extract(payload, '$.domain') <> ''
            ORDER BY version DESC LIMIT 1
        """, (*binding, profile)).fetchone()
        return json.loads(row["payload"]) if row else None

    def current_requirements(self, conn, binding: Binding) -> list[dict]:
        rows = conn.execute("""
            SELECT r.payload FROM records r
            JOIN records d ON d.organization=r.organization AND d.project=r.project
                AND d.kind='document' AND d.id=r.tag
            WHERE r.organization=? AND r.project=? AND r.kind='requirement' AND NOT EXISTS (
                SELECT 1 FROM records newer
                WHERE newer.organization=d.organization AND newer.project=d.project AND newer.kind='document'
                    AND newer.tag=d.tag AND newer.version>d.version
                    AND json_extract(newer.payload, '$.purpose')=json_extract(d.payload, '$.purpose')
            )
            ORDER BY r.created_at
        """, binding)
        return [json.loads(row["payload"]) for row in rows]

    def audit(self, conn, binding: Binding, actor: str, action: str, target: str | None, detail: dict | None = None):
        conn.execute("""
            INSERT INTO audit(organization,project,actor,action,target,at,detail) VALUES (?,?,?,?,?,?,?)
        """, (*binding, actor, action, target, utcnow().isoformat(), canonical(detail or {})))

    def audit_history(self, conn, binding: Binding, limit=150):
        rows = conn.execute("""
            SELECT sequence,actor,action,target,at,detail FROM audit
            WHERE organization=? AND project=? ORDER BY sequence DESC LIMIT ?
        """, (*binding, limit))
        return [dict(row) | {"detail": json.loads(row["detail"])} for row in rows]

    def enqueue(self, conn, binding: Binding, profile: str, actor: str, kind: str, reference: str | None = None) -> dict:
        task_id = new_id()
        conn.execute("""
            INSERT INTO tasks(id,organization,project,profile,actor,kind,reference,status,created_at)
            VALUES (?,?,?,?,?,?,?,'QUEUED',?)
        """, (task_id, *binding, profile, actor, kind, reference, utcnow().isoformat()))
        self.audit(conn, binding, actor, f"{kind}.queued", task_id, {"reference": reference, "profile": profile})
        return dict(self.task(conn, binding, task_id))

    def task(self, conn, binding: Binding, task_id: str):
        row = conn.execute("SELECT * FROM tasks WHERE organization=? AND project=? AND id=?", (*binding, task_id)).fetchone()
        if row is None:
            raise KeyError(task_id)
        return row

    def tasks(self, conn, binding: Binding, limit=80):
        rows = conn.execute("""
            SELECT * FROM tasks WHERE organization=? AND project=? ORDER BY created_at DESC LIMIT ?
        """, (*binding, limit))
        return [dict(row) for row in rows]

    def latest_discovery(self, conn, binding: Binding, profile: str) -> dict | None:
        row = conn.execute("""
            SELECT id, status, detail, created_at, finished_at FROM tasks
            WHERE organization=? AND project=? AND profile=? AND kind='discovery'
            ORDER BY created_at DESC LIMIT 1
        """, (*binding, profile)).fetchone()
        return dict(row) if row else None

    def cancel(self, conn, binding: Binding, task_id: str, actor: str):
        task = self.task(conn, binding, task_id)
        if task["status"] not in ("QUEUED", "RUNNING"):
            raise ValueError("Task is already final")
        if task["status"] == "QUEUED":
            conn.execute("UPDATE tasks SET cancel_requested=1,status='CANCELLED',finished_at=? WHERE id=?",
                         (utcnow().isoformat(), task_id))
        else:
            conn.execute("UPDATE tasks SET cancel_requested=1 WHERE id=?", (task_id,))
        self.audit(conn, binding, actor, "task.cancel_requested", task_id, {"kind": task["kind"]})

    def recover(self):
        with self.db(write=True) as conn:
            for row in conn.execute("SELECT * FROM tasks WHERE status='RUNNING'").fetchall():
                receipts = self.receipts(conn, row["id"])
                pending = row["active_operation"] or any(item.get("status") == "UNKNOWN" for item in receipts)
                modified = any(item.get("status") in {"VERIFIED", "ROLLED_BACK"} for item in receipts)
                status = "UNKNOWN" if pending else "PARTIAL" if modified else "INTERRUPTED"
                code = "NATIVE_WRITE_INTERRUPTED" if pending else "WORKER_INTERRUPTED_AFTER_WRITE" if modified else "WORKER_INTERRUPTED"
                conn.execute("""
                    UPDATE tasks SET status=?, detail=?, finished_at=? WHERE id=?
                """, (status, code, utcnow().isoformat(), row["id"]))
                self.audit(conn, Binding(row["organization"], row["project"]), "worker", "task.interrupted", row["id"],
                           {"status": status, "code": code})

    def claim(self) -> dict | None:
        with self.db(write=True) as conn:
            row = conn.execute("SELECT * FROM tasks WHERE status='QUEUED' ORDER BY created_at LIMIT 1").fetchone()
            if row:
                stamp = utcnow().isoformat()
                conn.execute("UPDATE tasks SET status='RUNNING',started_at=? WHERE id=?", (stamp, row["id"]))
                return dict(row) | {"status": "RUNNING", "started_at": stamp}
            return None

    def finish(self, conn, task: dict, status: str, detail: str | None, result_id: str | None = None):
        conn.execute("""
            UPDATE tasks SET status=?,detail=?,result_id=?,active_operation=NULL,finished_at=? WHERE id=? AND status='RUNNING'
        """, (status, detail, result_id, utcnow().isoformat(), task["id"]))
        binding = Binding(task["organization"], task["project"])
        self.audit(conn, binding, task["actor"], f"{task['kind']}.{status.lower()}", task["id"],
                   {"reference": task["reference"], "code": detail, "result_id": result_id})

    def start_operation(self, task_id: str, operation_id: str) -> bool:
        with self.db(write=True) as conn:
            row = conn.execute("SELECT status,cancel_requested FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not row or row["status"] != "RUNNING" or row["cancel_requested"]:
                return False
            conn.execute("UPDATE tasks SET active_operation=? WHERE id=?", (operation_id, task_id))
            return True

    def add_receipt(self, task_id: str, receipt: dict):
        with self.db(write=True) as conn:
            conn.execute("""
                INSERT INTO receipts SELECT ?,COALESCE(MAX(sequence),0)+1,? FROM receipts WHERE task_id=?
            """, (task_id, canonical(receipt), task_id))
            conn.execute("UPDATE tasks SET active_operation=NULL WHERE id=? AND active_operation=?",
                         (task_id, receipt["operation_id"]))

    def receipts(self, conn, task_id: str):
        return [json.loads(row["payload"]) for row in conn.execute(
            "SELECT payload FROM receipts WHERE task_id=? ORDER BY sequence", (task_id,),
        )]
