"""Create and verify a consistent workspace backup without secret material."""

from contextlib import closing
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
from tempfile import TemporaryDirectory
from uuid import UUID
from zipfile import ZIP_DEFLATED, ZipFile

from .models import utcnow
from .storage import Binding, Store

DATABASE = "adie.sqlite3"
MANIFEST = "manifest.json"


def private_file(path: Path, *, create=False):
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL) if create else os.O_RDONLY
    descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    stream = os.fdopen(descriptor, "wb" if create else "rb")
    details = os.fstat(stream.fileno())
    if not stat.S_ISREG(details.st_mode) or details.st_uid != os.getuid():
        stream.close()
        raise ValueError("The workspace artifact is not a locally owned regular file")
    return stream


def checksum(path: Path) -> str:
    with private_file(path) as source:
        return file_digest(source, "sha256").hexdigest()


def record_status(root: Path, name: str, status: str) -> None:
    from tempfile import NamedTemporaryFile

    with NamedTemporaryFile(mode="w", dir=root, prefix=".recovery-", delete=False, encoding="utf-8") as stream:
        temporary = Path(stream.name)
        try:
            json.dump({"status": status, "at": utcnow().isoformat()}, stream)
            stream.flush()
            temporary.replace(root / f"last-{name}.json")
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise


def inventory(connection) -> tuple[dict[str, int], dict[str, str]]:
    if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or connection.execute("PRAGMA foreign_key_check").fetchmany(1):
        raise ValueError("Workspace database integrity verification failed")
    counts = {table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
              for table in ("records", "audit", "receipts", "tasks", "principals", "grants")}
    counts.update({
        f"records.{kind}": count for kind, count in connection.execute("SELECT kind, COUNT(*) FROM records GROUP BY kind")
    })
    documents = {}
    for identifier, payload in connection.execute("SELECT id, payload FROM records WHERE kind='document'"):
        if str(UUID(identifier)) != identifier:
            raise ValueError("Invalid saved document identity")
        documents[f"uploads/{identifier}"] = json.loads(payload)["sha256"]
    return counts, documents


def backup(root: Path, destination: Path) -> dict:
    database = root / DATABASE
    if not database.is_file() or database.is_symlink():
        raise ValueError("Workspace database is unavailable")
    with TemporaryDirectory(prefix="adie-backup-") as directory:
        copy = Path(directory) / DATABASE
        with private_file(copy, create=True):
            pass
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as source, closing(sqlite3.connect(copy)) as out:
            source.backup(out)
            if out.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='oidc_flow'").fetchone():
                out.execute("DELETE FROM oidc_flow")
                out.commit()
            counts, documents = inventory(out)
            version = out.execute("PRAGMA user_version").fetchone()[0]
        artifacts = {DATABASE: checksum(copy)} | documents
        manifest = {"version": 1, "database_schema": version, "captured_at": utcnow().isoformat(),
                    "records": counts, "artifacts": artifacts}
        destination_created = False
        try:
            with private_file(destination, create=True) as target:
                destination_created = True
                with ZipFile(target, "w", ZIP_DEFLATED) as archive:
                    archive.write(copy, DATABASE)
                    for name, expected in documents.items():
                        with private_file(root / name) as upload, archive.open(name, "w") as target_artifact:
                            if file_digest(upload, "sha256").hexdigest() != expected:
                                raise ValueError("Source document differs from its app record")
                            upload.seek(0)
                            shutil.copyfileobj(upload, target_artifact)
                    archive.writestr(MANIFEST, json.dumps(manifest, sort_keys=True))
                target.flush()
                os.fsync(target.fileno())
        except BaseException:
            if destination_created:
                destination.unlink()
            raise
    record_status(root, "backup", "COMPLETED")
    return manifest


def restore(archive_path: Path, destination: Path) -> dict:
    destination.mkdir(mode=0o700)
    try:
        with private_file(archive_path) as stream, ZipFile(stream) as archive:
            entries = archive.namelist()
            if len(entries) != len(set(entries)) or MANIFEST not in entries or archive.getinfo(MANIFEST).file_size > 15_000_000:
                raise ValueError("Invalid backup archive manifest")
            manifest = json.loads(archive.read(MANIFEST))
            artifacts = manifest["artifacts"]
            if manifest["version"] != 1 or set(entries) != {MANIFEST, *artifacts} or DATABASE not in artifacts:
                raise ValueError("Backup layout differs from its manifest")

            def restore_file(name):
                target = destination / name
                with private_file(target, create=True) as out, archive.open(name) as data:
                    shutil.copyfileobj(data, out)
                if checksum(target) != artifacts[name]:
                    raise ValueError("Restored artifact checksum mismatch")

            restore_file(DATABASE)
            with closing(sqlite3.connect(destination / DATABASE)) as connection:
                counts, documents = inventory(connection)
                version = connection.execute("PRAGMA user_version").fetchone()[0]
            if (
                version != manifest["database_schema"] or counts != manifest["records"]
                or documents != {name: sha for name, sha in artifacts.items() if name != DATABASE}
            ):
                raise ValueError("Restored database inventory differs from its manifest")
            (destination / "uploads").mkdir(mode=0o700)
            for name in documents:
                if archive.getinfo(name).file_size > 5 * 1024**2:
                    raise ValueError("Restored document exceeds the supported upload size")
                restore_file(name)
        store = Store(destination)
        with store.db(write=True) as connection:
            expired = connection.execute("DELETE FROM sessions").rowcount
            queued = connection.execute("SELECT * FROM tasks WHERE status='QUEUED' AND kind IN ('apply','rollback')").fetchall()
            for task in queued:
                store.cancel(connection, Binding(task["organization"], task["project"]), task["id"], "recovery")
        store.recover()
        record_status(destination, "restore", "VERIFIED")
        return {"database_verified": True, "records": counts, "documents": len(documents),
                "sessions_invalidated": expired, "queued_mutations_cancelled": len(queued)}
    except BaseException:
        shutil.rmtree(destination)
        raise
