# SPDX-License-Identifier: Apache-2.0

"""Consistent SQLite backup, verification and staged restore (ADR-084).

Backups use SQLite's online backup API (committed WAL frames included) and a
versioned SHA-256 manifest covering the database plus registered EIS-managed
artifacts. A backup is accepted only after hashes, SQLite integrity, foreign
keys and audit-chain continuity verify. Restore refuses existing destinations
and the live data directory, extracts into a private staging directory and
finalizes atomically. Nothing repairs or rewrites a damaged audit chain.

Backup contents are private: the database may contain incident text, prompts,
approvals and other local data. The operator configuration directory (which may
hold tokens or a .env file) is never included.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

from eis import __version__
from eis.core.audit_chain import AuditEvent, ChainStatus, verify_chain
from eis.core.project_roots import is_junction
from eis.storage.db import SqliteDatabase

BACKUP_MANIFEST_VERSION = "eis-backup-v1"
MANIFEST_NAME = "manifest.json"
DATABASE_IDENTIFIER = "db/eis.sqlite3"
MAX_ARTIFACTS = 10_000
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024
MAX_MANIFEST_BYTES = 1_048_576
MAX_WALK_DEPTH = 32
_STAGING_PREFIX = ".eis-backup-"
_RESTORE_PREFIX = ".eis-restore-"
_HASH_CHARS = frozenset("0123456789abcdef")
_ARTIFACT_KINDS = frozenset({"write_backup", "quarantine"})


class BackupError(RuntimeError):
    """A content-free backup/restore/verification failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class BackupArtifact:
    identifier: str
    sha256: str
    size: int
    kind: str


@dataclass(frozen=True)
class BackupManifest:
    manifest_version: str
    created_at_ms: int
    tool_version: str
    database: BackupArtifact
    artifacts: tuple[BackupArtifact, ...]
    audit_head_hash: str
    audit_event_count: int
    migration_head: str


MAX_DRILL_SECONDS = 600
MAX_DRILL_BYTES = 4 * 1024 * 1024 * 1024


@dataclass(frozen=True)
class RestoreDrillResult:
    status: str
    database_sha256: str
    artifact_count: int
    audit_event_count: int
    migration_head: str
    duration_ms: int
    completed_at_ms: int


@dataclass(frozen=True)
class BackupVerification:
    status: str
    database_sha256: str
    artifact_count: int
    audit_event_count: int
    migration_head: str


def _now_ms() -> int:
    return int(time.time() * 1000)


def _is_hash(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HASH_CHARS


def _safe_identifier(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise BackupError("manifest_invalid")
    if "\\" in value or "\x00" in value or value.startswith("/"):
        raise BackupError("manifest_invalid")
    pure = PurePosixPath(value)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise BackupError("manifest_invalid")
    if any(ord(char) < 0x20 for char in value):
        raise BackupError("manifest_invalid")
    return value


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _reject_link(path: Path) -> None:
    if path.is_symlink() or is_junction(path):
        raise BackupError("unsafe_entry")


def _real_directory(path: Path) -> Path:
    if not path.exists() or not path.is_dir():
        raise BackupError("directory_not_found")
    _reject_link(path)
    return path


def _walk_files(base: Path) -> list[Path]:
    found: list[Path] = []
    stack: list[tuple[Path, int]] = [(base, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > MAX_WALK_DEPTH:
            raise BackupError("artifact_limit")
        try:
            with os.scandir(current) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
                for entry in entries:
                    path = Path(entry.path)
                    if entry.is_symlink() or is_junction(path):
                        raise BackupError("unsafe_entry")
                    metadata = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(metadata.st_mode):
                        stack.append((path, depth + 1))
                    elif stat.S_ISREG(metadata.st_mode):
                        found.append(path)
                    else:
                        raise BackupError("unsafe_entry")
        except OSError:
            raise BackupError("artifact_unreadable") from None
    return sorted(found)


def _registered_artifacts(database: SqliteDatabase, data_dir: Path) -> list[tuple[str, Path, str]]:
    with database.connect() as connection:
        backup_ids = [
            str(row[0])
            for row in connection.execute(
                "SELECT DISTINCT backup_id FROM execution_runs "
                "WHERE backup_id IS NOT NULL ORDER BY backup_id"
            )
        ]
        quarantine = [
            str(row[0])
            for row in connection.execute(
                "SELECT DISTINCT quarantine_relpath FROM skill_packages "
                "WHERE quarantine_relpath IS NOT NULL ORDER BY quarantine_relpath"
            )
        ]
    items: list[tuple[str, Path, str]] = []
    for backup_id in backup_ids:
        if len(backup_id) != 36 or not backup_id.startswith("bkp_"):
            raise BackupError("artifact_invalid")
        source = data_dir / "backups" / f"{backup_id}.bin"
        if not source.is_file() or source.is_symlink():
            raise BackupError("artifact_missing")
        items.append((f"backups/{backup_id}.bin", source, "write_backup"))
    for relpath in quarantine:
        _safe_identifier(relpath)
        base = data_dir / "skill-quarantine" / relpath
        if not base.exists() or not base.is_dir():
            raise BackupError("artifact_missing")
        _reject_link(base)
        for source in _walk_files(base):
            relative = source.relative_to(base).as_posix()
            items.append((f"skill-quarantine/{relpath}/{relative}", source, "quarantine"))
    if len(items) > MAX_ARTIFACTS:
        raise BackupError("artifact_limit")
    total = 0
    for _identifier, source, _kind in items:
        total += source.stat().st_size
    if total > MAX_ARTIFACT_BYTES:
        raise BackupError("artifact_limit")
    return sorted(items)


def _copy_private(source: Path, target: Path) -> None:
    _reject_link(source)
    if not source.is_file():
        raise BackupError("artifact_invalid")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as out, source.open("rb") as handle:
            shutil.copyfileobj(handle, out)
            out.flush()
            os.fsync(out.fileno())
    except Exception:
        target.unlink(missing_ok=True)
        raise


def _snapshot_database(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        raise BackupError("destination_exists")
    origin = sqlite3.connect(source)
    try:
        copy = sqlite3.connect(target)
        try:
            origin.backup(copy)
            copy.commit()
            # The backup carries the source's WAL mode; normalize to a single
            # self-contained file so no stale -wal/-shm sidecars are packaged.
            copy.execute("PRAGMA journal_mode=DELETE")
            copy.commit()
        finally:
            copy.close()
    finally:
        origin.close()


def _readonly(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def _read_events(connection: sqlite3.Connection) -> tuple[AuditEvent, ...]:
    rows = connection.execute(
        "SELECT seq, id, occurred_at, actor, event_type, subject_type, "
        "subject_id, decision, payload_json, prev_hash, hash "
        "FROM audit_events ORDER BY seq"
    ).fetchall()
    events: list[AuditEvent] = []
    for row in rows:
        payload = json.loads(row["payload_json"])
        if not isinstance(payload, dict):
            raise ValueError("invalid payload")
        events.append(
            AuditEvent(
                seq=int(row["seq"]),
                event_id=str(row["id"]),
                occurred_at_ms=int(row["occurred_at"]),
                actor=str(row["actor"]),
                event_type=str(row["event_type"]),
                subject_type=str(row["subject_type"]),
                subject_id=str(row["subject_id"]),
                decision=row["decision"],
                payload=payload,
                prev_hash=str(row["prev_hash"]),
                event_hash=str(row["hash"]),
            )
        )
    return tuple(events)


def _verify_database(path: Path) -> tuple[ChainStatus, str]:
    """Read-only SQLite, foreign-key, chain and migration checks on a copy."""
    try:
        connection = _readonly(path)
    except sqlite3.DatabaseError:
        raise BackupError("database_invalid") from None
    try:
        integrity = [str(row[0]) for row in connection.execute("PRAGMA integrity_check").fetchall()]
        if integrity != ["ok"]:
            raise BackupError("database_invalid")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise BackupError("foreign_key_violation")
        events = _read_events(connection)
        row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
        migration_head = "" if row is None else str(row[0])
    except sqlite3.DatabaseError:
        raise BackupError("database_invalid") from None
    except (ValueError, TypeError):
        raise BackupError("audit_chain_invalid") from None
    finally:
        connection.close()
    if not migration_head:
        raise BackupError("migration_head_missing")
    status = verify_chain(events)
    if not status.ok:
        raise BackupError("audit_chain_invalid")
    return status, migration_head


def _manifest_dict(manifest: BackupManifest) -> dict[str, object]:
    return asdict(manifest)


def _write_manifest(path: Path, manifest: BackupManifest) -> None:
    payload = json.dumps(_manifest_dict(manifest), sort_keys=True, indent=2).encode("utf-8")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())


def _artifact_from(value: object, *, kind: str | None = None) -> BackupArtifact:
    if not isinstance(value, dict) or set(value) != {"identifier", "sha256", "size", "kind"}:
        raise BackupError("manifest_invalid")
    identifier = _safe_identifier(value["identifier"])
    sha256 = value["sha256"]
    size = value["size"]
    artifact_kind = value["kind"]
    if not _is_hash(sha256):
        raise BackupError("manifest_invalid")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_ARTIFACT_BYTES:
        raise BackupError("manifest_invalid")
    if kind is not None and artifact_kind != kind:
        raise BackupError("manifest_invalid")
    if artifact_kind not in _ARTIFACT_KINDS | {"database"}:
        raise BackupError("manifest_invalid")
    return BackupArtifact(identifier, str(sha256), size, str(artifact_kind))


def _read_manifest(backup_dir: Path) -> BackupManifest:
    path = backup_dir / MANIFEST_NAME
    if not path.exists() or not path.is_file():
        raise BackupError("manifest_missing")
    _reject_link(path)
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise BackupError("manifest_invalid")
    try:
        data = json.loads(path.read_bytes())
    except (OSError, ValueError):
        raise BackupError("manifest_invalid") from None
    expected = {
        "manifest_version",
        "created_at_ms",
        "tool_version",
        "database",
        "artifacts",
        "audit_head_hash",
        "audit_event_count",
        "migration_head",
    }
    if not isinstance(data, dict) or set(data) != expected:
        raise BackupError("manifest_invalid")
    if data["manifest_version"] != BACKUP_MANIFEST_VERSION:
        raise BackupError("manifest_invalid")
    created = data["created_at_ms"]
    if isinstance(created, bool) or not isinstance(created, int) or created < 1:
        raise BackupError("manifest_invalid")
    tool_version = data["tool_version"]
    if not isinstance(tool_version, str) or not 1 <= len(tool_version) <= 32:
        raise BackupError("manifest_invalid")
    database = _artifact_from(data["database"], kind="database")
    if database.identifier != DATABASE_IDENTIFIER:
        raise BackupError("manifest_invalid")
    raw_artifacts = data["artifacts"]
    if not isinstance(raw_artifacts, list) or len(raw_artifacts) > MAX_ARTIFACTS:
        raise BackupError("manifest_invalid")
    artifacts = tuple(_artifact_from(item) for item in raw_artifacts)
    identifiers = [item.identifier for item in artifacts]
    if len(set(identifiers)) != len(identifiers):
        raise BackupError("manifest_invalid")
    if DATABASE_IDENTIFIER in identifiers or MANIFEST_NAME in identifiers:
        raise BackupError("manifest_invalid")
    audit_head = data["audit_head_hash"]
    if not _is_hash(audit_head):
        raise BackupError("manifest_invalid")
    event_count = data["audit_event_count"]
    if isinstance(event_count, bool) or not isinstance(event_count, int) or event_count < 0:
        raise BackupError("manifest_invalid")
    migration_head = data["migration_head"]
    if not isinstance(migration_head, str) or not 1 <= len(migration_head) <= 64:
        raise BackupError("manifest_invalid")
    return BackupManifest(
        manifest_version=BACKUP_MANIFEST_VERSION,
        created_at_ms=created,
        tool_version=tool_version,
        database=database,
        artifacts=artifacts,
        audit_head_hash=str(audit_head),
        audit_event_count=event_count,
        migration_head=migration_head,
    )


def _expected_files(manifest: BackupManifest) -> set[str]:
    return {MANIFEST_NAME, manifest.database.identifier} | {
        item.identifier for item in manifest.artifacts
    }


def _check_tree(backup_dir: Path, manifest: BackupManifest) -> None:
    expected = _expected_files(manifest)
    for file in _walk_files(backup_dir):
        relative = file.relative_to(backup_dir).as_posix()
        if relative not in expected:
            raise BackupError("unexpected_file")


def verify_backup(backup_dir: Path) -> BackupVerification:
    """Verify manifest, hashes, database integrity and audit continuity."""
    root = _real_directory(backup_dir)
    manifest = _read_manifest(root)
    _check_tree(root, manifest)
    for artifact in (manifest.database, *manifest.artifacts):
        path = root / artifact.identifier
        if not path.exists() or not path.is_file():
            raise BackupError("artifact_missing")
        _reject_link(path)
        sha256, size = _sha256_file(path)
        if sha256 != artifact.sha256 or size != artifact.size:
            raise BackupError("artifact_hash_mismatch")
    status, migration_head = _verify_database(root / manifest.database.identifier)
    if status.head_hash != manifest.audit_head_hash:
        raise BackupError("audit_head_mismatch")
    if status.event_count != manifest.audit_event_count:
        raise BackupError("audit_head_mismatch")
    if migration_head != manifest.migration_head:
        raise BackupError("migration_head_mismatch")
    return BackupVerification(
        status="verified",
        database_sha256=manifest.database.sha256,
        artifact_count=len(manifest.artifacts),
        audit_event_count=status.event_count,
        migration_head=migration_head,
    )


def create_backup(
    database: SqliteDatabase,
    data_dir: Path,
    destination: Path,
    *,
    now_ms: int | None = None,
) -> BackupManifest:
    """Create one verified backup directory atomically; contents are private."""
    destination = Path(destination)
    if destination.exists():
        raise BackupError("destination_exists")
    if not database.path.is_file():
        raise BackupError("database_not_found")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = destination.parent / f"{_STAGING_PREFIX}{uuid.uuid4().hex}"
    staging.mkdir(mode=0o700)
    try:
        _snapshot_database(database.path, staging / DATABASE_IDENTIFIER)
        registered = _registered_artifacts(database, data_dir)
        for identifier, source, _kind in registered:
            _copy_private(source, staging / identifier)
        status, migration_head = _verify_database(staging / DATABASE_IDENTIFIER)
        database_sha256, database_size = _sha256_file(staging / DATABASE_IDENTIFIER)
        artifacts: list[BackupArtifact] = []
        for identifier, _source, kind in registered:
            sha256, size = _sha256_file(staging / identifier)
            artifacts.append(BackupArtifact(identifier, sha256, size, kind))
        manifest = BackupManifest(
            manifest_version=BACKUP_MANIFEST_VERSION,
            created_at_ms=now_ms if now_ms is not None else _now_ms(),
            tool_version=__version__,
            database=BackupArtifact(
                DATABASE_IDENTIFIER, database_sha256, database_size, "database"
            ),
            artifacts=tuple(artifacts),
            audit_head_hash=status.head_hash,
            audit_event_count=status.event_count,
            migration_head=migration_head,
        )
        _write_manifest(staging / MANIFEST_NAME, manifest)
        verify_backup(staging)
        os.rename(staging, destination)
        return manifest
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _copy_verified_tree(source: Path, target: Path, manifest: BackupManifest) -> None:
    for artifact in (manifest.database, *manifest.artifacts):
        origin = source / artifact.identifier
        sha256, size = _sha256_file(origin)
        if sha256 != artifact.sha256 or size != artifact.size:
            raise BackupError("artifact_hash_mismatch")
        _copy_private(origin, target / artifact.identifier)


def restore_backup(
    backup_dir: Path,
    destination: Path,
    *,
    live_data_dir: Path | None = None,
) -> BackupVerification:
    """Restore one verified backup into a new destination; never overwrite."""
    root = _real_directory(backup_dir)
    destination = Path(destination)
    resolved = destination.resolve(strict=False)
    if live_data_dir is not None:
        live = Path(live_data_dir).resolve(strict=False)
        if resolved == live or resolved in live.parents:
            raise BackupError("live_database_protected")
    if resolved == root.resolve() or root.resolve() in resolved.parents:
        raise BackupError("destination_invalid")
    if destination.exists():
        raise BackupError("destination_exists")
    verification = verify_backup(root)
    manifest = _read_manifest(root)
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = destination.parent / f"{_RESTORE_PREFIX}{uuid.uuid4().hex}"
    staging.mkdir(mode=0o700)
    try:
        _copy_verified_tree(root, staging, manifest)
        _copy_private(root / MANIFEST_NAME, staging / MANIFEST_NAME)
        verify_backup(staging)
        os.rename(staging, destination)
        return verification
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _backup_size(root: Path) -> int:
    total = 0
    for file in _walk_files(root):
        total += file.stat().st_size
        if total > MAX_DRILL_BYTES:
            raise BackupError("drill_too_large")
    return total


def run_restore_drill(
    backup_dir: Path,
    *,
    live_data_dir: Path | None = None,
    now_ms: int | None = None,
) -> RestoreDrillResult:
    """Restore one backup into an isolated temporary destination and verify it.

    Never touches the live database or repairs evidence. The temporary tree is
    always removed; a failed removal is reported as `cleanup_failed`.
    """
    started = time.monotonic()
    root = _real_directory(backup_dir)
    _backup_size(root)
    destination = Path(tempfile.gettempdir()) / f".eis-drill-{uuid.uuid4().hex}"
    if destination.exists():
        raise BackupError("destination_exists")
    try:
        verification = restore_backup(root, destination, live_data_dir=live_data_dir)
        if time.monotonic() - started > MAX_DRILL_SECONDS:
            raise BackupError("drill_timeout")
        verify_backup(destination)
    finally:
        shutil.rmtree(destination, ignore_errors=True)
    if destination.exists():
        raise BackupError("cleanup_failed")
    return RestoreDrillResult(
        status="completed",
        database_sha256=verification.database_sha256,
        artifact_count=verification.artifact_count,
        audit_event_count=verification.audit_event_count,
        migration_head=verification.migration_head,
        duration_ms=int((time.monotonic() - started) * 1000),
        completed_at_ms=now_ms if now_ms is not None else _now_ms(),
    )


def write_drill_report(path: Path, result: RestoreDrillResult) -> None:
    """Write one private drill report (never overwrites)."""
    if not isinstance(result, RestoreDrillResult):
        raise BackupError("invalid_drill")
    path = Path(path)
    if path.exists():
        raise BackupError("destination_exists")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {"drill": asdict(result), "version": "eis-drill-v1"}, sort_keys=True, indent=2
    ).encode("utf-8")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
