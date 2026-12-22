# SPDX-License-Identifier: Apache-2.0

"""Consistent SQLite backup, verification and staged restore (ADR-084)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.backup import (
    BackupError,
    create_backup,
    restore_backup,
    run_restore_drill,
    verify_backup,
)
from eis.core.integrity import IntegrityError, require_integrity
from eis.core.skill_packages import quarantine_and_validate
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.skills import SkillPackageStore

runner = CliRunner()
MARKER = "BACKUP-PRIVATE-SENTINEL"


def _live(tmp_path: Path) -> tuple[SqliteDatabase, Path]:
    data = tmp_path / "data"
    database = SqliteDatabase(data / "db" / "eis.sqlite3")
    chain = AuditChainStore(database)
    chain.append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub_1",
        payload={"marker": MARKER},
    )
    chain.append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub_2",
        payload={"marker": MARKER},
    )
    return database, data


def _skill_zip(tmp_path: Path) -> Path:
    skill_md = b"---\nname: demo-skill\ndescription: Demo\n---\n# Demo\nbody\n"
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": "demo-skill",
            "version": "1.0.0",
            "capabilities": ["project.read"],
            "entrypoint": None,
        }
    ).encode()
    path = tmp_path / "skill.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", skill_md)
        archive.writestr("eis-manifest.json", manifest)
    return path


def test_backup_with_active_wal_and_restore(tmp_path: Path) -> None:
    database, data = _live(tmp_path)
    writer = sqlite3.connect(database.path)
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE wal_probe (value TEXT)")
        writer.execute("INSERT INTO wal_probe VALUES ('wal-marker')")
        writer.commit()
        backup = tmp_path / "backup"
        manifest = create_backup(database, data, backup)
        verification = verify_backup(backup)
        assert manifest.audit_event_count == verification.audit_event_count
        restored = tmp_path / "restored"
        restore_backup(backup, restored, live_data_dir=data)
    finally:
        writer.close()
    with sqlite3.connect(restored / "db" / "eis.sqlite3") as connection:
        assert connection.execute("SELECT value FROM wal_probe").fetchone()[0] == "wal-marker"


def test_manifest_hashes_and_audit_continuity(tmp_path: Path) -> None:
    database, data = _live(tmp_path)
    status = AuditChainStore(database).status()
    backup = tmp_path / "backup"
    manifest = create_backup(database, data, backup, now_ms=1_000)
    assert manifest.manifest_version == "eis-backup-v1"
    assert manifest.created_at_ms == 1_000
    assert manifest.audit_head_hash == status.head_hash
    assert manifest.audit_event_count == status.event_count
    assert manifest.database.identifier == "db/eis.sqlite3"
    assert manifest.artifacts == ()
    verification = verify_backup(backup)
    assert verification.status == "verified"
    restored = tmp_path / "restored"
    restore_backup(backup, restored, live_data_dir=data)
    restored_database = SqliteDatabase(restored / "db" / "eis.sqlite3")
    restored_status = AuditChainStore(restored_database).status()
    assert restored_status.ok
    assert restored_status.head_hash == manifest.audit_head_hash
    assert restored_status.event_count == manifest.audit_event_count


def test_registered_quarantine_artifacts_are_included(tmp_path: Path) -> None:
    database, data = _live(tmp_path)
    store = SkillPackageStore(database)
    record, _report = quarantine_and_validate(
        _skill_zip(tmp_path), data / "skill-quarantine", store, actor="test"
    )
    backup = tmp_path / "backup"
    manifest = create_backup(database, data, backup)
    assert manifest.artifacts
    assert all(item.kind == "quarantine" for item in manifest.artifacts)
    assert all(item.identifier.startswith("skill-quarantine/") for item in manifest.artifacts)
    verify_backup(backup)
    restored = tmp_path / "restored"
    restore_backup(backup, restored, live_data_dir=data)
    for artifact in manifest.artifacts:
        assert (restored / artifact.identifier).is_file()
    assert record.quarantine_relpath


def test_corrupt_database_manifest_and_artifact_fail(tmp_path: Path) -> None:
    database, data = _live(tmp_path)
    backup = tmp_path / "backup"
    create_backup(database, data, backup)
    database_copy = backup / "db" / "eis.sqlite3"
    raw = bytearray(database_copy.read_bytes())
    raw[-1] ^= 0xFF
    database_copy.write_bytes(bytes(raw))
    with pytest.raises(BackupError) as exc:
        verify_backup(backup)
    assert exc.value.code == "artifact_hash_mismatch"

    manifest_backup = tmp_path / "manifest-backup"
    create_backup(database, data, manifest_backup)
    manifest_path = manifest_backup / "manifest.json"
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload["audit_head_hash"] = "a" * 64
    manifest_path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BackupError) as exc:
        verify_backup(manifest_backup)
    assert exc.value.code == "audit_head_mismatch"

    corrupt_backup = tmp_path / "corrupt-backup"
    create_backup(database, data, corrupt_backup)
    corrupt_db = corrupt_backup / "db" / "eis.sqlite3"
    raw = bytearray(corrupt_db.read_bytes())
    raw[:16] = b"not-a-database!!"
    corrupt_db.write_bytes(bytes(raw))
    payload = json.loads((corrupt_backup / "manifest.json").read_text(encoding="utf-8"))
    import hashlib

    payload["database"]["sha256"] = hashlib.sha256(bytes(raw)).hexdigest()
    payload["database"]["size"] = len(raw)
    (corrupt_backup / "manifest.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BackupError) as exc:
        verify_backup(corrupt_backup)
    assert exc.value.code == "database_invalid"

    chain_backup = tmp_path / "chain-backup"
    create_backup(database, data, chain_backup)
    chain_db = chain_backup / "db" / "eis.sqlite3"
    with sqlite3.connect(chain_db) as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    payload = json.loads((chain_backup / "manifest.json").read_text(encoding="utf-8"))
    payload["database"]["sha256"] = hashlib.sha256(chain_db.read_bytes()).hexdigest()
    payload["database"]["size"] = chain_db.stat().st_size
    (chain_backup / "manifest.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BackupError) as exc:
        verify_backup(chain_backup)
    assert exc.value.code == "audit_chain_invalid"


def test_reject_path_escapes_symlinks_and_existing_destination(tmp_path: Path) -> None:
    database, data = _live(tmp_path)
    backup = tmp_path / "backup"
    create_backup(database, data, backup)
    manifest_path = backup / "manifest.json"
    original = manifest_path.read_text(encoding="utf-8")
    payload = json.loads(original)
    payload["artifacts"] = [
        {"identifier": "../escape", "sha256": "a" * 64, "size": 1, "kind": "quarantine"}
    ]
    manifest_path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BackupError) as exc:
        verify_backup(backup)
    assert exc.value.code == "manifest_invalid"
    manifest_path.write_text(original, encoding="utf-8")

    (backup / "extra.txt").write_text("unexpected", encoding="utf-8")
    with pytest.raises(BackupError) as exc:
        verify_backup(backup)
    assert exc.value.code == "unexpected_file"
    (backup / "extra.txt").unlink()

    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    link = backup / "link.txt"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        link = backup / "db" / "link.sqlite3"
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            link = None
    if link is not None:
        with pytest.raises(BackupError) as exc:
            verify_backup(backup)
        assert exc.value.code == "unsafe_entry"
        link.unlink()

    existing = tmp_path / "existing"
    existing.mkdir()
    with pytest.raises(BackupError) as exc:
        restore_backup(backup, existing, live_data_dir=data)
    assert exc.value.code == "destination_exists"
    with pytest.raises(BackupError) as exc:
        restore_backup(backup, data, live_data_dir=data)
    assert exc.value.code == "live_database_protected"
    with pytest.raises(BackupError) as exc:
        restore_backup(backup, backup / "nested", live_data_dir=data)
    assert exc.value.code == "destination_invalid"


def test_interrupted_backup_and_restore_leave_no_partial_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database, data = _live(tmp_path)
    import eis.core.backup as backup_module

    def fail_manifest(*args: object, **kwargs: object) -> None:
        raise BackupError("manifest_invalid")

    monkeypatch.setattr(backup_module, "_write_manifest", fail_manifest)
    destination = tmp_path / "backup"
    with pytest.raises(BackupError):
        create_backup(database, data, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".eis-backup-*"))

    monkeypatch.undo()
    valid = tmp_path / "valid"
    create_backup(database, data, valid)
    original = backup_module.verify_backup
    calls = {"count": 0}

    def flaky(path: Path):
        calls["count"] += 1
        if calls["count"] >= 2:
            raise BackupError("artifact_hash_mismatch")
        return original(path)

    monkeypatch.setattr(backup_module, "verify_backup", flaky)
    restored = tmp_path / "restored"
    with pytest.raises(BackupError):
        restore_backup(valid, restored, live_data_dir=data)
    assert not restored.exists()
    assert not list(tmp_path.glob(".eis-restore-*"))


def test_restored_database_cannot_bypass_integrity_gates(tmp_path: Path) -> None:
    database, data = _live(tmp_path)
    backup = tmp_path / "backup"
    create_backup(database, data, backup)
    restored = tmp_path / "restored"
    restore_backup(backup, restored, live_data_dir=data)
    restored_database = SqliteDatabase(restored / "db" / "eis.sqlite3")
    assert require_integrity(restored_database).status == "ok"
    with restored_database.connect() as connection:
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("UPDATE audit_events SET payload_json = '{}' WHERE seq = 1")
    with pytest.raises(IntegrityError):
        require_integrity(restored_database)


def test_cli_backup_create_verify_restore_and_safe_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    AuditChainStore(database).append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub",
        payload={"marker": MARKER},
    )
    backup = tmp_path / "cli-backup"
    created = runner.invoke(app, ["backup", "create", str(backup)])
    assert created.exit_code == 0, created.output
    assert "status=created" in created.output
    assert str(tmp_path) not in created.output
    assert MARKER not in created.output
    verified = runner.invoke(app, ["backup", "verify", str(backup)])
    assert verified.exit_code == 0, verified.output
    assert "status=verified" in verified.output
    restored = tmp_path / "cli-restored"
    unconfirmed = runner.invoke(app, ["backup", "restore", str(backup), str(restored)])
    assert unconfirmed.exit_code == 1
    assert "restore_confirmation_required" in unconfirmed.output
    done = runner.invoke(app, ["backup", "restore", str(backup), str(restored), "--confirm"])
    assert done.exit_code == 0, done.output
    assert "status=restored" in done.output
    assert str(tmp_path) not in done.output

    corrupt = tmp_path / "corrupt-backup"
    created = runner.invoke(app, ["backup", "create", str(corrupt)])
    assert created.exit_code == 0
    (corrupt / "db" / "eis.sqlite3").write_bytes(b"broken")
    failed = runner.invoke(app, ["backup", "verify", str(corrupt)])
    assert failed.exit_code == 1
    assert "backup_error: artifact_hash_mismatch" in failed.output
    assert str(tmp_path) not in failed.output
    assert MARKER not in failed.output


def _drill_dirs() -> set[Path]:
    import tempfile

    return set(Path(tempfile.gettempdir()).glob(".eis-drill-*"))


def test_restore_drill_verifies_isolated_copy_with_wal(tmp_path: Path) -> None:
    database, data = _live(tmp_path)
    writer = sqlite3.connect(database.path)
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE wal_probe (value TEXT)")
        writer.execute("INSERT INTO wal_probe VALUES ('drill-marker')")
        writer.commit()
        backup = tmp_path / "backup"
        create_backup(database, data, backup)
        before_dirs = _drill_dirs()
        live_hash = hashlib.sha256(database.path.read_bytes()).hexdigest()
        audit_head = AuditChainStore(database).status().head_hash
        result = run_restore_drill(backup, live_data_dir=data, now_ms=5_000)
        assert result.status == "completed"
        assert result.completed_at_ms == 5_000
        assert result.audit_event_count == 2
        assert result.artifact_count == 0
        assert len(result.database_sha256) == 64
        assert _drill_dirs() == before_dirs
        assert hashlib.sha256(database.path.read_bytes()).hexdigest() == live_hash
        assert AuditChainStore(database).status().head_hash == audit_head
    finally:
        writer.close()


def test_restore_drill_rejects_corrupt_backups(tmp_path: Path) -> None:
    database, data = _live(tmp_path)
    before = _drill_dirs()
    backup = tmp_path / "backup"
    create_backup(database, data, backup)
    (backup / "db" / "eis.sqlite3").write_bytes(b"broken")
    with pytest.raises(BackupError) as exc:
        run_restore_drill(backup, live_data_dir=data)
    assert exc.value.code == "artifact_hash_mismatch"

    manifest_backup = tmp_path / "manifest"
    create_backup(database, data, manifest_backup)
    payload = json.loads((manifest_backup / "manifest.json").read_text(encoding="utf-8"))
    payload["audit_head_hash"] = "a" * 64
    (manifest_backup / "manifest.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BackupError) as exc:
        run_restore_drill(manifest_backup, live_data_dir=data)
    assert exc.value.code == "audit_head_mismatch"

    missing_backup = tmp_path / "missing"
    create_backup(database, data, missing_backup)
    (missing_backup / "db" / "eis.sqlite3").unlink()
    with pytest.raises(BackupError) as exc:
        run_restore_drill(missing_backup, live_data_dir=data)
    assert exc.value.code == "artifact_missing"
    assert _drill_dirs() == before


def test_restore_drill_interrupted_and_cleanup_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database, data = _live(tmp_path)
    backup = tmp_path / "backup"
    create_backup(database, data, backup)
    before = _drill_dirs()
    import eis.core.backup as backup_module

    original_verify = backup_module.verify_backup
    calls = {"count": 0}

    def flaky(path: Path):
        calls["count"] += 1
        if calls["count"] >= 2:
            raise BackupError("artifact_hash_mismatch")
        return original_verify(path)

    monkeypatch.setattr(backup_module, "verify_backup", flaky)
    with pytest.raises(BackupError):
        run_restore_drill(backup, live_data_dir=data)
    assert _drill_dirs() == before

    monkeypatch.setattr(backup_module, "verify_backup", original_verify)
    monkeypatch.setattr(backup_module.shutil, "rmtree", lambda *args, **kwargs: None)
    with pytest.raises(BackupError) as exc:
        run_restore_drill(backup, live_data_dir=data)
    assert exc.value.code == "cleanup_failed"
    leftovers = _drill_dirs() - before
    for leftover in leftovers:
        import shutil as real_shutil

        real_shutil.rmtree(leftover, ignore_errors=True)


def test_restore_drill_cli_and_private_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    AuditChainStore(database).append(
        event_type="test_event",
        actor="test",
        subject_type="test",
        subject_id="sub",
        payload={"marker": MARKER},
    )
    backup = tmp_path / "backup"
    assert runner.invoke(app, ["backup", "create", str(backup)]).exit_code == 0
    report = tmp_path / "drill.json"
    done = runner.invoke(app, ["backup", "drill", str(backup), "--report", str(report)])
    assert done.exit_code == 0, done.output
    assert "drill status=completed" in done.output
    assert str(tmp_path) not in done.output
    assert MARKER not in done.output
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["drill"]["status"] == "completed"
    assert payload["version"] == "eis-drill-v1"
    assert str(tmp_path) not in report.read_text(encoding="utf-8")
    repeated = runner.invoke(app, ["backup", "drill", str(backup), "--report", str(report)])
    assert repeated.exit_code == 1
    assert "backup_error: destination_exists" in repeated.output
