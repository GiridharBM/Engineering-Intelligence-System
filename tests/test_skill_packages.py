# SPDX-License-Identifier: Apache-2.0

"""M4 skill packages: inert validation, quarantine containment, malicious corpus."""

from __future__ import annotations

import hashlib
import json
import stat
import warnings
import zipfile
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from typer.testing import CliRunner

from eis.cli import app
from eis.config import load_settings
from eis.core.audit_chain import AuditIntegrityError
from eis.core.skill_packages import (
    SkillPackageError,
    parse_skill_md,
    quarantine_and_validate,
)
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.skills import SkillPackageStore

SENTINEL = "sentinel-secret-value"
runner = CliRunner()


def _skill_md(name: str = "demo-skill", extra: str = "") -> bytes:
    return (
        f"---\nname: {name}\ndescription: Demonstrates a skill\nlicense: MIT\n{extra}---\n"
        f"# Demo\n{SENTINEL} body instructions\n"
    ).encode()


def _manifest(**overrides: object) -> bytes:
    payload: dict[str, object] = {
        "manifest_version": "eis-skill-manifest-v1",
        "name": "demo-skill",
        "version": "1.0.0",
        "capabilities": ["project.read"],
        "entrypoint": None,
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


def _write_zip(
    path: Path,
    entries: list[tuple[str, bytes]] | None = None,
    infos: list[zipfile.ZipInfo] | None = None,
) -> Path:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries or []:
                archive.writestr(name, content)
            for info in infos or []:
                archive.writestr(info, b"target")
    return path


def _valid_entries() -> list[tuple[str, bytes]]:
    return [("SKILL.md", _skill_md()), ("eis-manifest.json", _manifest()), ("README.md", b"docs")]


def _fixture(tmp_path: Path) -> tuple[SqliteDatabase, SkillPackageStore, Path]:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    return database, SkillPackageStore(database), tmp_path / "quarantine"


def _stage_codes(record: object) -> dict[str, str | None]:
    return {stage.stage: stage.code for stage in record.stages}  # type: ignore[attr-defined]


def test_valid_package_loads_declarative_and_never_executes(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    package = _write_zip(
        tmp_path / "skill.zip",
        _valid_entries() + [("scripts/run.sh", b"touch PWNED\n")],
    )
    marker = tmp_path / "PWNED"

    record, report = quarantine_and_validate(package, quarantine, store, actor="test")

    assert report.trust_class == "quarantined-declarative"
    assert record.trust_class == "quarantined-declarative"
    assert record.status == "quarantined"
    assert record.name == "demo-skill"
    assert all(stage.status == "pass" for stage in report.stages)
    assert not marker.exists()
    extracted = quarantine / record.quarantine_relpath / "files" / "scripts" / "run.sh"
    assert extracted.read_bytes() == b"touch PWNED\n"
    assert SENTINEL not in repr(report)


def test_executable_entrypoint_is_quarantined_executable(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    package = _write_zip(
        tmp_path / "skill.zip",
        [
            ("SKILL.md", _skill_md()),
            ("eis-manifest.json", _manifest(entrypoint="scripts/run.py")),
            ("scripts/run.py", b"print('hi')\n"),
        ],
    )
    record, report = quarantine_and_validate(package, quarantine, store, actor="test")
    assert report.trust_class == "quarantined-executable"
    assert report.entrypoint_present is True
    assert record.status == "quarantined"


def test_malicious_archive_corpus(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    valid = _valid_entries()

    def special_info(name: str, mode: int) -> zipfile.ZipInfo:
        info = zipfile.ZipInfo(name)
        info.create_system = 3
        info.external_attr = mode << 16
        return info

    cases: list[tuple[str, Path, str]] = []

    def add_case(label: str, entries: list[tuple[str, bytes]], code: str, infos=None) -> None:
        path = _write_zip(tmp_path / f"{label}.zip", entries, infos)
        cases.append((label, path, code))

    add_case("traversal", valid + [("../evil.txt", b"x")], "unsafe_archive_entry")
    add_case("absolute", valid + [("/abs.txt", b"x")], "unsafe_archive_entry")
    add_case("drive", valid + [("C:\\evil.txt", b"x")], "unsafe_archive_entry")
    add_case("unc", valid + [("\\\\share\\evil.txt", b"x")], "unsafe_archive_entry")
    backslash_path = _write_zip(tmp_path / "backslash.zip", valid + [("a/b.txt", b"x")])
    patched = backslash_path.read_bytes().replace(b"a/b.txt", b"a\\b.txt")
    backslash_path.write_bytes(patched)
    cases.append(("backslash", backslash_path, "unsafe_archive_entry"))
    add_case("duplicate", valid + [("README.md", b"again")], "duplicate_entry")
    add_case("casecollision", valid + [("readme.md", b"x")], "case_collision")
    add_case(
        "symlink",
        valid,
        "symlink_entry",
        infos=[special_info("link", stat.S_IFLNK | 0o777)],
    )
    add_case(
        "fifo",
        valid,
        "special_file_entry",
        infos=[special_info("pipe", stat.S_IFIFO | 0o644)],
    )
    add_case("oversized", valid + [("big.bin", b"\0" * (9 * 1024 * 1024))], "entry_too_large")
    add_case("bomb", valid + [("zeros.bin", b"\0" * (2 * 1024 * 1024))], "decompression_bomb")
    add_case("many", [(f"f{i}.txt", b"x") for i in range(201)], "too_many_entries")
    corrupt = tmp_path / "corrupt.zip"
    corrupt.write_bytes(b"not a zip at all")
    cases.append(("corrupt", corrupt, "invalid_archive"))

    for label, path, expected_code in cases:
        record, report = quarantine_and_validate(path, quarantine, store, actor="test")
        assert report.trust_class == "quarantined-invalid", label
        assert _stage_codes(report)["V1-archive"] == expected_code, label
        assert record.status == "quarantined"
    assert not (tmp_path / "evil.txt").exists()
    assert not Path("/abs.txt").exists()


def test_skill_md_parser_subset_and_rejections() -> None:
    name, error = parse_skill_md(_skill_md())
    assert (name, error) == ("demo-skill", None)

    cases = [
        (b"\xff\xfe invalid utf8", "invalid_encoding"),
        (b"name: demo\n", "invalid_frontmatter"),
        (b"---\nname: demo-skill\nname: other\ndescription: x\n---\nbody", "duplicate_field"),
        (b"---\nname: demo-skill\ndescription: x\nbogus: y\n---\n", "unknown_field"),
        (
            b"---\nname: demo-skill\ndescription: x\nallowed-tools: project.write\n---\n",
            "security_field_rejected",
        ),
        (b"---\nname: Demo_Skill\ndescription: x\n---\n", "invalid_frontmatter"),
        (b"---\nname: demo-skill\n---\nbody", "invalid_frontmatter"),
        (b"---\nname: demo-skill\ndescription: |\n  folded\n---\n", "invalid_frontmatter"),
    ]
    for content, expected in cases:
        parsed_name, parsed_error = parse_skill_md(content)
        assert parsed_name is None
        assert parsed_error == expected, content[:40]

    oversized = b"---\nname: demo-skill\ndescription: x\n---\n" + b"x" * 70_000
    assert parse_skill_md(oversized)[1] == "skill_md_too_large"


def test_capability_and_consistency_rejections(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    cases: list[tuple[str, list[tuple[str, bytes]], str, str]] = [
        (
            "write",
            [
                ("SKILL.md", _skill_md()),
                ("eis-manifest.json", _manifest(capabilities=["project.write"])),
            ],
            "V4-capabilities",
            "reserved_capability",
        ),
        (
            "install",
            [
                ("SKILL.md", _skill_md()),
                ("eis-manifest.json", _manifest(capabilities=["skill.install"])),
            ],
            "V4-capabilities",
            "reserved_capability",
        ),
        (
            "wildcard",
            [
                ("SKILL.md", _skill_md()),
                ("eis-manifest.json", _manifest(capabilities=["project.*"])),
            ],
            "V4-capabilities",
            "wildcard_capability",
        ),
        (
            "unknown",
            [("SKILL.md", _skill_md()), ("eis-manifest.json", _manifest(capabilities=["foo.bar"]))],
            "V4-capabilities",
            "unsupported_capability",
        ),
        (
            "egress",
            [
                ("SKILL.md", _skill_md()),
                ("eis-manifest.json", _manifest(capabilities=["net.egress"])),
            ],
            "V4-capabilities",
            "reserved_capability",
        ),
        (
            "dupcap",
            [
                ("SKILL.md", _skill_md()),
                ("eis-manifest.json", _manifest(capabilities=["project.read", "project.read"])),
            ],
            "V3-manifest",
            "duplicate_capability",
        ),
        (
            "namemismatch",
            [("SKILL.md", _skill_md()), ("eis-manifest.json", _manifest(name="other-skill"))],
            "V5-consistency",
            "name_mismatch",
        ),
        (
            "missingentry",
            [
                ("SKILL.md", _skill_md()),
                ("eis-manifest.json", _manifest(entrypoint="scripts/missing.py")),
            ],
            "V5-consistency",
            "missing_entrypoint",
        ),
    ]
    for label, entries, stage_name, code in cases:
        package = _write_zip(tmp_path / f"{label}.zip", entries)
        _record, report = quarantine_and_validate(package, quarantine, store, actor="test")
        assert report.trust_class == "quarantined-invalid", label
        assert _stage_codes(report)[stage_name] == code, (label, _stage_codes(report))


def test_idempotent_revalidation_and_restart(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    package = _write_zip(tmp_path / "skill.zip", _valid_entries())
    first, _ = quarantine_and_validate(package, quarantine, store, actor="test")
    second, _ = quarantine_and_validate(package, quarantine, store, actor="test")
    assert second.package_id == first.package_id
    assert len(store.list_packages()) == 1
    dests = [p for p in quarantine.iterdir() if p.is_dir()]
    assert len(dests) == 1

    reopened = SkillPackageStore(database)
    assert reopened.get_package(first.package_id).package_hash == first.package_hash
    assert reopened.list_packages()[0].quarantine_relpath == first.quarantine_relpath


def test_audit_atomicity_and_broken_chain(tmp_path: Path) -> None:
    database, store, quarantine = _fixture(tmp_path)
    package = _write_zip(tmp_path / "skill.zip", _valid_entries())

    def failing_append(*args: object, **kwargs: object) -> object:
        raise AuditIntegrityError("audit unavailable")

    original = store._chain.append_in  # type: ignore[attr-defined]
    store._chain.append_in = failing_append  # type: ignore[method-assign]
    try:
        with pytest.raises(AuditIntegrityError):
            quarantine_and_validate(package, quarantine, store, actor="test")
    finally:
        store._chain.append_in = original  # type: ignore[method-assign]
    assert store.list_packages() == ()
    assert list(quarantine.iterdir()) == []

    quarantine_and_validate(package, quarantine, store, actor="test")
    assert len(store.list_packages()) == 1
    other_package = _write_zip(tmp_path / "other.zip", _valid_entries() + [("EXTRA.md", b"extra")])
    with database.connect() as connection:
        connection.execute("DROP TRIGGER IF EXISTS audit_no_update")
        connection.execute("UPDATE audit_events SET actor = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditIntegrityError):
        quarantine_and_validate(other_package, quarantine, store, actor="test")
    assert len(store.list_packages()) == 1


def test_quarantine_symlink_swap_fails_closed(tmp_path: Path) -> None:
    _database, store, quarantine = _fixture(tmp_path)
    package = _write_zip(tmp_path / "skill.zip", _valid_entries())
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        import os

        os.symlink(outside, quarantine, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable")
    with pytest.raises(SkillPackageError) as excinfo:
        quarantine_and_validate(package, quarantine, store, actor="test")
    assert excinfo.value.code == "quarantine_unavailable"
    assert list(outside.iterdir()) == []


def test_migration_upgrade_from_0018(tmp_path: Path) -> None:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    config = Config()
    config.set_main_option(
        "script_location",
        str(Path(__file__).resolve().parents[1] / "src" / "eis" / "storage" / "migrations"),
    )
    engine = create_engine(f"sqlite+pysqlite:///{database.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "0018_obsidian_projections")
    finally:
        engine.dispose()
    root = tmp_path / "legacy"
    root.mkdir()
    with database.connect() as connection:
        connection.execute(
            """
            INSERT INTO project_roots (project_id, root_path, root_identity, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("demo", str(root), "a" * 64, 1, 1),
        )
    engine = create_engine(f"sqlite+pysqlite:///{database.path.as_posix()}")
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
    with database.connect() as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            "0029_specialist_review_records"
        )
        assert connection.execute("SELECT COUNT(*) FROM skill_packages").fetchone()[0] == 0


def test_cli_validate_status_privacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    package = _write_zip(tmp_path / "skill.zip", _valid_entries())

    validated = runner.invoke(app, ["skill", "validate", str(package)])
    assert validated.exit_code == 0, validated.output
    assert "trust=quarantined-declarative" in validated.output
    assert SENTINEL not in validated.output
    assert str(package) not in validated.output
    assert str(tmp_path) not in validated.output
    package_id = next(
        part.split("=", 1)[1] for part in validated.output.split() if part.startswith("package_id=")
    )

    status = runner.invoke(app, ["skill", "status", package_id])
    assert status.exit_code == 0
    assert "stage=V1-archive status=pass" in status.output
    assert SENTINEL not in status.output

    listed = runner.invoke(app, ["skill", "quarantine"])
    assert listed.exit_code == 0
    assert package_id in listed.output

    settings = load_settings(require_provider=False)
    with default_database(settings).connect() as connection:
        payloads = "\n".join(
            str(row[0])
            for row in connection.execute("SELECT payload_json FROM audit_events ORDER BY seq")
        )
    assert SENTINEL not in payloads
    assert hashlib.sha256(package.read_bytes()).hexdigest() in payloads
