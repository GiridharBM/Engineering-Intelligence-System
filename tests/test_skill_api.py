# SPDX-License-Identifier: Apache-2.0

"""Bounded read-only M4 skill API: bearer auth, strict summaries, no side effects."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eis.api import create_app
from eis.config import load_settings
from eis.core.skill_evaluation import EvaluationDraft, EvaluationProfile
from eis.core.skill_packages import quarantine_and_validate
from eis.core.skill_runtime import SkillExecutionFinish, SkillExecutionStart
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase, default_database
from eis.storage.sessions import SessionTaskStore
from eis.storage.skills import SkillPackageStore

TOKEN = "T" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
SENTINEL = "SKILL-API-SENTINEL-DO-NOT-LEAK"
SECRET = "api-secret-value-do-not-log"
RAW_OUTPUT = "RAW-EXECUTION-OUTPUT-DO-NOT-RETURN"
PROFILE = EvaluationProfile(
    image_digest="sha256:" + "a" * 64,
    seccomp_profile_hash="sha256:" + "b" * 64,
)


def _routes(package_id: str = "pkg_" + "1" * 32) -> tuple[tuple[str, str], ...]:
    return (
        ("/api/v1/skills/builtins", ""),
        ("/api/v1/skills/packages", ""),
        ("/api/v1/skills/pointers", ""),
        ("/api/v1/skills/evaluations", f"?package_id={package_id}"),
        ("/api/v1/skills/invocations", ""),
        ("/api/v1/skills/executions", ""),
        (f"/api/v1/skills/packages/{package_id}", ""),
    )


def _package(tmp_path: Path, label: str, version: str) -> Path:
    skill_md = f"---\nname: demo-{label}\ndescription: {SENTINEL}\n---\n{SENTINEL}\n".encode()
    manifest = json.dumps(
        {
            "manifest_version": "eis-skill-manifest-v1",
            "name": f"demo-{label}",
            "version": version,
            "capabilities": ["project.read"],
            "entrypoint": None,
        }
    ).encode()
    path = tmp_path / f"{label}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", skill_md)
        archive.writestr("eis-manifest.json", manifest)
    return path


def _evaluation_draft(
    package_id: str, package_hash: str, *, result: str = "passed", image_digest: str | None = None
):
    return EvaluationDraft(
        package_id=package_id,
        package_hash=package_hash,
        skill_name="demo",
        version="1.0.0",
        entrypoint_sha256=hashlib.sha256(b"scripts/run.sh").hexdigest(),
        harness_version="skill-eval-harness-v1",
        validator_version="skill-validator-v1",
        image_digest=image_digest or PROFILE.image_digest,
        seccomp_profile_hash=PROFILE.seccomp_profile_hash,
        sandbox_profile_version="t2-skill-eval-v1",
        result=result,  # type: ignore[arg-type]
        reason_code=None if result == "passed" else "nonzero_exit",  # type: ignore[arg-type]
        exit_code=0 if result == "passed" else 1,
        timed_out=False,
        truncated=False,
        duration_ms=1,
        stdout_sha256=hashlib.sha256(b"").hexdigest(),
        stderr_sha256=hashlib.sha256(b"").hexdigest(),
        stdout_bytes=0,
        stderr_bytes=0,
    )


def _insert_invocation(
    database: SqliteDatabase,
    status: str = "completed",
    reason: str = "completed",
) -> str:
    invocation_id = (
        "siv_" + hashlib.sha256(f"{status}:{reason}:{database.path}".encode()).hexdigest()[:32]
    )
    task_id = "tsk_" + hashlib.sha256(invocation_id.encode()).hexdigest()[:32]
    session_id = "ses_" + hashlib.sha256(task_id.encode()).hexdigest()[:32]
    package_hash = "a" * 64
    capability_hash = hashlib.sha256(b'{"capabilities":[]}').hexdigest()
    input_hash = hashlib.sha256(SENTINEL.encode()).hexdigest()
    output_hash = hashlib.sha256(RAW_OUTPUT.encode()).hexdigest()
    base = (
        invocation_id,
        task_id,
        session_id,
        "builtin:security-audit",
        "security-audit",
        "1.0.0",
        package_hash,
        capability_hash,
    )
    with database.connect() as connection:
        connection.execute(
            """
            INSERT INTO skill_invocations
                (id, invocation_id, phase, task_id, session_id, skill_id, skill_name,
                 version, package_hash, effective_capability_hash, status, reason_code,
                 started_at, ended_at, input_sha256, input_bytes, output_sha256, output_bytes)
            VALUES (?, ?, 'started', ?, ?, ?, ?, ?, ?, ?, 'running', NULL, 1000, NULL, ?, 5,
                    NULL, 0)
            """,
            (invocation_id, *base, input_hash),
        )
        ended = 1001 if status != "running" else None
        reason_code = reason if status != "running" else None
        output_value = output_hash if status == "completed" else None
        output_bytes = len(RAW_OUTPUT) if status == "completed" else 0
        if status != "running":
            connection.execute(
                """
                INSERT INTO skill_invocations
                    (id, invocation_id, phase, task_id, session_id, skill_id, skill_name,
                     version, package_hash, effective_capability_hash, status, reason_code,
                     started_at, ended_at, input_sha256, input_bytes, output_sha256, output_bytes)
                VALUES (?, ?, 'terminated', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1000, ?, ?, 5, ?, ?)
                """,
                (
                    "siv_" + hashlib.sha256((invocation_id + "term").encode()).hexdigest()[:32],
                    *base,
                    status,
                    reason_code,
                    ended,
                    input_hash,
                    output_value,
                    output_bytes,
                ),
            )
    return invocation_id


def _insert_execution(store: SkillPackageStore, status: str, reason: str) -> str:
    invocation_id = "run_" + hashlib.sha256(f"{status}:{reason}".encode()).hexdigest()[:32]
    hashes = hashlib.sha256(b"").hexdigest()
    start = SkillExecutionStart(
        invocation_id=invocation_id,
        skill_name="demo",
        version="1.0.0",
        package_id="pkg_" + "1" * 32,
        package_hash="a" * 64,
        evaluation_id="evl_" + "1" * 32,
        approval_id="apr_" + "1" * 32,
        principal="agent:operator",
        project_id=None,
        effective_capability_hash=hashes,
        policy_decision_id="pol_" + "1" * 20,
        policy_version="skill-api-v1",
        policy_hash="c" * 64,
        harness_version="skill-eval-harness-v1",
        validator_version="skill-validator-v1",
        image_digest=PROFILE.image_digest,
        seccomp_profile_hash=PROFILE.seccomp_profile_hash,
        sandbox_profile_version="t2-skill-eval-v1",
        entrypoint_sha256=hashlib.sha256(b"scripts/run.sh").hexdigest(),
        started_at_ms=2000,
    )
    store.record_skill_execution_start(start, actor="test")
    if status == "running":
        return invocation_id
    if status == "execution_unverified":
        finish = SkillExecutionFinish(
            status="execution_unverified",
            reason_code=reason,
            ended_at_ms=2001,
            duration_ms=1,
        )
    else:
        out = hashlib.sha256(RAW_OUTPUT.encode()).hexdigest()
        finish = SkillExecutionFinish(
            status="failed",  # type: ignore[arg-type]
            reason_code=reason,
            ended_at_ms=2001,
            duration_ms=1,
            exit_code=1,
            stdout_sha256=out,
            stderr_sha256=hashes,
            stdout_bytes=len(RAW_OUTPUT),
            stderr_bytes=0,
        )
    store.record_skill_execution_terminal(invocation_id, finish, actor="test")
    return invocation_id


def _setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, packages: int = 3
) -> tuple[TestClient, SqliteDatabase, SkillPackageStore, SessionTaskStore, Path]:
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("OPENAI_API_KEY", SECRET)
    settings = load_settings(require_provider=False)
    database = default_database(settings)
    store = SkillPackageStore(database)
    sessions = SessionTaskStore(database)
    quarantine = tmp_path / "quarantine"
    ids: list[str] = []
    for index in range(packages):
        package, _report = quarantine_and_validate(
            _package(tmp_path, f"pkg{index}", f"1.0.{index}"),
            quarantine,
            store,
            actor="test",
        )
        ids.append(package.package_id)
        store.record_evaluation(
            _evaluation_draft(
                package.package_id,
                package.package_hash,
                result="failed" if index == 1 else "passed",
            ),
            actor="test",
        )
        if index == 0:
            store.record_evaluation(
                _evaluation_draft(
                    package.package_id,
                    package.package_hash,
                    image_digest="sha256:" + "d" * 64,
                ),
                actor="test",
            )
    store.set_active_pointer(
        skill_name="demo-pkg0",
        package_id=ids[0],
        package_hash=store.get_package(ids[0]).package_hash,
        version="1.0.0",
        actor="test",
    )
    _insert_invocation(database, status="interrupted", reason="interrupted")
    _insert_invocation(database, status="running", reason="running")
    _insert_execution(store, "failed", "nonzero_exit")
    _insert_execution(store, "execution_unverified", "execution_unverified")
    client = TestClient(create_app(token_provider=lambda: TOKEN), base_url="http://127.0.0.1")
    return client, database, store, sessions, quarantine


def _safe_assert(text: str, tmp_path: Path, quarantine: Path) -> None:
    for marker in (
        SENTINEL,
        SECRET,
        RAW_OUTPUT,
        "SKILL.md",
        "eis-manifest.json",
        str(tmp_path),
        str(quarantine),
        "payload_json",
        "prev_hash",
    ):
        assert marker not in text


def test_skill_routes_require_bearer_and_have_strict_get_only_contract() -> None:
    app = create_app(token_provider=lambda: TOKEN)
    schema = app.openapi()
    openapi_paths = {
        "/api/v1/skills/builtins",
        "/api/v1/skills/packages",
        "/api/v1/skills/packages/{package_id}",
        "/api/v1/skills/pointers",
        "/api/v1/skills/evaluations",
        "/api/v1/skills/invocations",
        "/api/v1/skills/executions",
    }
    for path in openapi_paths:
        assert path in schema["paths"]
        assert set(schema["paths"][path]) == {"get"}, path
    assert schema["components"]["schemas"]["SkillPackageDetail"]["additionalProperties"] is False
    client = TestClient(app, base_url="http://127.0.0.1")
    for path, query in _routes():
        denied = client.get(path + query)
        assert denied.status_code == 401, path
        wrong = client.get(path + query, headers={"Authorization": "Bearer wrong-token"})
        assert wrong.status_code == 401, path
        assert wrong.json()["detail"] == "authentication_required"


def test_skill_summary_routes_return_only_safe_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, _sessions, quarantine = _setup(tmp_path, monkeypatch)
    package_id = store.list_packages(limit=1)[0].package_id
    paths = (
        "/api/v1/skills/builtins",
        "/api/v1/skills/packages?limit=2",
        f"/api/v1/skills/packages/{package_id}",
        "/api/v1/skills/pointers",
        f"/api/v1/skills/evaluations?package_id={package_id}&limit=2",
        "/api/v1/skills/invocations?limit=2",
        "/api/v1/skills/executions?limit=2",
    )
    for path in paths:
        response = client.get(path, headers=AUTH)
        assert response.status_code == 200, (path, response.text)
        _safe_assert(response.text, tmp_path, quarantine)
        assert "root_path" not in response.text
        assert "quarantine_relpath" not in response.text
        assert "instructions" not in response.text
        assert "text" not in response.json() if isinstance(response.json(), dict) else True

    detail = client.get(f"/api/v1/skills/packages/{package_id}", headers=AUTH).json()
    assert detail["package_id"] == package_id
    assert detail["capability_count"] == 1
    assert [stage["stage"] for stage in detail["stages"]]
    assert "capabilities" not in detail

    evaluations = client.get(
        f"/api/v1/skills/evaluations?package_id={package_id}", headers=AUTH
    ).json()["items"]
    assert evaluations[0]["result"] in {"passed", "failed"}
    assert evaluations[0]["reason_code"] in {None, "nonzero_exit"}

    invocations = client.get("/api/v1/skills/invocations", headers=AUTH).json()["items"]
    assert any(item["status"] == "interrupted" for item in invocations)
    assert all(item["reason_code"] in {None, "interrupted"} for item in invocations)

    executions = client.get("/api/v1/skills/executions", headers=AUTH).json()["items"]
    statuses = {item["status"] for item in executions}
    assert {"failed", "execution_unverified"} <= statuses
    assert all(item["stdout_bytes"] in {0, len(RAW_OUTPUT)} for item in executions)
    assert AuditChainStore(database).status().ok


def test_skill_ids_queries_and_cursor_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, _sessions, quarantine = _setup(tmp_path, monkeypatch)
    package_id = next(
        item.package_id for item in store.list_packages(limit=10) if item.name == "demo-pkg0"
    )

    missing = client.get("/api/v1/skills/packages/pkg_" + "0" * 32, headers=AUTH)
    assert missing.status_code == 404
    malformed = client.get("/api/v1/skills/packages/pkg_not-valid", headers=AUTH)
    assert malformed.status_code == 422
    assert client.get("/api/v1/skills/evaluations", headers=AUTH).status_code == 422
    assert (
        client.get("/api/v1/skills/evaluations?package_id=../outside", headers=AUTH).status_code
        == 422
    )
    assert (
        client.get("/api/v1/skills/invocations?task_id=../outside", headers=AUTH).status_code == 422
    )

    for query in ("limit=0", "limit=101", "limit=abc", "foo=1", "limit=1&limit=2"):
        response = client.get(f"/api/v1/skills/packages?{query}", headers=AUTH)
        assert response.status_code == 422, query

    first = client.get("/api/v1/skills/packages?limit=2", headers=AUTH)
    page = first.json()
    cursor = page["next_cursor"]
    assert cursor and len(page["items"]) == 2
    second = client.get(f"/api/v1/skills/packages?limit=2&cursor={cursor}", headers=AUTH)
    assert second.status_code == 200
    assert not second.json()["next_cursor"]

    tampered = cursor[:-2] + ("aa" if not cursor.endswith("aa") else "bb")
    forged = client.get(f"/api/v1/skills/packages?cursor={tampered}", headers=AUTH)
    assert forged.status_code == 422 and forged.json()["detail"] == "invalid_cursor"
    malformed_cursor = client.get("/api/v1/skills/packages?cursor=not-a-cursor", headers=AUTH)
    assert malformed_cursor.status_code == 422
    cross_kind = client.get(f"/api/v1/skills/executions?cursor={cursor}", headers=AUTH)
    assert cross_kind.status_code == 422 and cross_kind.json()["detail"] == "invalid_cursor"

    other_package = None
    for candidate in store.list_packages(limit=10):
        if candidate.package_id != package_id:
            other_package = candidate.package_id
            break
    assert other_package is not None
    eval_cursor = client.get(
        f"/api/v1/skills/evaluations?package_id={package_id}&limit=1", headers=AUTH
    ).json()["next_cursor"]
    assert eval_cursor
    cross_scope = client.get(
        f"/api/v1/skills/evaluations?package_id={other_package}&cursor={eval_cursor}", headers=AUTH
    )
    assert cross_scope.status_code == 422 and cross_scope.json()["detail"] == "invalid_cursor"

    _package(tmp_path, "new-package", "9.0.0")
    quarantine_and_validate(tmp_path / "new-package.zip", quarantine, store, actor="test")
    stale = client.get(f"/api/v1/skills/packages?cursor={cursor}", headers=AUTH)
    assert stale.status_code == 409 and stale.json()["detail"] == "stale_cursor"
    assert not _safe_assert(stale.text, tmp_path, quarantine)


def test_skill_gets_are_read_only_and_call_no_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, database, store, _sessions, quarantine = _setup(tmp_path, monkeypatch)

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("read-only API invoked runtime work")

    monkeypatch.setattr("eis.core.skill_runtime.invoke_executable_skill", forbidden)
    monkeypatch.setattr("eis.core.skill_evaluation.evaluate_skill", forbidden)
    monkeypatch.setattr("eis.core.model_gateway.ModelGateway.complete", forbidden)

    def snapshot() -> tuple[object, ...]:
        tables = [
            str(row[0])
            for row in database.connect().execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        ]
        with database.connect() as connection:
            rows = tuple(
                (table, connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])
                for table in sorted(tables)
            )
        return rows, AuditChainStore(database).status().head_hash

    package_id = store.list_packages(limit=1)[0].package_id
    before = snapshot()
    files_before = {
        path.relative_to(quarantine).as_posix(): path.read_bytes()
        for path in quarantine.rglob("*")
        if path.is_file()
    }
    for path, query in _routes(package_id):
        response = client.get(path + query, headers=AUTH)
        assert response.status_code == 200, (path, response.text)
    assert snapshot() == before
    assert {
        path.relative_to(quarantine).as_posix(): path.read_bytes()
        for path in quarantine.rglob("*")
        if path.is_file()
    } == files_before
    assert database.path.exists()


def test_skill_logs_never_include_sensitive_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _database, store, _sessions, _quarantine = _setup(tmp_path, monkeypatch)
    package_id = store.list_packages(limit=1)[0].package_id
    for path, query in _routes(package_id):
        response = client.get(path + query, headers=AUTH)
        assert response.status_code == 200
        assert SENTINEL not in response.text
        assert SECRET not in response.text
        assert RAW_OUTPUT not in response.text
        assert "Bearer" not in response.text
    assert SECRET not in (tmp_path / "data" / "db" / "eis.sqlite3").read_bytes().decode(
        "utf-8", errors="ignore"
    )
