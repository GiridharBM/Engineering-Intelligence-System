# SPDX-License-Identifier: Apache-2.0

"""Durable automation jobs, schedule evaluation, leases and bounded execution (M9)."""

from __future__ import annotations

import re
import sqlite3
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from eis.core.audit_chain import AuditIntegrityError
from eis.core.policy_service import PolicyService
from eis.policy import Action, PolicyContext, PolicyRequest, Principal, Resource
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

AUTOMATION_VERSION = "automation-v1"
AUTOMATION_TEMPLATES: dict[str, dict[str, object]] = {
    "nightly-scan": {
        "action": "scan",
        "schedule_kind": "interval",
        "schedule_expr": "1440",
        "max_attempts": 3,
    },
    "project-health": {
        "action": "report",
        "schedule_kind": "interval",
        "schedule_expr": "60",
        "max_attempts": 2,
    },
    "pre-release-readiness": {
        "action": "report",
        "schedule_kind": "cron",
        "schedule_expr": "0 3 * * 1",
        "max_attempts": 3,
    },
}
_EVENT_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
ACTIONS = ("scan", "verify", "report", "write")
APPROVAL_REQUIRED_ACTIONS = frozenset({"write"})
TERMINAL_STATUSES = frozenset({"completed", "dead_letter", "paused_for_approval"})
_EXECUTOR_STATUSES = TERMINAL_STATUSES | {"failed"}
DEFAULT_LEASE_MS = 60_000
BACKOFF_BASE_MS = 60_000
BACKOFF_MAX_MS = 3_600_000
MAX_CRON_MINUTES = 366 * 24 * 60
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_PROJECT_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_CRON_FIELD_RE = re.compile(r"^[0-9*/,-]{1,64}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class AutomationError(ValueError):
    """Content-free automation validation or state failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class AutomationJob:
    job_id: str
    name: str
    project_id: str
    action: str
    schedule_kind: str
    schedule_expr: str
    max_attempts: int
    created_at: int


@dataclass(frozen=True)
class AutomationRun:
    run_id: str
    job_id: str
    status: str
    attempt: int
    max_attempts: int
    lease_owner: str | None
    lease_until: int | None
    not_before: int
    reason_code: str | None
    evidence_hash: str | None
    created_at: int
    audit_seq: int


@dataclass(frozen=True)
class AutomationOutcome:
    status: str
    reason_code: str | None = None
    evidence_hash: str | None = None


def backoff_ms(attempt: int) -> int:
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise AutomationError("invalid_attempt")
    return int(min(BACKOFF_BASE_MS * (2 ** (attempt - 1)), BACKOFF_MAX_MS))


def _parse_field(expr: str, low: int, high: int) -> frozenset[int]:
    if not _CRON_FIELD_RE.fullmatch(expr):
        raise AutomationError("invalid_schedule")
    values: set[int] = set()
    for part in expr.split(","):
        if not part:
            raise AutomationError("invalid_schedule")
        step = 1
        if "/" in part:
            base, step_text = part.split("/", 1)
            if not step_text.isdigit() or int(step_text) < 1:
                raise AutomationError("invalid_schedule")
            step = int(step_text)
        else:
            base = part
        if base == "*":
            start, end = low, high
        elif "-" in base:
            pieces = base.split("-", 1)
            if not all(piece.isdigit() for piece in pieces):
                raise AutomationError("invalid_schedule")
            start, end = int(pieces[0]), int(pieces[1])
        elif base.isdigit():
            start = end = int(base)
        else:
            raise AutomationError("invalid_schedule")
        if not low <= start <= end <= high:
            raise AutomationError("invalid_schedule")
        values.update(range(start, end + 1, step))
    return frozenset(values)


def next_due_ms(schedule_kind: str, schedule_expr: str, after_ms: int) -> int:
    """Next UTC schedule slot strictly after `after_ms`; bounded cron evaluation."""
    if isinstance(after_ms, bool) or not isinstance(after_ms, int) or after_ms < 1:
        raise AutomationError("invalid_time")
    if schedule_kind == "interval":
        if not schedule_expr.isdigit() or not 1 <= int(schedule_expr) <= 1440:
            raise AutomationError("invalid_schedule")
        step = int(schedule_expr) * 60_000
        return (after_ms // step + 1) * step
    if schedule_kind != "cron":
        raise AutomationError("invalid_schedule")
    fields = schedule_expr.split()
    if len(fields) != 5:
        raise AutomationError("invalid_schedule")
    minutes = _parse_field(fields[0], 0, 59)
    hours = _parse_field(fields[1], 0, 23)
    days = _parse_field(fields[2], 1, 31)
    months = _parse_field(fields[3], 1, 12)
    weekdays = _parse_field(fields[4], 0, 6)
    base = ((after_ms // 60_000) + 1) * 60_000
    for offset in range(MAX_CRON_MINUTES):
        candidate = base + offset * 60_000
        ts = time.gmtime(candidate // 1000)
        if (
            ts.tm_min in minutes
            and ts.tm_hour in hours
            and ts.tm_mday in days
            and ts.tm_mon in months
            and (ts.tm_wday + 1) % 7 in weekdays
        ):
            return candidate
    raise AutomationError("schedule_unbounded")


class AutomationStore:
    """Append-only job ledger with idempotency keys, leases and audit binding."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        database.migrate()

    def _append(self, event_type: str, subject_id: str, payload: dict[str, object]) -> int:
        return (
            AuditChainStore(self._database)
            .append(
                event_type=event_type,
                actor="system",
                subject_type="automation",
                subject_id=subject_id,
                payload=payload,
            )
            .seq
        )

    def define_job(
        self,
        name: str,
        project_id: str,
        action: str,
        schedule_kind: str,
        schedule_expr: str,
        *,
        max_attempts: int = 3,
        now_ms: int | None = None,
    ) -> AutomationJob:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if not _NAME_RE.fullmatch(name) or not _PROJECT_RE.fullmatch(project_id):
            raise AutomationError("invalid_job")
        if action not in ACTIONS or schedule_kind not in {"interval", "cron"}:
            raise AutomationError("invalid_job")
        if (
            isinstance(max_attempts, bool)
            or not isinstance(max_attempts, int)
            or not 1 <= max_attempts <= 5
        ):
            raise AutomationError("invalid_job")
        next_due_ms(schedule_kind, schedule_expr, now)
        job_id = "job_" + uuid.uuid4().hex
        with self._database.session() as connection:
            if connection.execute(
                "SELECT 1 FROM automation_jobs WHERE name = ?", (name,)
            ).fetchone():
                raise AutomationError("job_exists")
        seq = self._append(
            "automation_job_defined",
            name,
            {
                "job_id": job_id,
                "project_id": project_id,
                "action": action,
                "schedule_kind": schedule_kind,
                "schedule_expr": schedule_expr,
                "max_attempts": max_attempts,
            },
        )
        state_id = "ajst_" + uuid.uuid4().hex
        with self._database.session(immediate=True) as connection:
            connection.execute(
                "INSERT INTO automation_jobs "
                "(job_id, name, project_id, action, schedule_kind, schedule_expr, "
                "max_attempts, created_at, audit_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    job_id,
                    name,
                    project_id,
                    action,
                    schedule_kind,
                    schedule_expr,
                    max_attempts,
                    now,
                    seq,
                ),
            )
            connection.execute(
                "INSERT INTO automation_job_state "
                "(state_id, job_id, state, created_at, audit_seq) VALUES (?, ?, 'enabled', ?, ?)",
                (state_id, job_id, now, seq),
            )
        return AutomationJob(
            job_id, name, project_id, action, schedule_kind, schedule_expr, max_attempts, now
        )

    def set_enabled(self, name: str, enabled: bool, *, now_ms: int | None = None) -> str:
        job = self.get_job(name)
        now = int(time.time() * 1000) if now_ms is None else now_ms
        state = "enabled" if enabled else "disabled"
        state_id = "ajst_" + uuid.uuid4().hex
        seq = self._append("automation_job_state", name, {"state_id": state_id, "state": state})
        with self._database.session(immediate=True) as connection:
            connection.execute(
                "INSERT INTO automation_job_state "
                "(state_id, job_id, state, created_at, audit_seq) VALUES (?, ?, ?, ?, ?)",
                (state_id, job.job_id, state, now, seq),
            )
        return state_id

    def get_job(self, name: str) -> AutomationJob:
        if not _NAME_RE.fullmatch(name):
            raise AutomationError("job_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM automation_jobs WHERE name = ?", (name,)
            ).fetchone()
        if row is None:
            raise AutomationError("job_not_found")
        return AutomationJob(
            str(row["job_id"]),
            str(row["name"]),
            str(row["project_id"]),
            str(row["action"]),
            str(row["schedule_kind"]),
            str(row["schedule_expr"]),
            int(row["max_attempts"]),
            int(row["created_at"]),
        )

    def is_enabled(self, job_id: str) -> bool:
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT state FROM automation_job_state WHERE job_id = ? "
                "ORDER BY created_at DESC, audit_seq DESC LIMIT 1",
                (job_id,),
            ).fetchone()
        return row is not None and str(row["state"]) == "enabled"

    def active_jobs(self) -> tuple[AutomationJob, ...]:
        with self._database.session() as connection:
            rows = connection.execute(
                """
                SELECT j.* FROM automation_jobs j
                JOIN automation_job_state s ON s.job_id = j.job_id
                WHERE s.state = 'enabled' AND s.audit_seq = (
                    SELECT MAX(audit_seq) FROM automation_job_state WHERE job_id = j.job_id
                )
                ORDER BY j.name
                """
            ).fetchall()
        return tuple(
            AutomationJob(
                str(r["job_id"]),
                str(r["name"]),
                str(r["project_id"]),
                str(r["action"]),
                str(r["schedule_kind"]),
                str(r["schedule_expr"]),
                int(r["max_attempts"]),
                int(r["created_at"]),
            )
            for r in rows
        )

    def get_job_by_id(self, job_id: str) -> AutomationJob:
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM automation_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        if row is None:
            raise AutomationError("job_not_found")
        return AutomationJob(
            str(row["job_id"]),
            str(row["name"]),
            str(row["project_id"]),
            str(row["action"]),
            str(row["schedule_kind"]),
            str(row["schedule_expr"]),
            int(row["max_attempts"]),
            int(row["created_at"]),
        )

    def last_schedule_slot(self, job_id: str, created_at: int) -> int:
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT idempotency_key FROM automation_run_keys "
                "WHERE job_id = ? AND idempotency_key LIKE 'sched:%' "
                "ORDER BY created_at DESC, audit_seq DESC LIMIT 1",
                (job_id,),
            ).fetchone()
        if row is None:
            return created_at - 60 * 60_000
        slot = str(row["idempotency_key"]).rsplit(":", 1)[-1]
        return int(slot) if slot.isdigit() else created_at - 1

    def create_run(
        self, job: AutomationJob, idempotency_key: str, *, now_ms: int | None = None
    ) -> AutomationRun:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if not 1 <= len(idempotency_key) <= 192:
            raise AutomationError("invalid_idempotency_key")
        with self._database.session(immediate=True) as connection:
            existing = connection.execute(
                "SELECT run_id FROM automation_run_keys WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                run = self.latest_run(str(existing["run_id"]))
                assert run is not None
                return run
        run_id = "ajr_" + uuid.uuid4().hex
        seq = self._append(
            "automation_run_created",
            job.name,
            {"run_id": run_id, "job_id": job.job_id, "idempotency_key": idempotency_key},
        )
        with self._database.session(immediate=True) as connection:
            connection.execute(
                "INSERT INTO automation_run_keys "
                "(idempotency_key, run_id, job_id, created_at, audit_seq) VALUES (?, ?, ?, ?, ?)",
                (idempotency_key, run_id, job.job_id, now, seq),
            )
            connection.execute(
                "INSERT INTO automation_runs "
                "(event_id, run_id, job_id, status, attempt, max_attempts, lease_owner, "
                "lease_until, not_before, reason_code, evidence_hash, created_at, audit_seq) "
                "VALUES (?, ?, ?, 'queued', 1, ?, NULL, NULL, ?, NULL, NULL, ?, ?)",
                ("ajx_" + uuid.uuid4().hex, run_id, job.job_id, job.max_attempts, now, now, seq),
            )
        run = self.latest_run(run_id)
        assert run is not None
        return run

    def latest_run(self, run_id: str) -> AutomationRun | None:
        if not re.fullmatch(r"ajr_[0-9a-f]{32}", run_id):
            raise AutomationError("run_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM automation_runs WHERE run_id = ? "
                "ORDER BY created_at DESC, audit_seq DESC LIMIT 1",
                (run_id,),
            ).fetchone()
        return None if row is None else self._run_from_row(row)

    @staticmethod
    def _run_from_row(row: sqlite3.Row) -> AutomationRun:
        return AutomationRun(
            run_id=str(row["run_id"]),
            job_id=str(row["job_id"]),
            status=str(row["status"]),
            attempt=int(row["attempt"]),
            max_attempts=int(row["max_attempts"]),
            lease_owner=None if row["lease_owner"] is None else str(row["lease_owner"]),
            lease_until=None if row["lease_until"] is None else int(row["lease_until"]),
            not_before=int(row["not_before"]),
            reason_code=None if row["reason_code"] is None else str(row["reason_code"]),
            evidence_hash=None if row["evidence_hash"] is None else str(row["evidence_hash"]),
            created_at=int(row["created_at"]),
            audit_seq=int(row["audit_seq"]),
        )

    def list_runs(self, *, name: str | None = None, limit: int = 50) -> tuple[AutomationRun, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AutomationError("invalid_limit")
        query = (
            "SELECT r.* FROM automation_runs r JOIN ("
            "SELECT run_id, MAX(audit_seq) AS seq FROM automation_runs GROUP BY run_id"
            ") m ON m.run_id = r.run_id AND m.seq = r.audit_seq"
        )
        params: tuple[object, ...] = ()
        if name is not None:
            if not _NAME_RE.fullmatch(name):
                raise AutomationError("invalid_job")
            query += " JOIN automation_jobs j ON j.job_id = r.job_id WHERE j.name = ?"
            params = (name,)
        query += " ORDER BY r.created_at DESC, r.audit_seq DESC LIMIT ?"
        with self._database.session() as connection:
            rows = connection.execute(query, params + (limit,)).fetchall()
        return tuple(self._run_from_row(row) for row in rows)

    def _transition(
        self,
        run: AutomationRun,
        status: str,
        *,
        attempt: int | None = None,
        lease_owner: str | None = None,
        lease_until: int | None = None,
        not_before: int | None = None,
        reason_code: str | None = None,
        evidence_hash: str | None = None,
        now_ms: int | None = None,
    ) -> AutomationRun:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if status in TERMINAL_STATUSES and run.status in TERMINAL_STATUSES:
            raise AutomationError("run_already_terminal")
        if evidence_hash is not None and not _HASH_RE.fullmatch(evidence_hash):
            raise AutomationError("invalid_evidence_hash")
        seq = self._append(
            "automation_run_transition",
            run.job_id,
            {"run_id": run.run_id, "status": status, "reason_code": reason_code},
        )
        event_id = "ajx_" + uuid.uuid4().hex
        with self._database.session(immediate=True) as connection:
            connection.execute(
                "INSERT INTO automation_runs "
                "(event_id, run_id, job_id, status, attempt, max_attempts, lease_owner, "
                "lease_until, not_before, reason_code, evidence_hash, created_at, audit_seq) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event_id,
                    run.run_id,
                    run.job_id,
                    status,
                    run.attempt if attempt is None else attempt,
                    run.max_attempts,
                    lease_owner,
                    lease_until,
                    run.not_before if not_before is None else not_before,
                    reason_code,
                    evidence_hash,
                    now,
                    seq,
                ),
            )
            if status in {"failed", "dead_letter", "paused_for_approval", "recovered"}:
                kind = "failed" if status == "failed" else status
                connection.execute(
                    "INSERT INTO automation_notifications "
                    "(notif_id, job_id, run_id, kind, created_at, audit_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    ("anot_" + uuid.uuid4().hex, run.job_id, run.run_id, kind, now, seq),
                )
        updated = self.latest_run(run.run_id)
        assert updated is not None
        return updated

    def recover_expired_leases(self, *, now_ms: int | None = None) -> tuple[str, ...]:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        recovered: list[str] = []
        for run in self.list_runs(limit=100):
            if run.status == "running" and run.lease_until is not None and run.lease_until < now:
                self._transition(
                    run,
                    "recovered",
                    lease_owner=None,
                    lease_until=None,
                    reason_code="lease_expired",
                    now_ms=now,
                )
                recovered.append(run.run_id)
        return tuple(recovered)

    def claim_run(
        self,
        run_id: str,
        worker_id: str,
        *,
        lease_ms: int = DEFAULT_LEASE_MS,
        now_ms: int | None = None,
    ) -> AutomationRun:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if not 1 <= len(worker_id) <= 64 or not 1000 <= lease_ms <= 3_600_000:
            raise AutomationError("invalid_lease")
        run = self.latest_run(run_id)
        if run is None:
            raise AutomationError("run_not_found")
        if run.status not in {"queued", "recovered"} or run.not_before > now:
            raise AutomationError("run_not_claimable")
        return self._transition(
            run,
            "running",
            lease_owner=worker_id,
            lease_until=now + lease_ms,
            now_ms=now,
        )

    def trigger_event(
        self, name: str, event_key: str, *, now_ms: int | None = None
    ) -> AutomationRun:
        """Create one idempotent queued run for an external event key."""
        now = int(time.time() * 1000) if now_ms is None else now_ms
        job = self.get_job(name)
        if not _EVENT_KEY_RE.fullmatch(event_key):
            raise AutomationError("invalid_event_key")
        return self.create_run(job, f"event:{job.job_id}:{event_key}", now_ms=now)

    def resume_paused(self, run_id: str, *, now_ms: int | None = None) -> AutomationRun:
        """Resume a non-write paused run under the existing least-capability executor."""
        now = int(time.time() * 1000) if now_ms is None else now_ms
        run = self.latest_run(run_id)
        if run is None or run.status != "paused_for_approval":
            raise AutomationError("run_not_paused")
        job = self.get_job_by_id(run.job_id)
        if job.action in APPROVAL_REQUIRED_ACTIONS:
            raise AutomationError("resume_requires_a3_approval")
        return self._transition(
            run,
            "queued",
            lease_owner=None,
            lease_until=None,
            reason_code="approved_resume",
            now_ms=now,
        )

    def claim_retry(
        self,
        run_id: str,
        worker_id: str,
        *,
        lease_ms: int = DEFAULT_LEASE_MS,
        now_ms: int | None = None,
    ) -> AutomationRun:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        run = self.latest_run(run_id)
        if run is None or run.status != "failed" or run.not_before > now:
            raise AutomationError("run_not_claimable")
        if run.attempt >= run.max_attempts:
            raise AutomationError("attempt_limit_reached")
        return self._transition(
            run,
            "running",
            attempt=run.attempt + 1,
            lease_owner=worker_id,
            lease_until=now + lease_ms,
            now_ms=now,
        )

    def finish_run(
        self,
        run: AutomationRun,
        outcome: AutomationOutcome,
        *,
        now_ms: int | None = None,
    ) -> AutomationRun:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if outcome.status not in _EXECUTOR_STATUSES:
            raise AutomationError("invalid_outcome")
        if outcome.status == "failed" and run.attempt < run.max_attempts:
            return self._transition(
                run,
                "failed",
                lease_owner=None,
                lease_until=None,
                not_before=now + backoff_ms(run.attempt),
                reason_code=outcome.reason_code,
                evidence_hash=outcome.evidence_hash,
                now_ms=now,
            )
        status = "dead_letter" if outcome.status == "failed" else outcome.status
        return self._transition(
            run,
            status,
            lease_owner=None,
            lease_until=None,
            reason_code=outcome.reason_code,
            evidence_hash=outcome.evidence_hash,
            now_ms=now,
        )

    def notifications(self, *, limit: int = 50) -> tuple[dict[str, object], ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AutomationError("invalid_limit")
        with self._database.session() as connection:
            rows = connection.execute(
                "SELECT notif_id, job_id, run_id, kind, created_at, audit_seq "
                "FROM automation_notifications ORDER BY audit_seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return tuple(dict(row) for row in rows)


ActionExecutor = Callable[[AutomationJob, AutomationRun], AutomationOutcome]


class AutomationWorker:
    """Lease-based worker with duplicate suppression, retries and approval pause."""

    def __init__(
        self,
        store: AutomationStore,
        *,
        worker_id: str = "worker-local",
        policy: PolicyService | None = None,
        executor: ActionExecutor | None = None,
        lease_ms: int = DEFAULT_LEASE_MS,
    ) -> None:
        self._store = store
        self._worker_id = worker_id
        self._policy = policy
        self._executor = executor
        self._lease_ms = lease_ms

    def _permitted(self, job: AutomationJob) -> bool:
        if self._policy is None:
            return False
        try:
            decision = self._policy.evaluate(
                PolicyRequest(
                    principal=Principal.parse("agent:eis.primary"),
                    action=Action("automation.run"),
                    resource=Resource("project", identifier=job.project_id),
                    context=PolicyContext(source="job"),
                )
            )
        except (ValueError, AuditIntegrityError):
            return False
        return decision.effect == "allow"

    def _execute(self, job: AutomationJob, run: AutomationRun, now_ms: int) -> AutomationRun:
        # Consequential actions always pause for explicit approval before side effects.
        if job.action in APPROVAL_REQUIRED_ACTIONS:
            return self._store.finish_run(
                run,
                AutomationOutcome("paused_for_approval", "approval_required"),
                now_ms=now_ms,
            )
        if self._executor is None:
            return self._store.finish_run(
                run,
                AutomationOutcome("failed", "executor_unavailable"),
                now_ms=now_ms,
            )
        try:
            outcome = self._executor(job, run)
        except Exception:  # noqa: BLE001 - fail closed with a content-free code
            outcome = AutomationOutcome("failed", "execution_error")
        if outcome.status not in _EXECUTOR_STATUSES:
            raise AutomationError("invalid_outcome")
        return self._store.finish_run(run, outcome, now_ms=now_ms)

    def run_once(self, *, now_ms: int | None = None) -> dict[str, int]:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        self._store.recover_expired_leases(now_ms=now)
        counts = {"scheduled": 0, "event_runs": 0, "retried": 0, "paused": 0, "dead_letter": 0}
        for run in self._store.list_runs(limit=100):
            if run.status == "queued" and run.not_before <= now and self._try_run(run, now, counts):
                counts["event_runs"] += 1
            elif (
                run.status == "failed"
                and run.not_before <= now
                and self._try_run(run, now, counts, retry=True)
            ):
                counts["retried"] += 1
        for job in self._store.active_jobs():
            if not self._permitted(job):
                continue
            last = self._store.last_schedule_slot(job.job_id, job.created_at)
            due = next_due_ms(job.schedule_kind, job.schedule_expr, last)
            if due > now:
                continue
            run = self._store.create_run(job, f"sched:{job.job_id}:{due}", now_ms=now)
            if run.status == "queued" and self._try_run(run, now, counts):
                counts["scheduled"] += 1
        return counts

    def _try_run(
        self, run: AutomationRun, now_ms: int, counts: dict[str, int], *, retry: bool = False
    ) -> bool:
        job = self._store.get_job_by_id(run.job_id)
        if not self._permitted(job):
            return False
        try:
            claimed = (
                self._store.claim_retry(
                    run.run_id, self._worker_id, lease_ms=self._lease_ms, now_ms=now_ms
                )
                if retry
                else self._store.claim_run(
                    run.run_id, self._worker_id, lease_ms=self._lease_ms, now_ms=now_ms
                )
            )
        except AutomationError:
            return False
        finished = self._execute(job, claimed, now_ms)
        counts["paused"] += int(finished.status == "paused_for_approval")
        counts["dead_letter"] += int(finished.status == "dead_letter")
        return True


__all__ = [
    "ACTIONS",
    "APPROVAL_REQUIRED_ACTIONS",
    "AUTOMATION_TEMPLATES",
    "AUTOMATION_VERSION",
    "AutomationError",
    "AutomationJob",
    "AutomationOutcome",
    "AutomationRun",
    "AutomationStore",
    "AutomationWorker",
    "backoff_ms",
    "next_due_ms",
]
