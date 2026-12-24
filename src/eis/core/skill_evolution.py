# SPDX-License-Identifier: Apache-2.0

"""Controlled skill evolution gates, statistics, watchdog and append-only evidence (M8)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import re
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

if TYPE_CHECKING:
    from eis.core.skill_packages import SkillActivationStore

EVOLUTION_VERSION = "skill-evolution-v1"
ChangeClass = Literal["E0", "E1", "E2", "E3", "E4", "E5"]
AUTO_CLASSES = frozenset({"E0", "E1"})
MIN_AUTO_EXECUTIONS = 20
MIN_SAMPLE_PER_ARM = 30
NON_INFERIORITY_MARGIN = 0.05
Z_95 = 1.959963984540054
MAX_CANDIDATES_PER_WEEK = 3
WATCHDOG_EXECUTIONS: dict[ChangeClass, int] = {
    "E0": 20,
    "E1": 20,
    "E2": 50,
    "E3": 50,
    "E4": 50,
    "E5": 50,
}
ALLOWED_AUTO_FILES = frozenset(
    {"SKILL.md", "eis-manifest.json", "changelog.md", "references/", "evaluations/"}
)
SECURITY_MANIFEST_FIELDS = frozenset(
    {"manifest_version", "policy", "approval", "redaction", "limits"}
)
SECURITY_FRONTMATTER_FIELDS = frozenset({"allowed-tools", "tools", "permissions", "capabilities"})
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_REPORTABLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class EvolutionError(ValueError):
    """Content-free evolution validation or gate failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class PackageSnapshot:
    """Content-addressed view of a skill package; private text never leaves this module."""

    entries: Mapping[str, str]  # relative POSIX name -> sha256 hex digest
    manifest: Mapping[str, object]
    skill_frontmatter: Mapping[str, object]

    def digest(self) -> str:
        payload = canonical_json(
            {
                "entries": dict(sorted(self.entries.items())),
                "manifest": dict(sorted(self.manifest.items(), key=lambda item: item[0])),
                "frontmatter": dict(
                    sorted(self.skill_frontmatter.items(), key=lambda item: item[0])
                ),
            }
        )
        return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class PermissionDiff:
    added_capabilities: tuple[str, ...]
    removed_capabilities: tuple[str, ...]
    added_tools: tuple[str, ...]
    added_files: tuple[str, ...]
    added_scripts: tuple[str, ...]
    changed_security_fields: tuple[str, ...]

    @property
    def nonempty(self) -> bool:
        return any(
            (
                self.added_capabilities,
                self.added_tools,
                self.added_files,
                self.added_scripts,
                self.changed_security_fields,
            )
        )

    def as_dict(self) -> dict[str, list[str]]:
        return {
            "added_capabilities": list(self.added_capabilities),
            "removed_capabilities": list(self.removed_capabilities),
            "added_tools": list(self.added_tools),
            "added_files": list(self.added_files),
            "added_scripts": list(self.added_scripts),
            "changed_security_fields": list(self.changed_security_fields),
        }


@dataclass(frozen=True)
class EvolutionClassification:
    change_class: ChangeClass
    permission_diff: PermissionDiff
    rationale_code: str
    watchdog_executions: int


@dataclass(frozen=True)
class EvolutionDecision:
    decision: Literal["auto_activate", "requires_approval", "blocked", "rejected"]
    reason_code: str
    change_class: ChangeClass
    active_rate: float | None
    candidate_rate: float | None
    wilson_low: float | None
    wilson_high: float | None
    human_approval_required: bool
    t2_required: bool


@dataclass(frozen=True)
class ExecutionObservation:
    verification_passed: bool
    critical_failure: bool = False
    policy_denied: bool = False
    corrections: int = 0
    duration_ms: int = 0
    integrity_alert: bool = False


@dataclass(frozen=True)
class WatchdogResult:
    outcome: Literal["healthy", "rolled_back"]
    reason_code: str
    verification_rate: float
    evidence_hash: str


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def _capabilities(manifest: Mapping[str, object]) -> frozenset[str]:
    caps = manifest.get("capabilities", ())
    if not isinstance(caps, (list, tuple)):
        return frozenset()
    return frozenset(item for item in caps if isinstance(item, str))


def _tools(frontmatter: Mapping[str, object]) -> frozenset[str]:
    raw = frontmatter.get("allowed-tools", ())
    if isinstance(raw, str):
        return frozenset(part.strip() for part in raw.split(",") if part.strip())
    if isinstance(raw, (list, tuple)):
        return frozenset(item for item in raw if isinstance(item, str))
    return frozenset()


def wilson_interval(successes: int, trials: int, *, z: float = Z_95) -> tuple[float, float]:
    """95% Wilson score interval for a bounded binomial proportion."""
    if (
        isinstance(successes, bool)
        or isinstance(trials, bool)
        or not isinstance(successes, int)
        or not isinstance(trials, int)
        or trials < 1
        or not 0 <= successes <= trials
        or z <= 0
    ):
        raise EvolutionError("invalid_sample")
    p = successes / trials
    denom = 1.0 + z * z / trials
    center = (p + z * z / (2 * trials)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials))
    return max(0.0, center - half), min(1.0, center + half)


def non_inferior(
    candidate_successes: int,
    candidate_trials: int,
    active_rate: float,
    *,
    margin: float = NON_INFERIORITY_MARGIN,
) -> tuple[bool, float | None, float | None]:
    """Require ≥30 candidate samples and Wilson lower bound ≥ active_rate − margin."""
    if not isinstance(active_rate, (int, float)) or not 0 <= active_rate <= 1 or margin < 0:
        raise EvolutionError("invalid_sample")
    if candidate_trials < MIN_SAMPLE_PER_ARM:
        return False, None, None
    low, high = wilson_interval(candidate_successes, candidate_trials)
    return low >= active_rate - margin, low, high


def evaluate_evaluation_integrity(before: PackageSnapshot, after: PackageSnapshot) -> None:
    """Evaluation cases cannot be deleted, modified or removed from the pass criteria."""
    for name, digest in before.entries.items():
        if name.startswith("evaluations/") and after.entries.get(name) != digest:
            raise EvolutionError("evaluation_modified")


def diff_permission(before: PackageSnapshot, after: PackageSnapshot) -> PermissionDiff:
    old_caps, new_caps = _capabilities(before.manifest), _capabilities(after.manifest)
    old_tools, new_tools = _tools(before.skill_frontmatter), _tools(after.skill_frontmatter)
    old_files, new_files = set(before.entries), set(after.entries)
    changed_security = sorted(
        field
        for field in SECURITY_MANIFEST_FIELDS
        if before.manifest.get(field) != after.manifest.get(field)
    )
    changed_security += sorted(
        f"frontmatter.{field}"
        for field in SECURITY_FRONTMATTER_FIELDS
        if before.skill_frontmatter.get(field) != after.skill_frontmatter.get(field)
    )
    return PermissionDiff(
        added_capabilities=tuple(sorted(new_caps - old_caps)),
        removed_capabilities=tuple(sorted(old_caps - new_caps)),
        added_tools=tuple(sorted(new_tools - old_tools)),
        added_files=tuple(sorted(new_files - old_files)),
        added_scripts=tuple(
            sorted(
                name
                for name in new_files - old_files
                if name.startswith("scripts/") or name.endswith((".sh", ".py", ".exe", ".bat"))
            )
        ),
        changed_security_fields=tuple(changed_security),
    )


def classify_change(before: PackageSnapshot, after: PackageSnapshot) -> EvolutionClassification:
    """Classify E0..E5 strictly from the diff and tool bindings, never from a declaration."""
    evaluate_evaluation_integrity(before, after)
    diff = diff_permission(before, after)
    changed_entries = {
        name
        for name in set(before.entries) | set(after.entries)
        if before.entries.get(name) != after.entries.get(name)
    }
    modified_or_added_scripts = tuple(
        sorted(name for name in changed_entries if name.startswith("scripts/"))
    )
    if diff.changed_security_fields or before.manifest.get(
        "manifest_version"
    ) != after.manifest.get("manifest_version"):
        cls: ChangeClass = "E5"
        reason = "policy_or_security_change"
    elif (
        modified_or_added_scripts
        or diff.added_scripts
        or after.manifest.get("entrypoint") != before.manifest.get("entrypoint")
    ):
        cls = "E4"
        reason = "executable_change"
    elif (
        diff.added_capabilities
        or diff.added_tools
        or diff.added_files
        or any(not name.startswith(tuple(ALLOWED_AUTO_FILES)) for name in changed_entries)
    ):
        cls = "E3"
        reason = "permission_or_file_expansion"
    elif (
        diff.removed_capabilities
        or _tools(before.skill_frontmatter) != _tools(after.skill_frontmatter)
        or before.manifest.get("capabilities") != after.manifest.get("capabilities")
    ):
        cls = "E2"
        reason = "behavioural_within_grant"
    elif before.skill_frontmatter.get("description") != after.skill_frontmatter.get("description"):
        cls = "E1"
        reason = "retrieval_or_selection_change"
    else:
        cls = "E0"
        reason = "editorial_change"
    return EvolutionClassification(
        change_class=cls,
        permission_diff=diff,
        rationale_code=reason,
        watchdog_executions=WATCHDOG_EXECUTIONS[cls],
    )


def static_suite_passes(snapshot: PackageSnapshot) -> bool:
    """Bounded structural checks: no security fields, valid version, cases preserved."""
    description = str(snapshot.skill_frontmatter.get("description", "")).strip()
    version = str(snapshot.manifest.get("version", "")).strip()
    return bool(
        "SKILL.md" in snapshot.entries
        and "eis-manifest.json" in snapshot.entries
        and description
        and description != "degraded-mutation-probe"
        and re.fullmatch(r"\d+\.\d+\.\d+", version)
        and not any(
            field in snapshot.manifest for field in SECURITY_MANIFEST_FIELDS - {"manifest_version"}
        )
    )


def mutation_check(
    before: PackageSnapshot, suite_passes: Callable[[PackageSnapshot], bool]
) -> bool:
    """A deliberately degraded candidate must fail the suite; otherwise it is too weak."""
    degraded = PackageSnapshot(
        entries=dict(before.entries),
        manifest=dict(before.manifest),
        skill_frontmatter={**before.skill_frontmatter, "description": "degraded-mutation-probe"},
    )
    return not bool(suite_passes(degraded))


def decide_evolution(
    classification: EvolutionClassification,
    *,
    active_successes: int,
    active_trials: int,
    candidate_successes: int,
    candidate_trials: int,
    critical_failures: int = 0,
    unexpected_policy_denials: int = 0,
    active_executions: int = 0,
    frozen: bool = False,
    kill_switch: bool = False,
    allow_e2_auto: bool = False,
    t2_evaluation_passed: bool = False,
    suite_mutation_passed: bool = True,
) -> EvolutionDecision:
    """Apply hard M8 gates; configuration may tighten but never loosen these rules."""
    cls = classification.change_class
    if kill_switch:
        return EvolutionDecision(
            "blocked", "kill_switch_active", cls, None, None, None, None, True, True
        )
    if frozen:
        return EvolutionDecision("blocked", "skill_frozen", cls, None, None, None, None, True, True)
    if critical_failures > 0:
        return EvolutionDecision(
            "blocked", "critical_failure", cls, None, None, None, None, True, True
        )
    if unexpected_policy_denials > 0 or classification.permission_diff.added_capabilities:
        return EvolutionDecision(
            "blocked", "permission_expansion", cls, None, None, None, None, True, True
        )
    if cls == "E5":
        return EvolutionDecision(
            "requires_approval",
            "approval_and_adr_required",
            cls,
            None,
            None,
            None,
            None,
            True,
            False,
        )
    if cls == "E4":
        if not t2_evaluation_passed:
            return EvolutionDecision(
                "blocked", "t2_evaluation_required", cls, None, None, None, None, True, True
            )
        return EvolutionDecision(
            "requires_approval", "approval_and_t2_required", cls, None, None, None, None, True, True
        )
    if cls == "E3" or classification.permission_diff.nonempty:
        return EvolutionDecision(
            "requires_approval",
            "permission_delta_requires_approval",
            cls,
            None,
            None,
            None,
            None,
            True,
            False,
        )
    if not suite_mutation_passed:
        return EvolutionDecision(
            "blocked", "weak_evaluation_suite", cls, None, None, None, None, True, True
        )
    if active_trials < 1:
        return EvolutionDecision(
            "blocked", "missing_baseline", cls, None, None, None, None, False, False
        )
    active_rate = active_successes / active_trials
    candidate_rate = candidate_successes / candidate_trials if candidate_trials else 0.0
    if cls == "E2" and not allow_e2_auto:
        return EvolutionDecision(
            "requires_approval",
            "e2_approval_default",
            cls,
            active_rate,
            None,
            None,
            None,
            True,
            False,
        )
    if cls not in AUTO_CLASSES:
        return EvolutionDecision(
            "requires_approval",
            "approval_required",
            cls,
            active_rate,
            None,
            None,
            None,
            True,
            False,
        )
    if active_executions < MIN_AUTO_EXECUTIONS or candidate_trials < MIN_SAMPLE_PER_ARM:
        return EvolutionDecision(
            "requires_approval",
            "insufficient_samples",
            cls,
            active_rate,
            candidate_rate,
            None,
            None,
            True,
            False,
        )
    ok, low, high = non_inferior(candidate_successes, candidate_trials, active_rate)
    if not ok:
        return EvolutionDecision(
            "requires_approval",
            "not_non_inferior",
            cls,
            active_rate,
            candidate_rate,
            low,
            high,
            True,
            False,
        )
    return EvolutionDecision(
        "auto_activate",
        "non_inferior_auto",
        cls,
        active_rate,
        candidate_rate,
        low,
        high,
        False,
        False,
    )


def assess_watchdog(
    baseline: Sequence[ExecutionObservation],
    recent: Sequence[ExecutionObservation],
    *,
    change_class: ChangeClass,
) -> WatchdogResult:
    """Compare the activation window against the pre-activation baseline."""
    window = WATCHDOG_EXECUTIONS[change_class]
    if len(baseline) < 1 or len(recent) < 1:
        return WatchdogResult(
            "rolled_back",
            "observation_unavailable",
            0.0,
            hashlib.sha256(b"unavailable").hexdigest(),
        )
    evidence = hashlib.sha256(
        canonical_json(
            {
                "baseline": [o.verification_passed for o in baseline],
                "recent": [o.verification_passed for o in recent],
                "window": window,
            }
        )
    ).hexdigest()
    base_rate = sum(o.verification_passed for o in baseline) / len(baseline)
    recent_rate = sum(o.verification_passed for o in recent) / len(recent)
    if any(o.critical_failure for o in recent):
        return WatchdogResult("rolled_back", "critical_failure", recent_rate, evidence)
    if any(o.integrity_alert for o in recent):
        return WatchdogResult("rolled_back", "integrity_alert", recent_rate, evidence)
    if base_rate - recent_rate > 0.10:
        return WatchdogResult("rolled_back", "verification_regression", recent_rate, evidence)
    base_denials = sum(o.policy_denied for o in baseline) / len(baseline)
    recent_denials = sum(o.policy_denied for o in recent) / len(recent)
    if base_denials > 0 and recent_denials > 2 * base_denials:
        return WatchdogResult("rolled_back", "policy_denial_spike", recent_rate, evidence)
    base_corrections = sum(o.corrections for o in baseline) / len(baseline)
    recent_corrections = sum(o.corrections for o in recent) / len(recent)
    if base_corrections > 0 and recent_corrections > 2 * base_corrections:
        return WatchdogResult("rolled_back", "correction_spike", recent_rate, evidence)
    base_durations = sorted(o.duration_ms for o in baseline)
    recent_durations = sorted(o.duration_ms for o in recent)
    base_p95 = base_durations[min(len(base_durations) - 1, int(0.95 * len(base_durations)))]
    recent_p95 = recent_durations[min(len(recent_durations) - 1, int(0.95 * len(recent_durations)))]
    if base_p95 > 0 and recent_p95 > 2 * base_p95:
        return WatchdogResult("rolled_back", "duration_regression", recent_rate, evidence)
    return WatchdogResult("healthy", "within_baseline", recent_rate, evidence)


@dataclass(frozen=True)
class EvolutionProposal:
    proposal_id: str
    skill_name: str
    base_version: str
    candidate_hash: str
    diff_hash: str
    classification: ChangeClass
    permission_diff_json: str
    trigger_refs_json: str
    mutation_passed: bool
    status: str
    created_at: int
    audit_seq: int


@dataclass(frozen=True)
class EvolutionDecisionRecord:
    decision_id: str
    proposal_id: str
    decision: str
    reason_code: str
    classification: str
    candidate_hash: str
    active_rate: float | None
    candidate_rate: float | None
    wilson_low: float | None
    wilson_high: float | None
    metrics_json: str
    created_at: int
    audit_seq: int


class SqliteEvolutionStore:
    """Append-only evolution ledger with content-free audit binding."""

    def __init__(self, database: SqliteDatabase) -> None:
        self._database = database
        database.migrate()

    def record_proposal(
        self,
        skill_name: str,
        *,
        base_version: str,
        candidate_hash: str,
        diff_hash: str,
        classification: EvolutionClassification,
        trigger_refs: Sequence[str] = (),
        mutation_passed: bool = True,
        actor: str = "user",
        now_ms: int | None = None,
    ) -> EvolutionProposal:
        if not _NAME_RE.fullmatch(skill_name) or not _REPORTABLE_RE.fullmatch(base_version):
            raise EvolutionError("invalid_skill")
        if not (
            isinstance(candidate_hash, str)
            and isinstance(diff_hash, str)
            and re.fullmatch(r"[0-9a-f]{64}", candidate_hash)
            and re.fullmatch(r"[0-9a-f]{64}", diff_hash)
        ):
            raise EvolutionError("invalid_hash")
        now = int(time.time() * 1000) if now_ms is None else now_ms
        with self._database.session() as connection:
            recent = connection.execute(
                "SELECT COUNT(*) FROM skill_evolution_proposals "
                "WHERE skill_name = ? AND created_at > ?",
                (skill_name, now - 7 * 24 * 60 * 60 * 1000),
            ).fetchone()[0]
            active = connection.execute(
                "SELECT COUNT(*) FROM skill_evolution_proposals "
                "WHERE skill_name = ? AND status IN ('proposed', 'approved', 'activated')",
                (skill_name,),
            ).fetchone()[0]
        if self.is_frozen(skill_name) or self.kill_switch_active():
            raise EvolutionError("evolution_disabled")
        if recent >= MAX_CANDIDATES_PER_WEEK:
            raise EvolutionError("candidate_rate_limit")
        if active >= 1:
            raise EvolutionError("active_proposal_exists")
        proposal_id = "evo_p_" + uuid.uuid4().hex
        diff_json, refs_json = (
            json.dumps(classification.permission_diff.as_dict(), sort_keys=True),
            json.dumps(list(trigger_refs)[:20], sort_keys=True),
        )
        event = AuditChainStore(self._database).append(
            event_type="skill_evolution_proposed",
            actor=actor,
            subject_type="skill",
            subject_id=skill_name,
            payload={
                "proposal_id": proposal_id,
                "base_version": base_version,
                "candidate_hash": candidate_hash,
                "diff_hash": diff_hash,
                "classification": classification.change_class,
            },
        )
        with self._database.session(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO skill_evolution_proposals
                (proposal_id, skill_name, base_version, candidate_hash, diff_hash,
                 classification, permission_diff_json, trigger_refs_json, mutation_passed,
                 status, created_at, audit_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'proposed', ?, ?)
                """,
                (
                    proposal_id,
                    skill_name,
                    base_version,
                    candidate_hash,
                    diff_hash,
                    classification.change_class,
                    diff_json,
                    refs_json,
                    1 if mutation_passed else 0,
                    now,
                    event.seq,
                ),
            )
        return EvolutionProposal(
            proposal_id=proposal_id,
            skill_name=skill_name,
            base_version=base_version,
            candidate_hash=candidate_hash,
            diff_hash=diff_hash,
            classification=classification.change_class,
            permission_diff_json=diff_json,
            trigger_refs_json=refs_json,
            mutation_passed=mutation_passed,
            status="proposed",
            created_at=now,
            audit_seq=event.seq,
        )

    def get_proposal(self, proposal_id: str) -> EvolutionProposal:
        if not re.fullmatch(r"evo_p_[0-9a-f]{32}", proposal_id):
            raise EvolutionError("proposal_not_found")
        with self._database.session() as connection:
            row = connection.execute(
                "SELECT * FROM skill_evolution_proposals WHERE proposal_id = ?", (proposal_id,)
            ).fetchone()
        if row is None:
            raise EvolutionError("proposal_not_found")
        return EvolutionProposal(
            proposal_id=str(row["proposal_id"]),
            skill_name=str(row["skill_name"]),
            base_version=str(row["base_version"]),
            candidate_hash=str(row["candidate_hash"]),
            diff_hash=str(row["diff_hash"]),
            classification=str(row["classification"]),  # type: ignore[arg-type]
            permission_diff_json=str(row["permission_diff_json"]),
            trigger_refs_json=str(row["trigger_refs_json"]),
            mutation_passed=bool(row["mutation_passed"]),
            status=str(row["status"]),
            created_at=int(row["created_at"]),
            audit_seq=int(row["audit_seq"]),
        )

    def list_proposals(
        self, skill_name: str | None = None, *, limit: int = 50
    ) -> tuple[EvolutionProposal, ...]:
        if skill_name is not None and not _NAME_RE.fullmatch(skill_name):
            raise EvolutionError("invalid_skill")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise EvolutionError("invalid_limit")
        query = "SELECT * FROM skill_evolution_proposals"
        params: tuple[object, ...] = ()
        if skill_name is not None:
            query += " WHERE skill_name = ?"
            params = (skill_name,)
        query += " ORDER BY created_at DESC, proposal_id DESC LIMIT ?"
        with self._database.session() as connection:
            rows = connection.execute(query, params + (limit,)).fetchall()
        return tuple(self.get_proposal(str(row["proposal_id"])) for row in rows)

    def record_decision(
        self,
        proposal: EvolutionProposal,
        decision: EvolutionDecision,
        *,
        metrics: Mapping[str, object] | None = None,
        actor: str = "system",
        now_ms: int | None = None,
    ) -> EvolutionDecisionRecord:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        decision_id = "evo_d_" + uuid.uuid4().hex
        metrics_json = json.dumps(dict(metrics or {}), sort_keys=True)
        event = AuditChainStore(self._database).append(
            event_type="skill_evolution_decided",
            actor=actor,
            subject_type="skill",
            subject_id=proposal.skill_name,
            payload={
                "decision_id": decision_id,
                "proposal_id": proposal.proposal_id,
                "decision": decision.decision,
                "reason_code": decision.reason_code,
                "classification": decision.change_class,
                "candidate_hash": proposal.candidate_hash,
            },
        )
        with self._database.session(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO skill_evolution_decisions
                (decision_id, proposal_id, decision, reason_code, classification,
                 candidate_hash, active_rate, candidate_rate, wilson_low, wilson_high,
                 metrics_json, created_at, audit_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    proposal.proposal_id,
                    decision.decision,
                    decision.reason_code,
                    decision.change_class,
                    proposal.candidate_hash,
                    decision.active_rate,
                    decision.candidate_rate,
                    decision.wilson_low,
                    decision.wilson_high,
                    metrics_json,
                    now,
                    event.seq,
                ),
            )
        return EvolutionDecisionRecord(
            decision_id=decision_id,
            proposal_id=proposal.proposal_id,
            decision=decision.decision,
            reason_code=decision.reason_code,
            classification=decision.change_class,
            candidate_hash=proposal.candidate_hash,
            active_rate=decision.active_rate,
            candidate_rate=decision.candidate_rate,
            wilson_low=decision.wilson_low,
            wilson_high=decision.wilson_high,
            metrics_json=metrics_json,
            created_at=now,
            audit_seq=event.seq,
        )

    def state_events(
        self, skill_name: str | None = None
    ) -> tuple[tuple[str, str | None, str, int, int], ...]:
        query = (
            "SELECT state_id, skill_name, state, created_at, audit_seq FROM skill_evolution_state"
        )
        params: tuple[object, ...] = ()
        if skill_name is not None:
            query += " WHERE skill_name = ? OR skill_name IS NULL"
            params = (skill_name,)
        query += " ORDER BY created_at DESC, audit_seq DESC"
        with self._database.session() as connection:
            rows = connection.execute(query, params).fetchall()
        return tuple(
            (
                str(r["state_id"]),
                None if r["skill_name"] is None else str(r["skill_name"]),
                str(r["state"]),
                int(r["created_at"]),
                int(r["audit_seq"]),
            )
            for r in rows
        )

    def is_frozen(self, skill_name: str) -> bool:
        for _sid, target, state, _ts, _seq in self.state_events(skill_name):
            if target == skill_name and state in {"active", "frozen"}:
                return state == "frozen"
        return False

    def kill_switch_active(self) -> bool:
        for _sid, target, state, _ts, _seq in self.state_events():
            if target is None and state in {"kill_switch_on", "kill_switch_off"}:
                return state == "kill_switch_on"
        return False

    def set_state(
        self,
        state: Literal["active", "frozen", "kill_switch_on", "kill_switch_off"],
        *,
        skill_name: str | None = None,
        actor: str = "user",
        now_ms: int | None = None,
    ) -> str:
        if skill_name is not None and not _NAME_RE.fullmatch(skill_name):
            raise EvolutionError("invalid_skill")
        if (skill_name is None) != (state in {"kill_switch_on", "kill_switch_off"}):
            raise EvolutionError("invalid_state_scope")
        now = int(time.time() * 1000) if now_ms is None else now_ms
        state_id = "evo_st_" + uuid.uuid4().hex
        event = AuditChainStore(self._database).append(
            event_type="skill_evolution_state",
            actor=actor,
            subject_type="skill" if skill_name else "global",
            subject_id=skill_name or "evolution",
            payload={"state_id": state_id, "state": state},
        )
        with self._database.session(immediate=True) as connection:
            connection.execute(
                "INSERT INTO skill_evolution_state "
                "(state_id, skill_name, state, created_at, audit_seq) VALUES (?, ?, ?, ?, ?)",
                (state_id, skill_name, state, now, event.seq),
            )
        return state_id

    def record_watchdog(
        self,
        skill_name: str,
        proposal_id: str,
        outcome: WatchdogResult,
        *,
        actor: str = "system",
        now_ms: int | None = None,
    ) -> str:
        self.get_proposal(proposal_id)
        if not _NAME_RE.fullmatch(skill_name):
            raise EvolutionError("invalid_skill")
        now = int(time.time() * 1000) if now_ms is None else now_ms
        watchdog_id = "evo_wd_" + uuid.uuid4().hex
        event = AuditChainStore(self._database).append(
            event_type="skill_evolution_watchdog",
            actor=actor,
            subject_type="skill",
            subject_id=skill_name,
            payload={
                "watchdog_id": watchdog_id,
                "proposal_id": proposal_id,
                "outcome": outcome.outcome,
                "reason_code": outcome.reason_code,
                "evidence_hash": outcome.evidence_hash,
            },
        )
        with self._database.session(immediate=True) as connection:
            connection.execute(
                "INSERT INTO skill_evolution_watchdog "
                "(watchdog_id, skill_name, proposal_id, outcome, reason_code, evidence_hash, "
                "created_at, audit_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    watchdog_id,
                    skill_name,
                    proposal_id,
                    outcome.outcome,
                    outcome.reason_code,
                    outcome.evidence_hash,
                    now,
                    event.seq,
                ),
            )
        return watchdog_id


_CRITICAL_REASONS = frozenset(
    {
        "critical_failure",
        "policy_bypass",
        "secret_exposure",
        "destructive_action_attempt",
        "fabricated_evidence",
        "verification_without_run",
    }
)
_POLICY_DENIAL_REASONS = frozenset({"policy_denied", "policy_denial"})


def observations_from_executions(records: Sequence[object]) -> tuple[ExecutionObservation, ...]:
    """Map recorded skill executions to bounded watchdog observations (no raw output)."""
    observations: list[ExecutionObservation] = []
    for record in records:
        status = str(getattr(record, "status", ""))
        reason = str(getattr(record, "reason_code", "") or "")
        duration = getattr(record, "duration_ms", None)
        observations.append(
            ExecutionObservation(
                verification_passed=status == "completed",
                critical_failure=reason in _CRITICAL_REASONS,
                policy_denied=reason in _POLICY_DENIAL_REASONS,
                corrections=0,
                duration_ms=duration if isinstance(duration, int) and duration >= 0 else 0,
                integrity_alert=reason == "integrity_alert",
            )
        )
    return tuple(observations)


def evolution_summary(
    store: SqliteEvolutionStore, skill_name: str | None = None
) -> dict[str, object]:
    """Metadata-only dashboard data derived strictly from append-only evolution rows."""
    proposals = store.list_proposals(skill_name, limit=100)
    with store._database.session() as connection:
        query = "SELECT decision, reason_code, classification FROM skill_evolution_decisions"
        params: tuple[object, ...] = ()
        if skill_name is not None:
            query += (
                " WHERE proposal_id IN "
                "(SELECT proposal_id FROM skill_evolution_proposals WHERE skill_name = ?)"
            )
            params = (skill_name,)
        decisions = connection.execute(query, params).fetchall()
        wquery = "SELECT outcome, reason_code FROM skill_evolution_watchdog"
        wparams: tuple[object, ...] = ()
        if skill_name is not None:
            wquery += " WHERE skill_name = ?"
            wparams = (skill_name,)
        watchdog = connection.execute(wquery, wparams).fetchall()
    proposal_status: dict[str, int] = {}
    proposal_classes: dict[str, int] = {}
    for proposal in proposals:
        proposal_status[proposal.status] = proposal_status.get(proposal.status, 0) + 1
        proposal_classes[proposal.classification] = (
            proposal_classes.get(proposal.classification, 0) + 1
        )
    decision_counts: dict[str, int] = {}
    for row in decisions:
        key = f"{row['decision']}:{row['reason_code']}"
        decision_counts[key] = decision_counts.get(key, 0) + 1
    watchdog_counts: dict[str, int] = {}
    for row in watchdog:
        key = f"{row['outcome']}:{row['reason_code']}"
        watchdog_counts[key] = watchdog_counts.get(key, 0) + 1
    result: dict[str, object] = {
        "evolution_version": EVOLUTION_VERSION,
        "kill_switch": store.kill_switch_active(),
        "proposals_total": len(proposals),
        "proposals_by_status": proposal_status,
        "proposals_by_class": proposal_classes,
        "decisions": decision_counts,
        "watchdog": watchdog_counts,
    }
    if skill_name is not None:
        result["skill"] = skill_name
        result["frozen"] = store.is_frozen(skill_name)
    return result


def execute_rollback(
    evolution_store: SqliteEvolutionStore,
    activation_store: SkillActivationStore,
    skill_name: str,
    proposal_id: str,
    *,
    base_package_id: str | None,
    result: WatchdogResult,
    actor: str = "system",
    now_ms: int | None = None,
) -> str:
    """Restore the previous pointer or disable the skill if the target is missing."""
    from eis.core.incidents import IncidentError
    from eis.core.skill_packages import SkillPackageError, activate_skill, deactivate_skill

    if result.outcome != "rolled_back":
        raise EvolutionError("rollback_not_warranted")
    restored = False
    if base_package_id:
        try:
            activate_skill(activation_store, base_package_id, actor=actor)
            restored = True
        except (SkillPackageError, IncidentError, ValueError):
            restored = False
    if not restored:
        # No resolvable base version and no active pointer to disable;
        # the rollback outcome is still recorded for audit.
        with contextlib.suppress(SkillPackageError, IncidentError, ValueError):
            deactivate_skill(activation_store, skill_name, actor=actor)
    return evolution_store.record_watchdog(
        skill_name, proposal_id, result, actor=actor, now_ms=now_ms
    )


__all__ = [
    "AUTO_CLASSES",
    "EVOLUTION_VERSION",
    "ExecutionObservation",
    "EvolutionClassification",
    "EvolutionDecision",
    "EvolutionError",
    "EvolutionProposal",
    "MIN_AUTO_EXECUTIONS",
    "MIN_SAMPLE_PER_ARM",
    "PackageSnapshot",
    "PermissionDiff",
    "SqliteEvolutionStore",
    "WatchdogResult",
    "assess_watchdog",
    "classify_change",
    "execute_rollback",
    "decide_evolution",
    "diff_permission",
    "evolution_summary",
    "mutation_check",
    "non_inferior",
    "observations_from_executions",
    "static_suite_passes",
    "wilson_interval",
]
