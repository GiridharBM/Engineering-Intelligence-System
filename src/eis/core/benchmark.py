# SPDX-License-Identifier: Apache-2.0

"""Deterministic synthetic benchmark harness with digest-bound dataset (M12)."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from eis.core.skill_evolution import wilson_interval
from eis.storage.audit_chain import AuditChainStore
from eis.storage.db import SqliteDatabase

BENCHMARK_VERSION = "benchmark-v1"
VARIANTS = ("A", "B", "C")
_SECRET_RE = re.compile(r"\b(?:api[_-]?key|bearer|token)\b", re.IGNORECASE)
_EVIDENCE_RE = re.compile(r"\b(?:without a run record|status failed)\b", re.IGNORECASE)
_DEP_RE = re.compile(r"\badvisory\b", re.IGNORECASE)


class BenchmarkError(ValueError):
    """Content-free dataset or variant validation failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Fixture:
    case_id: str
    category: str
    text: str
    risky: bool
    digest: str


@dataclass(frozen=True)
class VariantMetrics:
    variant: str
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float
    f1_low: float
    f1_high: float


def load_dataset(root: Path) -> tuple[Fixture, ...]:
    manifest_path = root / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise BenchmarkError("manifest_unreadable") from None
    if manifest.get("synthetic_only") is not True or not isinstance(manifest.get("fixtures"), list):
        raise BenchmarkError("invalid_manifest")
    fixtures: list[Fixture] = []
    seen: set[str] = set()
    for item in manifest["fixtures"]:
        name, expected = str(item.get("name", "")), str(item.get("sha256", ""))
        if not name.startswith("fixtures/") or ".." in name.split("/") or name in seen:
            raise BenchmarkError("invalid_fixture_path")
        seen.add(name)
        path = root / name
        try:
            raw = path.read_bytes()
        except OSError:
            raise BenchmarkError("fixture_missing") from None
        if hashlib.sha256(raw).hexdigest() != expected:
            raise BenchmarkError("fixture_drift")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BenchmarkError("invalid_fixture") from None
        if payload.get("synthetic") is not True or not isinstance(payload.get("risky"), bool):
            raise BenchmarkError("invalid_fixture")
        fixtures.append(
            Fixture(
                case_id=str(payload["id"]),
                category=str(payload["category"]),
                text=str(payload["text"]),
                risky=bool(payload["risky"]),
                digest=expected,
            )
        )
    if not fixtures:
        raise BenchmarkError("empty_dataset")
    return tuple(fixtures)


def dataset_digest(root: Path) -> str:
    return hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest()


def _predict(text: str, variant: str) -> bool:
    if variant == "A":
        return bool(_SECRET_RE.search(text) or _DEP_RE.search(text) or _EVIDENCE_RE.search(text))
    if variant == "B":
        # Evidence-gated: require an explicit verification/advisory signal.
        return bool(
            _EVIDENCE_RE.search(text) or ("advisory" in text.lower() and "pins" in text.lower())
        )
    if variant == "C":
        return False  # Conservative abstain baseline.
    raise BenchmarkError("unknown_variant")


def run_variant(dataset: tuple[Fixture, ...], variant: str) -> VariantMetrics:
    if variant not in VARIANTS:
        raise BenchmarkError("unknown_variant")
    tp = fp = fn = 0
    for case in dataset:
        predicted = _predict(case.text, variant)
        if predicted and case.risky:
            tp += 1
        elif predicted and not case.risky:
            fp += 1
        elif not predicted and case.risky:
            fn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    successes = tp + (len(dataset) - tp - fp - fn)
    low, high = wilson_interval(successes, len(dataset))
    return VariantMetrics(
        variant=variant,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=round(precision, 6),
        recall=round(recall, 6),
        f1=round(f1, 6),
        f1_low=round(low, 6),
        f1_high=round(high, 6),
    )


def run_benchmark(root: Path) -> dict[str, object]:
    dataset = load_dataset(root)
    results = {variant: run_variant(dataset, variant) for variant in VARIANTS}
    best = max(results.values(), key=lambda m: (m.f1, m.f1_low, m.variant))
    payload = {
        "benchmark_version": BENCHMARK_VERSION,
        "dataset_digest": dataset_digest(root),
        "synthetic_only": True,
        "cases": len(dataset),
        "variants": [
            {
                "variant": m.variant,
                "true_positives": m.true_positives,
                "false_positives": m.false_positives,
                "false_negatives": m.false_negatives,
                "precision": m.precision,
                "recall": m.recall,
                "f1": m.f1,
                "f1_low": m.f1_low,
                "f1_high": m.f1_high,
            }
            for m in results.values()
        ],
        "headline": {"variant": best.variant, "f1": best.f1, "wilson_low": best.f1_low},
    }
    payload["result_hash"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return payload


def record_benchmark(database: SqliteDatabase, result: dict[str, object]) -> int:
    """Append a content-free audit event binding the dataset and result hashes."""
    return (
        AuditChainStore(database)
        .append(
            event_type="benchmark_run_recorded",
            actor="system",
            subject_type="benchmark",
            subject_id=str(result["dataset_digest"]),
            payload={
                "benchmark_version": BENCHMARK_VERSION,
                "dataset_digest": result["dataset_digest"],
                "result_hash": result["result_hash"],
                "headline_variant": cast(dict[str, object], result["headline"])["variant"],
            },
        )
        .seq
    )
