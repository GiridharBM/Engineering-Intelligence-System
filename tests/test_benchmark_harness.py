# SPDX-License-Identifier: Apache-2.0

"""M12 reproducible synthetic benchmark harness and pre-registration (ADR-106)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eis.cli import app
from eis.core.benchmark import BenchmarkError, load_dataset, run_benchmark

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]
BENCHMARKS = ROOT / "benchmarks"


def test_dataset_integrity_and_deterministic_baselines() -> None:
    dataset = load_dataset(BENCHMARKS)
    assert len(dataset) == 10
    first = run_benchmark(BENCHMARKS)
    second = run_benchmark(BENCHMARKS)
    assert first == second
    assert first["synthetic_only"] is True
    assert (
        first["dataset_digest"]
        == "ed856cccbf4def5975f31935e16f3dd5af9c4bc4630797f75504b5dabf5a359a"
    )
    assert (
        first["result_hash"] == "c46676523c5dd86f1b93acb4f36b18f74d166bbd89642a6b0e7030f47bca50b0"
    )
    assert first["headline"]["variant"] == "A" and first["headline"]["f1"] == 0.8
    for variant in first["variants"]:
        assert 0 <= variant["f1_low"] <= variant["f1_high"] <= 1


def test_fixture_drift_and_missing_manifest_fail_closed(tmp_path: Path) -> None:
    shutil.copytree(BENCHMARKS, tmp_path / "benchmarks")
    target = tmp_path / "benchmarks" / "fixtures" / "case-001.json"
    payload = json.loads(target.read_text(encoding="utf-8"))
    payload["risky"] = False
    target.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(BenchmarkError) as exc:
        load_dataset(tmp_path / "benchmarks")
    assert exc.value.code == "fixture_drift"
    (tmp_path / "benchmarks" / "manifest.json").unlink()
    with pytest.raises(BenchmarkError) as exc2:
        load_dataset(tmp_path / "benchmarks")
    assert exc2.value.code == "manifest_unreadable"


def test_cli_benchmark_run_and_report_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EIS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("EIS_DISABLE_DOTENV", "1")
    out = tmp_path / "result.json"
    ran = runner.invoke(app, ["benchmark", "run", "--out", str(out)])
    assert ran.exit_code == 0 and "headline_f1=0.8" in ran.output
    assert "audit_seq=" in ran.output
    report = runner.invoke(app, ["benchmark", "report", "--out", str(out)])
    assert report.exit_code == 0 and "result_hash=" in report.output
    bad = runner.invoke(app, ["benchmark", "unknown"])
    assert bad.exit_code == 1 and "invalid_action" in bad.output
