# SPDX-License-Identifier: Apache-2.0

"""M10 CLI shell completion and loopback integration manifest (final software closeout)."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from eis.cli import app

runner = CliRunner()


def test_shell_completion_scripts_and_rejection() -> None:
    for shell, marker in (
        ("bash", "_eis_completion"),
        ("zsh", "#compdef eis"),
        ("fish", "complete --command eis"),
        ("powershell", "Register-ArgumentCompleter"),
    ):
        result = runner.invoke(app, ["completion", shell])
        assert result.exit_code == 0, (shell, result.output)
        assert marker in result.output
        assert "_EIS_COMPLETE" in result.output
    bad = runner.invoke(app, ["completion", "csh"])
    assert bad.exit_code == 1 and "unsupported_shell" in bad.output


def test_integration_manifest_is_metadata_only() -> None:
    result = runner.invoke(app, ["integration-manifest"])
    assert result.exit_code == 0, result.output
    manifest = json.loads(result.output)
    assert manifest["name"] == "eis-loopback-integration"
    assert manifest["auth"] == {
        "type": "bearer",
        "header": "Authorization",
        "token_cli": "eis api-token",
    }
    assert manifest["cors"] == "disabled"
    assert manifest["trusted_hosts"] == ["127.0.0.1", "localhost", "[::1]"]
    assert "/api/v1/verifications" in manifest["paths"]
    assert "/api/v1/events" in manifest["paths"]
    assert manifest["dashboard_path"] == "/dashboard"
    assert manifest["cli_only"] == ["project.register", "knowledge.read", "verify.trigger"]
