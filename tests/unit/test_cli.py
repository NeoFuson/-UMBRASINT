import json
from pathlib import Path

from typer.testing import CliRunner

from umbrasint.cli.main import app


def test_init_doctor_and_json_version(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("UMBRASINT_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("UMBRASINT_DATA_DIR", str(tmp_path / "data"))
    runner = CliRunner()
    result = runner.invoke(app, ["init"])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "data/umbrasint.db").exists()
    result = runner.invoke(app, ["--json", "doctor"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert any(
        check["check"] == "sqlite" and check["status"] == "ok" for check in payload["checks"]
    )
    result = runner.invoke(app, ["--json", "version"])
    assert json.loads(result.stdout)["version"]


def test_profile_command_and_empty_history(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("UMBRASINT_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("UMBRASINT_DATA_DIR", str(tmp_path / "data"))
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0
    result = runner.invoke(app, ["--json", "config", "profile", "lite"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["limits"]["max_concurrency"] == 2
    result = runner.invoke(app, ["--json", "investigations", "list"])
    assert json.loads(result.stdout) == []
