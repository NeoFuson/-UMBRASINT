import json
from pathlib import Path

import pytest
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


def test_json_errors_are_machine_readable(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("UMBRASINT_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("UMBRASINT_DATA_DIR", str(tmp_path / "data"))
    with pytest.raises(SystemExit) as raised:
        app(
            args=["--json", "investigations", "show", "missing-id"],
            standalone_mode=False,
        )
    assert raised.value.code == 4
    payload = json.loads(capsys.readouterr().out)
    assert "Investigation not found" in payload["error"]
    assert payload["code"] == "StorageError"
    assert payload["exit_code"] == 4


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


@pytest.mark.parametrize(
    ("args", "expected_code"),
    [
        (["--json", "bogus"], "UsageError"),
        (["--json", "investigations", "show"], "MissingParameter"),
        (["--json", "--nope"], "NoSuchOption"),
        (["--json", "--timeout", "abc", "version"], "BadParameter"),
        (
            ["--json", "--timeout", "nan", "domain", "example.com", "--no-http"],
            "ValidationError",
        ),
        (
            ["--json", "--timeout", "inf", "domain", "example.com", "--no-http"],
            "ValidationError",
        ),
    ],
)
def test_json_usage_errors_are_structured(
    tmp_path: Path,
    monkeypatch,
    capsys: pytest.CaptureFixture[str],
    args: list[str],
    expected_code: str,
) -> None:
    monkeypatch.setenv("UMBRASINT_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("UMBRASINT_DATA_DIR", str(tmp_path / "data"))
    with pytest.raises(SystemExit) as raised:
        app(args=args, standalone_mode=False)
    assert raised.value.code == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["code"] == expected_code
    assert payload["exit_code"] == 2
    assert payload["error"]
    assert captured.err == ""


def test_usage_errors_without_json_remain_human_readable(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("UMBRASINT_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("UMBRASINT_DATA_DIR", str(tmp_path / "data"))
    with pytest.raises(SystemExit) as raised:
        app(args=["bogus"])
    assert raised.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "No such command" in captured.err
    assert '"error"' not in captured.err
