import json
from pathlib import Path

from typer.testing import CliRunner

from umbrasint.cli.main import app
from umbrasint.core.models import InvestigationStatus
from umbrasint.evidence import EvidenceFactory
from umbrasint.storage import Database


def seed(path: Path) -> str:
    with Database(path) as database:
        investigation = database.create_investigation(
            "CLI fixture", "domain", "example.com", "lite"
        )
        database.update_investigation(investigation.id, InvestigationStatus.COMPLETED)
        database.add_evidence(
            EvidenceFactory().observed(
                entity_type="domain",
                entity_value="example.com",
                data_type="fixture",
                value={"ok": True},
                source="fixture",
            ),
            investigation.id,
        )
        return investigation.id


def configure(tmp_path: Path, monkeypatch) -> Path:
    config = tmp_path / "config"
    data = tmp_path / "data"
    monkeypatch.setenv("UMBRASINT_CONFIG_DIR", str(config))
    monkeypatch.setenv("UMBRASINT_DATA_DIR", str(data))
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0
    return data / "umbrasint.db"


def test_report_graph_and_plugin_commands(tmp_path: Path, monkeypatch) -> None:
    database_path = configure(tmp_path, monkeypatch)
    investigation_id = seed(database_path)
    runner = CliRunner()

    report_path = tmp_path / "report.json"
    result = runner.invoke(
        app,
        [
            "--json",
            "report",
            "--investigation",
            investigation_id,
            "--format",
            "json",
            "--output",
            str(report_path),
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(report_path.read_text())
    assert payload["investigation"]["id"] == investigation_id
    assert payload["evidence"][0]["value"]["ok"] is True

    graph_path = tmp_path / "graph.json"
    result = runner.invoke(
        app, ["--json", "graph", "--investigation", investigation_id, "--output", str(graph_path)]
    )
    assert result.exit_code == 0, result.output
    graph = json.loads(graph_path.read_text())
    assert graph["schema"] == "umbrasint.graph.v1"
    assert graph["nodes"]

    result = runner.invoke(app, ["--json", "plugins", "list"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == []
    result = runner.invoke(app, ["plugins", "enable", "not-installed"])
    assert result.exit_code != 0


def test_web_rejects_public_bind_without_flag(tmp_path: Path, monkeypatch) -> None:
    configure(tmp_path, monkeypatch)
    runner = CliRunner()
    result = runner.invoke(app, ["web", "--host", "0.0.0.0", "--port", "8799"])
    assert result.exit_code != 0
    assert result.exception is not None
    assert "Refusing to bind" in str(result.exception)


def test_sources_status_and_investigation_compare(tmp_path: Path, monkeypatch) -> None:
    from umbrasint.core.models import ProviderRun
    from umbrasint.utils.time import utcnow

    database_path = configure(tmp_path, monkeypatch)
    investigation_id = seed(database_path)
    with Database(database_path) as database:
        database.add_provider_run(
            investigation_id,
            ProviderRun(
                provider="crtsh",
                target="example.com",
                status="completed",
                completed_at=utcnow(),
                request_count=1,
            ),
        )
        other = database.create_investigation("Other", "domain", "example.org", "lite")
    runner = CliRunner()

    result = runner.invoke(app, ["--json", "sources", "status"])
    assert result.exit_code == 0, result.output
    rows = json.loads(result.stdout)
    by_name = {row["name"]: row for row in rows}
    assert by_name["crtsh"]["health"]["last_status"] == "completed"
    assert by_name["nvd"]["health"] is None

    result = runner.invoke(app, ["--json", "investigations", "compare", investigation_id, other.id])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["first_id"] == investigation_id
    assert payload["second_id"] == other.id
    assert "limitation" in payload
