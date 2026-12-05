import base64
import csv
import hashlib
import json
import re
from pathlib import Path

import pytest

from umbrasint.core.models import InvestigationStatus, Relationship
from umbrasint.core.settings import Settings
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.graph.service import GraphService
from umbrasint.reports import ReportGenerator
from umbrasint.storage import Database


def populated_database(path: Path) -> tuple[Database, str]:
    database = Database(path)
    investigation = database.create_investigation("Report test", "domain", "example.com", "lite")
    database.update_investigation(
        investigation.id,
        InvestigationStatus.PARTIAL,
        metadata={
            "module": "domain",
            "issues": [{"source": "fixture", "message": "partial", "code": "test"}],
            "limitations": ["No exhaustive discovery"],
        },
    )
    evidence = EvidenceFactory().observed(
        entity_type="domain",
        entity_value="example.com",
        data_type="test_observation",
        value={"html": "<script>alert('x')</script>"},
        source="test_fixture",
        provider="test",
    )
    stored = database.add_evidence(evidence, investigation.id)
    ip = database.ensure_entity(investigation.id, "ip", "93.184.216.34")
    database.add_relationship(
        Relationship(
            source_entity_id=stored.entity_id,
            target_entity_id=ip.id,
            relationship_type="resolves_to",
            evidence_id=stored.id,
            confidence=stored.confidence,
        ),
        investigation.id,
    )
    return database, investigation.id


def test_all_report_formats_are_real_and_parseable(tmp_path: Path) -> None:
    database, investigation_id = populated_database(tmp_path / "reports.db")
    settings = Settings()
    settings.storage.database = str(tmp_path / "reports.db")
    with database:
        generator = ReportGenerator(database, settings)
        json_result = generator.generate(investigation_id, "json", tmp_path / "report.json")
        document = json.loads(Path(json_result["path"]).read_text())
        assert document["investigation"]["id"] == investigation_id
        assert document["evidence"][0]["value"]["html"].startswith("<script>")
        assert document["relationships"][0]["evidence_id"] == document["evidence"][0]["id"]

        csv_result = generator.generate(investigation_id, "csv", tmp_path / "report.csv")
        with Path(csv_result["path"]).open(newline="") as handle:
            rows = list(csv.DictReader(handle))
        assert {row["record_type"] for row in rows} >= {
            "investigation",
            "entity",
            "relationship",
            "evidence",
        }

        html_result = generator.generate(investigation_id, "html", tmp_path / "report.html")
        rendered = Path(html_result["path"]).read_text()
        assert "<script>alert('x')</script>" not in rendered
        assert "&lt;script&gt;" in rendered
        assert "https://" not in rendered.split("<style>", 1)[0]
        assert "No external scripts" in rendered

        markdown_result = generator.generate(investigation_id, "md", tmp_path / "report.md")
        markdown = Path(markdown_result["path"]).read_text()
        assert markdown.startswith("# UMBRASINT investigation report")
        assert "## Evidence" in markdown
        assert "## Relationships" in markdown
        assert "test_observation" in markdown
        assert "resolves_to" in markdown
        assert "Confidence follows the documented source class" in markdown

        pdf_result = generator.generate(investigation_id, "pdf", tmp_path / "report.pdf")
        pdf = Path(pdf_result["path"]).read_bytes()
        assert pdf.startswith(b"%PDF-1.4")
        assert pdf.rstrip().endswith(b"%%EOF")
        assert b"UMBRASINT" in pdf
        assert b"page 1 of" in pdf


def test_html_report_includes_restrictive_csp_matching_inline_script(
    tmp_path: Path,
) -> None:
    database, investigation_id = populated_database(tmp_path / "csp.db")
    settings = Settings()
    settings.storage.database = str(tmp_path / "csp.db")
    with database:
        result = ReportGenerator(database, settings).generate(
            investigation_id, "html", tmp_path / "csp.html"
        )
        rendered = Path(result["path"]).read_text()
    match = re.search(r"<meta http-equiv='Content-Security-Policy' content=\"([^\"]+)\">", rendered)
    assert match is not None
    csp = match.group(1)
    assert "default-src 'none'" in csp
    assert "script-src 'sha256-" in csp
    assert "script-src 'unsafe-inline'" not in csp
    script = re.search(r"<script>(.*?)</script>", rendered, re.DOTALL)
    assert script is not None
    digest = base64.b64encode(hashlib.sha256(script.group(1).encode("utf-8")).digest()).decode(
        "ascii"
    )
    assert f"'sha256-{digest}'" in csp


def test_pdf_lines_stay_inside_the_page(tmp_path: Path) -> None:
    database, investigation_id = populated_database(tmp_path / "bbox.db")
    settings = Settings()
    settings.storage.database = str(tmp_path / "bbox.db")
    with database:
        database.add_evidence(
            EvidenceFactory().observed(
                entity_type="domain",
                entity_value="example.com",
                data_type="long_token",
                value={"blob": "W" * 600},
                source="fixture",
                provider="fixture",
            ),
            investigation_id,
        )
        result = ReportGenerator(database, settings).generate(
            investigation_id, "pdf", tmp_path / "bbox.pdf"
        )
        raw = Path(result["path"]).read_text(encoding="latin-1")

    operator = re.compile(r"/(F[123]) ([\d.]+) Tf 1 0 0 1 ([\d.]+) ([\d.]+) Tm \((.*?)\) Tj")
    matches = list(operator.finditer(raw))
    assert len(matches) > 10
    max_right = 0.0
    min_left = 595.0
    long_token_lines = 0
    for match in matches:
        font, size, x, _y, text = match.groups()
        text = text.replace("\\(", "(").replace("\\)", ")").replace("\\\\", "\\")
        width = ReportGenerator._pdf_text_width(font, float(size), text)
        left = float(x)
        max_right = max(max_right, left + width)
        min_left = min(min_left, left)
        if set(text) == {"W"} and len(text) > 50:
            long_token_lines += 1
    assert min_left >= 0.0
    assert max_right <= 595.0
    # The 600-character token must be split across multiple lines.
    assert long_token_lines >= 2


def test_pdf_layout_is_extractable_not_just_magic_bytes(tmp_path: Path) -> None:
    pypdf = pytest.importorskip("pypdf")
    database, investigation_id = populated_database(tmp_path / "layout.db")
    settings = Settings()
    settings.storage.database = str(tmp_path / "layout.db")
    with database:
        result = ReportGenerator(database, settings).generate(
            investigation_id, "pdf", tmp_path / "layout.pdf"
        )
        reader = pypdf.PdfReader(str(result["path"]))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
    # The bug produced a PDF whose text layer contained only the wordmark.
    assert len(text.strip()) > 200
    assert "UMBRASINT" in text
    assert "example.com" in text
    assert "Evidence" in text
    assert "Relationships" in text
    assert "test_observation" in text
    assert "resolves_to" in text


def test_graph_edges_always_have_evidence_and_node_cap(tmp_path: Path) -> None:
    database, investigation_id = populated_database(tmp_path / "graph.db")
    with database:
        graph = GraphService(database).export(investigation_id)
        evidence_ids = {item.id for item in database.list_evidence(investigation_id)}
        assert graph["edges"]
        assert all(edge["evidence_id"] in evidence_ids for edge in graph["edges"])
        capped = GraphService(database).export(investigation_id, max_nodes=1)
        assert capped["truncated"] is True
        assert len(capped["nodes"]) == 1
