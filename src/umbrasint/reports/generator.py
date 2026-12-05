"""Streaming local JSON, CSV, Markdown, PDF, and self-contained HTML reports."""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import json
import os
import unicodedata
from contextlib import suppress
from pathlib import Path
from typing import Any, TextIO
from uuid import uuid4

from umbrasint.core.exceptions import ValidationError
from umbrasint.core.models import Evidence, Investigation
from umbrasint.core.settings import Settings
from umbrasint.plugins import PluginManager, plugin_registry
from umbrasint.storage.database import Database
from umbrasint.utils.text import json_dumps
from umbrasint.utils.time import isoformat

FORMATS = {"json", "csv", "html", "md", "pdf"}

PDF_PAGE_WIDTH = 595.0
PDF_PAGE_MARGIN = 48.0
PDF_TEXT_WIDTH = PDF_PAGE_WIDTH - 2 * PDF_PAGE_MARGIN

# Standard PDF Type 1 font metrics (1/1000 em) for ASCII 32..126. Measuring the
# real glyph widths avoids wrapping by a character count that is wider than the
# printable area for the selected font and size.
_HELVETICA_WIDTHS = (
    278,
    278,
    355,
    556,
    556,
    889,
    667,
    191,
    333,
    333,
    389,
    584,
    278,
    333,
    278,
    278,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    278,
    278,
    584,
    584,
    584,
    556,
    1015,
    667,
    667,
    722,
    722,
    667,
    611,
    778,
    722,
    278,
    500,
    667,
    556,
    833,
    722,
    778,
    667,
    778,
    722,
    667,
    611,
    722,
    667,
    944,
    667,
    667,
    611,
    278,
    278,
    278,
    469,
    556,
    333,
    556,
    556,
    500,
    556,
    556,
    278,
    556,
    556,
    222,
    222,
    500,
    222,
    833,
    556,
    556,
    556,
    556,
    333,
    500,
    278,
    556,
    500,
    722,
    500,
    500,
    500,
    334,
    260,
    334,
    584,
)
_HELVETICA_BOLD_WIDTHS = (
    278,
    333,
    474,
    556,
    556,
    889,
    722,
    238,
    333,
    333,
    389,
    584,
    278,
    333,
    278,
    278,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    333,
    333,
    584,
    584,
    584,
    611,
    975,
    722,
    722,
    722,
    722,
    667,
    611,
    778,
    722,
    278,
    556,
    722,
    611,
    833,
    722,
    778,
    667,
    778,
    722,
    667,
    611,
    722,
    667,
    944,
    667,
    667,
    611,
    333,
    278,
    333,
    584,
    556,
    333,
    556,
    611,
    556,
    611,
    556,
    333,
    611,
    611,
    278,
    278,
    556,
    278,
    889,
    611,
    611,
    611,
    611,
    389,
    556,
    333,
    611,
    556,
    778,
    556,
    556,
    500,
    389,
    280,
    389,
    584,
)
_COURIER_WIDTH = 600

_REPORT_FILTER_SCRIPT = (
    "const input=document.getElementById('filter');"
    "input.addEventListener('input',()=>{const q=input.value.toLowerCase();"
    "document.querySelectorAll('.evidence').forEach(e=>{"
    "e.hidden=q&&!e.textContent.toLowerCase().includes(q)})});"
)


class ReportGenerator:
    def __init__(self, database: Database, settings: Settings) -> None:
        self.database = database
        self.settings = settings
        self.plugins = PluginManager(settings)
        self.plugins.load_enabled()

    def generate(
        self, investigation_id: str, format: str, output: str | Path | None = None
    ) -> dict[str, Any]:
        format = format.lower()
        if format not in FORMATS and format not in plugin_registry.report_formats:
            supported = {*FORMATS, *plugin_registry.report_formats}
            raise ValidationError(f"Report format must be one of: {', '.join(sorted(supported))}")
        investigation = self.database.get_investigation(investigation_id)
        report_id = str(uuid4())
        if output:
            destination = Path(output).expanduser()
            if destination.exists() and destination.is_dir():
                destination = destination / f"umbrasint-{investigation.id}.{format}"
        else:
            destination = (
                self.settings.database_path.parent
                / "reports"
                / f"umbrasint-{investigation.id}.{format}"
            )
        destination = destination.resolve()
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        try:
            with temporary.open("w", encoding="utf-8", newline="") as handle:
                if format == "json":
                    self._json(handle, investigation)
                elif format == "csv":
                    self._csv(handle, investigation)
                elif format == "html":
                    self._html(handle, investigation)
                elif format == "md":
                    self._markdown(handle, investigation)
                elif format == "pdf":
                    self._pdf(handle, investigation)
                else:
                    plugin_registry.report_formats[format](self.database, investigation, handle)
            os.replace(temporary, destination)
            with suppress(OSError):
                destination.chmod(0o600)
        finally:
            if temporary.exists():
                temporary.unlink()
        self.database.add_report(report_id, investigation.id, format, str(destination))
        return {
            "id": report_id,
            "investigation_id": investigation.id,
            "format": format,
            "path": str(destination),
            "size_bytes": destination.stat().st_size,
            "generated_at": isoformat(),
        }

    def _json(self, handle: TextIO, investigation: Investigation) -> None:
        self._write_json_value(
            handle,
            {
                "report_schema": "umbrasint.report.v1",
                "generated_at": isoformat(),
                "investigation": investigation.model_dump(mode="json"),
                "counts": self.database.counts(investigation.id),
                "providers": self.database.list_provider_runs(investigation.id),
                "entities": [
                    item.model_dump(mode="json")
                    for item in self.database.list_entities(investigation.id)
                ],
                "relationships": [
                    item.model_dump(mode="json")
                    for item in self.database.list_relationships(investigation.id)
                ],
            },
        )
        handle.write(',"evidence":[')
        first = True
        for item in self.database.iter_evidence(investigation.id):
            if not first:
                handle.write(",")
            handle.write(json_dumps(item.model_dump(mode="json")))
            first = False
        handle.write("]}\n")

    def _csv(self, handle: TextIO, investigation: Investigation) -> None:
        columns = (
            "record_type",
            "id",
            "investigation_id",
            "investigation_name",
            "target_type",
            "target_value",
            "status",
            "started_at",
            "completed_at",
            "module",
            "entity_type",
            "entity_value",
            "data_type",
            "value_json",
            "source",
            "source_url",
            "provider",
            "collected_at",
            "confidence",
            "verification_status",
            "data_origin",
            "metadata_json",
            "source_entity_id",
            "target_entity_id",
            "relationship_type",
            "evidence_id",
            "error",
        )
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        base = {
            "investigation_id": investigation.id,
            "investigation_name": investigation.name,
            "target_type": investigation.target_type,
            "target_value": investigation.target_value,
            "status": investigation.status.value,
            "started_at": investigation.started_at,
            "completed_at": investigation.completed_at,
            "module": investigation.metadata.get("module"),
        }
        writer.writerow(
            {
                **base,
                "record_type": "investigation",
                "id": investigation.id,
                "value_json": json_dumps(self.database.counts(investigation.id)),
                "metadata_json": json_dumps(investigation.metadata),
            }
        )
        for run in self.database.list_provider_runs(investigation.id):
            writer.writerow(
                {
                    **base,
                    "record_type": "provider_run",
                    "id": run.get("id"),
                    "provider": run.get("provider"),
                    "status": run.get("status"),
                    "error": run.get("error"),
                    "value_json": json_dumps(run),
                }
            )
        for entity in self.database.list_entities(investigation.id):
            writer.writerow(
                {
                    **base,
                    "record_type": "entity",
                    "id": entity.id,
                    "entity_type": entity.type,
                    "entity_value": entity.value,
                    "metadata_json": json_dumps(entity.metadata),
                }
            )
        for relation in self.database.list_relationships(investigation.id):
            writer.writerow(
                {
                    **base,
                    "record_type": "relationship",
                    "id": relation.id,
                    "source_entity_id": relation.source_entity_id,
                    "target_entity_id": relation.target_entity_id,
                    "relationship_type": relation.relationship_type,
                    "evidence_id": relation.evidence_id,
                    "confidence": relation.confidence,
                }
            )
        for item in self.database.iter_evidence(investigation.id):
            data = item.model_dump(mode="json")
            data["value_json"] = json_dumps(data.pop("value"))
            data["metadata_json"] = json_dumps(data.pop("metadata"))
            row = {**base, **data, "record_type": "evidence"}
            writer.writerow({key: row.get(key) for key in columns})

    def _markdown(self, handle: TextIO, investigation: Investigation) -> None:
        counts = self.database.counts(investigation.id)
        issues = investigation.metadata.get("issues") or []
        limitations = investigation.metadata.get("limitations") or []
        handle.write("# UMBRASINT investigation report\n\n")
        handle.write("> EVERY SHADOW LEAVES A TRACE.\n\n")
        handle.write("## Target\n\n")
        handle.write("| Field | Value |\n| --- | --- |\n")
        rows = (
            ("Name", investigation.name),
            ("Type", investigation.target_type),
            ("Value", investigation.target_value),
            ("Status", investigation.status.value),
            ("Profile", investigation.profile),
            ("Investigation ID", investigation.id),
            ("Started", investigation.started_at),
            ("Completed", investigation.completed_at),
        )
        for label, value in rows:
            handle.write(f"| {label} | {self._md(value)} |\n")
        handle.write("\n## Summary\n\n")
        handle.write("| Metric | Value |\n| --- | ---: |\n")
        for label, metric_value in (
            ("Evidence", counts["evidence"]),
            ("Entities", counts["entities"]),
            ("Relationships", counts["relationships"]),
            ("Provider runs", len(self.database.list_provider_runs(investigation.id))),
        ):
            handle.write(f"| {label} | {metric_value} |\n")
        handle.write("\n## Providers\n\n")
        runs = self.database.list_provider_runs(investigation.id)
        if runs:
            handle.write(
                "| Provider | Status | Target | Requests | Error |\n| --- | --- | --- | ---: | --- |\n"
            )
            for run in runs:
                handle.write(
                    f"| {self._md(run.get('provider'))} | {self._md(run.get('status'))} | "
                    f"{self._md(run.get('target'))} | {self._md(run.get('request_count'))} | "
                    f"{self._md(run.get('error') or '')} |\n"
                )
        else:
            handle.write("No provider runs were recorded.\n")
        handle.write("\n## Evidence\n\n")
        handle.write(
            "Observed, third-party, historical, inferred, and unverified records remain distinct. "
            "Confidence follows the documented source class; it is not a probability of maliciousness.\n\n"
        )
        evidence = list(self.database.iter_evidence(investigation.id))
        if not evidence:
            handle.write("No evidence records were stored.\n")
        for item in evidence:
            handle.write(
                f"### `{self._md(item.data_type)}` — {self._md(item.entity_type)}:{self._md(item.entity_value)}\n\n"
            )
            handle.write(f"- **Provider:** {self._md(item.provider)}\n")
            handle.write(f"- **Source:** {self._md(item.source)}\n")
            if item.source_url:
                handle.write(f"- **Source URL:** {self._md(item.source_url)}\n")
            handle.write(f"- **Collected:** {self._md(item.collected_at.isoformat())}\n")
            handle.write(f"- **Confidence:** {item.confidence:.2f} (source-class rule)\n")
            handle.write(f"- **Verification:** {self._md(item.verification_status.value)}\n")
            handle.write(f"- **Origin:** {self._md(item.data_origin.value)}\n\n")
            value = json.dumps(item.value, indent=2, ensure_ascii=False, default=str)
            if len(value) > 6000:
                value = (
                    value[:6000] + "\n… truncated in report; full value remains in the JSON export."
                )
            handle.write("~~~json\n" + value + "\n~~~\n\n")
        handle.write("## Relationships\n\n")
        entities = {item.id: item for item in self.database.list_entities(investigation.id)}
        relations = self.database.list_relationships(investigation.id)
        if relations:
            handle.write(
                "| Source | Relationship | Target | Evidence | Confidence |\n| --- | --- | --- | --- | ---: |\n"
            )
            for relation in relations:
                source = entities.get(relation.source_entity_id)
                target = entities.get(relation.target_entity_id)
                source_text = (
                    f"{source.type}:{source.value}" if source else relation.source_entity_id
                )
                target_text = (
                    f"{target.type}:{target.value}" if target else relation.target_entity_id
                )
                handle.write(
                    f"| {self._md(source_text)} | {self._md(relation.relationship_type)} | "
                    f"{self._md(target_text)} | `{self._md(relation.evidence_id)}` | "
                    f"{relation.confidence:.2f} |\n"
                )
        else:
            handle.write("No evidence-backed relationships were stored.\n")
        handle.write("\n## Errors and limitations\n\n")
        if issues:
            handle.write("### Recorded issues\n\n")
            for issue in issues:
                handle.write(
                    f"- **{self._md(issue.get('source'))}:** {self._md(issue.get('message'))} "
                    f"(`{self._md(issue.get('code'))}`)\n"
                )
            handle.write("\n")
        if limitations:
            handle.write("### Limitations\n\n")
            for limitation in dict.fromkeys(str(item) for item in limitations):
                handle.write(f"- {self._md(limitation)}\n")
        else:
            handle.write("No additional limitations were recorded.\n")
        handle.write(
            "\n---\n\nGenerated locally by UMBRASINT. No external scripts, fonts, images, or services are required by this report.\n"
        )

    def _pdf(self, handle: TextIO, investigation: Investigation) -> None:
        counts = self.database.counts(investigation.id)
        issues = investigation.metadata.get("issues") or []
        limitations = investigation.metadata.get("limitations") or []
        lines: list[tuple[str, str]] = []
        styles = {
            "title": ("F2", 18, 24),
            "heading": ("F2", 11.5, 16),
            "body": ("F1", 9.5, 12),
            "mono": ("F3", 8, 10),
        }

        def add(text: object, style: str = "body") -> None:
            clean = self._pdf_text(text)
            if not clean:
                lines.append(("", style))
                return
            font, size, _ = styles[style]
            for chunk in self._pdf_wrap(clean, font, size, PDF_TEXT_WIDTH):
                lines.append((chunk, style))

        add("UMBRASINT", "title")
        add("EVERY SHADOW LEAVES A TRACE.", "body")
        add("")
        add("Target", "heading")
        add(f"Name: {investigation.name}")
        add(f"Type: {investigation.target_type}    Value: {investigation.target_value}")
        add(f"Status: {investigation.status.value}    Profile: {investigation.profile}")
        add(f"Investigation ID: {investigation.id}")
        add(f"Started: {investigation.started_at}    Completed: {investigation.completed_at}")
        add("")
        add("Summary", "heading")
        add(
            f"Evidence: {counts['evidence']}    Entities: {counts['entities']}    "
            f"Relationships: {counts['relationships']}    "
            f"Provider runs: {len(self.database.list_provider_runs(investigation.id))}"
        )
        add("")
        add("Providers", "heading")
        runs = self.database.list_provider_runs(investigation.id)
        if not runs:
            add("No provider runs were recorded.")
        for run in runs:
            add(
                f"{run.get('provider')}: {run.get('status')} | target {run.get('target')} | "
                f"requests {run.get('request_count')} | {run.get('error') or 'no error'}"
            )
        add("")
        add("Evidence", "heading")
        add(
            "Confidence follows the documented source class and is not a probability of maliciousness."
        )
        for item in self.database.iter_evidence(investigation.id):
            add(f"{item.data_type} - {item.entity_type}:{item.entity_value}", "heading")
            add(
                f"Provider: {item.provider} | Source: {item.source} | "
                f"Confidence: {item.confidence:.2f} | Verification: {item.verification_status.value} | "
                f"Origin: {item.data_origin.value}"
            )
            if item.source_url:
                add(f"Source URL: {item.source_url}")
            add(f"Collected: {item.collected_at.isoformat()}")
            value = json.dumps(item.value, ensure_ascii=False, default=str)
            add(value[:2500] + (" ..." if len(value) > 2500 else ""), "mono")
            add("")
        add("Relationships", "heading")
        entities = {item.id: item for item in self.database.list_entities(investigation.id)}
        relations = self.database.list_relationships(investigation.id)
        if not relations:
            add("No evidence-backed relationships were stored.")
        for relation in relations:
            source = entities.get(relation.source_entity_id)
            target = entities.get(relation.target_entity_id)
            source_text = f"{source.type}:{source.value}" if source else relation.source_entity_id
            target_text = f"{target.type}:{target.value}" if target else relation.target_entity_id
            add(
                f"{source_text} --{relation.relationship_type}--> {target_text} | "
                f"evidence {relation.evidence_id} | confidence {relation.confidence:.2f}"
            )
        add("")
        add("Errors and limitations", "heading")
        if issues:
            for issue in issues:
                add(f"Issue [{issue.get('source')}]: {issue.get('message')} ({issue.get('code')})")
        if limitations:
            for limitation in dict.fromkeys(str(item) for item in limitations):
                add(f"Limitation: {limitation}")
        if not issues and not limitations:
            add("No additional issues or limitations were recorded.")
        add("")
        add("Generated locally by UMBRASINT. No external resources are required.", "body")

        pages: list[list[tuple[str, str]]] = []
        current: list[tuple[str, str]] = []
        y = 794.0
        for text, style in lines:
            _, size, leading = styles[style]
            if y - leading < 58:
                pages.append(current)
                current = []
                y = 794.0
            current.append((text, style))
            y -= leading
        if current or not pages:
            pages.append(current)

        objects: list[str] = [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
        ]
        page_refs: list[str] = []
        for index, page in enumerate(pages, start=1):
            page_object = len(objects) + 1
            content_object = page_object + 1
            page_refs.append(f"{page_object} 0 R")
            operations = ["BT"]
            y = 794.0
            for text, style in page:
                font, size, leading = styles[style]
                if text:
                    # Tm sets an absolute text position. Using Td here would
                    # accumulate offsets and push every line outside the page.
                    operations.append(
                        f"/{font} {size} Tf 1 0 0 1 48 {y:.2f} Tm ({self._pdf_escape(text)}) Tj"
                    )
                y -= leading
            operations.append(
                f"/F1 8 Tf 1 0 0 1 48 30 Tm (UMBRASINT - page {index} of {len(pages)}) Tj"
            )
            operations.append("ET")
            content = "\n".join(operations)
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_object} 0 R >>"
            )
            objects.append(f"<< /Length {len(content)} >>\nstream\n{content}\nendstream")
        objects[1] = f"<< /Type /Pages /Kids [{' '.join(page_refs)}] /Count {len(pages)} >>"
        document = "%PDF-1.4\n%UMBRASINT\n"
        offsets: list[int] = []
        for number, body in enumerate(objects, start=1):
            offsets.append(len(document))
            document += f"{number} 0 obj\n{body}\nendobj\n"
        xref_offset = len(document)
        document += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n"
        for offset in offsets:
            document += f"{offset:010d} 00000 n \n"
        document += (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        )
        handle.write(document)

    @staticmethod
    def _md(value: object) -> str:
        return " ".join(str(value if value is not None else "").split()).replace("|", "\\|")

    @staticmethod
    def _pdf_text_width(font: str, size: float, text: str) -> float:
        """Return the rendered width in points for an ASCII PDF string."""
        if font == "F3":
            return len(text) * _COURIER_WIDTH * size / 1000.0
        table = _HELVETICA_BOLD_WIDTHS if font == "F2" else _HELVETICA_WIDTHS
        total = 0
        for character in text:
            index = ord(character) - 32
            total += table[index] if 0 <= index < len(table) else 556
        return total * size / 1000.0

    @classmethod
    def _pdf_wrap(cls, text: str, font: str, size: float, max_width: float) -> list[str]:
        """Greedy word wrap using real font metrics, splitting long tokens."""
        if not text:
            return [""]
        lines: list[str] = []
        current = ""
        for word in text.split(" "):
            if not word:
                continue
            candidate = word if not current else f"{current} {word}"
            if cls._pdf_text_width(font, size, candidate) <= max_width:
                current = candidate
                continue
            if current:
                lines.append(current)
                current = ""
            if cls._pdf_text_width(font, size, word) <= max_width:
                current = word
                continue
            chunk = ""
            for character in word:
                if chunk and cls._pdf_text_width(font, size, chunk + character) > max_width:
                    lines.append(chunk)
                    chunk = character
                else:
                    chunk += character
            current = chunk
        if current or not lines:
            lines.append(current)
        return lines

    @staticmethod
    def _pdf_text(value: object) -> str:
        text = unicodedata.normalize("NFKD", str(value if value is not None else ""))
        return " ".join(text.encode("ascii", "replace").decode("ascii").split())

    @staticmethod
    def _pdf_escape(value: str) -> str:
        return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    def _html(self, handle: TextIO, investigation: Investigation) -> None:
        title = f"UMBRASINT · {investigation.name}"
        counts = self.database.counts(investigation.id)
        script_hash = base64.b64encode(
            hashlib.sha256(_REPORT_FILTER_SCRIPT.encode("utf-8")).digest()
        ).decode("ascii")
        csp = (
            "default-src 'none'; style-src 'unsafe-inline'; "
            f"script-src 'sha256-{script_hash}'; img-src data:; "
            "base-uri 'none'; form-action 'none'"
        )
        handle.write(
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"{csp}\">"
            f"<title>{html.escape(title)}</title><style>{_REPORT_CSS}</style></head><body>"
            "<header><div class='brand'>U M B R A S I N T</div>"
            "<div class='tagline'>EVERY SHADOW LEAVES A TRACE.</div></header><main>"
            f"<h1>{html.escape(investigation.name)}</h1>"
            f"<p class='target'>{html.escape(investigation.target_type)} · {html.escape(investigation.target_value)}</p>"
            "<section class='summary'>"
            f"<div><b>{counts['evidence']}</b><span>Evidence</span></div>"
            f"<div><b>{counts['entities']}</b><span>Entities</span></div>"
            f"<div><b>{counts['relationships']}</b><span>Relationships</span></div>"
            f"<div><b>{html.escape(investigation.status.value)}</b><span>Status</span></div></section>"
            "<section><h2>Collection</h2><dl>"
            f"<dt>Investigation ID</dt><dd>{html.escape(investigation.id)}</dd>"
            f"<dt>Started</dt><dd>{html.escape(str(investigation.started_at))}</dd>"
            f"<dt>Completed</dt><dd>{html.escape(str(investigation.completed_at))}</dd>"
            f"<dt>Profile</dt><dd>{html.escape(investigation.profile)}</dd>"
            "</dl></section>"
        )
        limitations = investigation.metadata.get("limitations", [])
        issues = investigation.metadata.get("issues", [])
        if issues:
            handle.write("<section><h2>Errors and partial failures</h2><ul>")
            for issue in issues:
                handle.write(
                    f"<li><b>{html.escape(str(issue.get('source')))}</b>: "
                    f"{html.escape(str(issue.get('message')))} "
                    f"<code>{html.escape(str(issue.get('code')))}</code></li>"
                )
            handle.write("</ul></section>")
        if limitations:
            handle.write("<section><h2>Limitations</h2><ul>")
            for limitation in dict.fromkeys(str(item) for item in limitations):
                handle.write(f"<li>{html.escape(limitation)}</li>")
            handle.write("</ul></section>")
        handle.write(
            "<section><h2>Evidence</h2><p>Observed, third-party, historical, inferred, and unverified data remain distinct. Confidence follows the documented source class; it is not a probability of maliciousness.</p>"
            "<label class='search'>Filter evidence <input id='filter' type='search' placeholder='domain, provider, data type…'></label>"
            "<div id='evidence'>"
        )
        for item in self.database.iter_evidence(investigation.id):
            self._html_evidence(handle, item)
        handle.write(
            "</div></section><section><h2>Relationships</h2><div class='table-wrap'><table><thead><tr><th>Source entity</th><th>Relationship</th><th>Target entity</th><th>Evidence reference</th></tr></thead><tbody>"
        )
        entities = {item.id: item for item in self.database.list_entities(investigation.id)}
        for relation in self.database.list_relationships(investigation.id):
            source = entities.get(relation.source_entity_id)
            target = entities.get(relation.target_entity_id)
            source_text = f"{source.type}:{source.value}" if source else relation.source_entity_id
            target_text = f"{target.type}:{target.value}" if target else relation.target_entity_id
            handle.write(
                f"<tr><td>{html.escape(source_text)}</td><td>{html.escape(relation.relationship_type)}</td>"
                f"<td>{html.escape(target_text)}</td><td><code>{html.escape(relation.evidence_id)}</code></td></tr>"
            )
        handle.write(
            "</tbody></table></div></section><footer>Generated locally by UMBRASINT. No external scripts, fonts, images, or services are used by this report.</footer></main>"
            f"<script>{_REPORT_FILTER_SCRIPT}</script></body></html>"
        )

    @staticmethod
    def _html_evidence(handle: TextIO, item: Evidence) -> None:
        source_link = ""
        if item.source_url and item.source_url.startswith(("https://", "http://")):
            # External links are inert until the reader explicitly chooses to open them.
            source_link = f" · <a rel='noreferrer noopener' href='{html.escape(item.source_url, quote=True)}'>source</a>"
        handle.write(
            f"<details class='evidence'><summary><span class='kind'>{html.escape(item.data_type)}</span> "
            f"{html.escape(item.entity_type)}:{html.escape(item.entity_value)} "
            f"<span class='badge'>{html.escape(item.verification_status.value)}</span></summary>"
            "<div class='evidence-body'><dl>"
            f"<dt>Provider</dt><dd>{html.escape(item.provider)}{source_link}</dd>"
            f"<dt>Collected</dt><dd>{html.escape(item.collected_at.isoformat())}</dd>"
            f"<dt>Origin</dt><dd>{html.escape(item.data_origin.value)}</dd>"
            f"<dt>Confidence</dt><dd>{item.confidence:.2f} (source-class rule)</dd>"
            "</dl><h4>Value</h4><pre>"
            + html.escape(json.dumps(item.value, indent=2, ensure_ascii=False, default=str))
            + "</pre><h4>Metadata</h4><pre>"
            + html.escape(json.dumps(item.metadata, indent=2, ensure_ascii=False, default=str))
            + "</pre></div></details>"
        )

    @staticmethod
    def _write_json_value(handle: TextIO, value: dict[str, Any]) -> None:
        text = json_dumps(value)
        handle.write(text[:-1] if text.endswith("}") else text)


_REPORT_CSS = """
:root{color-scheme:dark;--bg:#070b12;--surface:#0e1624;--line:#20314a;--text:#e8eef7;--muted:#9babc0;--blue:#69a9ff;--cyan:#61d4df}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace}header{padding:28px max(20px,calc((100% - 1180px)/2));border-bottom:1px solid var(--line);background:#090f1a}.brand{font-size:20px;font-weight:800;letter-spacing:.12em;color:var(--blue)}.tagline{color:var(--muted);font-size:11px;letter-spacing:.12em;margin-top:6px}main{max-width:1180px;margin:auto;padding:28px 20px}h1{font-size:26px;margin-bottom:4px}h2{font-size:18px;margin-top:34px;border-bottom:1px solid var(--line);padding-bottom:9px}.target{color:var(--cyan)}section{margin:20px 0}.summary{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.summary div{background:var(--surface);border:1px solid var(--line);padding:16px}.summary b{display:block;font-size:20px;color:var(--blue)}.summary span,dt{color:var(--muted)}dl{display:grid;grid-template-columns:160px 1fr;gap:6px 14px}dd{margin:0;overflow-wrap:anywhere}.evidence{background:var(--surface);border:1px solid var(--line);margin:8px 0}summary{cursor:pointer;padding:12px;overflow-wrap:anywhere}.kind{color:var(--blue);font-weight:700}.badge{float:right;color:var(--cyan);font-size:11px}.evidence-body{padding:0 14px 14px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#080d16;border:1px solid var(--line);padding:12px;max-height:480px;overflow:auto}.search{display:block;margin:14px 0}input{width:100%;margin-top:6px;background:#080d16;color:var(--text);border:1px solid var(--line);padding:10px;font:inherit}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse}td,th{text-align:left;border-bottom:1px solid var(--line);padding:9px;vertical-align:top;overflow-wrap:anywhere}a{color:var(--blue)}code{font-size:11px}footer{margin-top:40px;padding-top:18px;border-top:1px solid var(--line);color:var(--muted)}@media(max-width:650px){.summary{grid-template-columns:repeat(2,1fr)}dl{grid-template-columns:1fr}dt{margin-top:8px}.badge{float:none;display:block}}@media print{body{background:white;color:black}.evidence{break-inside:avoid}pre{max-height:none}.search{display:none}}
"""
