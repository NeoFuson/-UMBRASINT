"""Concrete investigation and provider commands registered on the main CLI."""

from __future__ import annotations

import asyncio
import json
from contextlib import suppress
from pathlib import Path
from typing import Any

import typer
from rich.panel import Panel
from rich.table import Table

from umbrasint.cli.main import app, investigations_app
from umbrasint.cli.output import console, emit, state_of, status
from umbrasint.core.http import HttpService
from umbrasint.core.models import InvestigationStatus
from umbrasint.core.orchestrator import OrchestrationResult, Orchestrator
from umbrasint.core.settings import Profile, load_settings, save_settings
from umbrasint.correlation.engine import CorrelationEngine
from umbrasint.modules.graph.service import GraphService
from umbrasint.plugins import PluginManager
from umbrasint.providers.registry import PROVIDER_CLASSES, ProviderRegistry
from umbrasint.reports import ReportGenerator
from umbrasint.storage import Database
from umbrasint.utils.validation import detect_indicator

sources_app = typer.Typer(help="Inspect, test, enable, and disable intelligence providers.")
scan_app = typer.Typer(help="Run an investigation using the shared application core.")
plugins_app = typer.Typer(help="Discover and explicitly enable installed Python plugins.")
app.add_typer(sources_app, name="sources")
app.add_typer(scan_app, name="scan")
app.add_typer(plugins_app, name="plugins")


def _run(
    ctx: typer.Context,
    module: str,
    target: str,
    *,
    investigation: str | None,
    profile: Profile | None,
    providers: list[str] | None,
    local_only: bool,
    consent_external: bool = False,
    options: dict[str, Any] | None = None,
) -> None:
    settings = load_settings()
    if local_only:
        settings.privacy.local_only = True

    def progress(_event: str, message: str) -> None:
        status(ctx, f"[dim]{message}[/dim]")

    with Database(settings.database_path) as database:
        outcome = asyncio.run(
            Orchestrator(settings, database).run(
                module,
                target,
                name=investigation,
                profile=profile,
                providers=providers,
                active_submission_consent=consent_external,
                options=options,
                progress=progress,
                timeout=state_of(ctx).timeout,
            )
        )
    _render_outcome(ctx, outcome)
    if outcome.investigation.status is InvestigationStatus.TIMED_OUT:
        raise typer.Exit(124)


def _render_outcome(ctx: typer.Context, outcome: OrchestrationResult) -> None:
    if state_of(ctx).json_output:
        emit(ctx, outcome.as_dict())
        return
    investigation = outcome.investigation
    color = "green" if investigation.status.value == "completed" else "yellow"
    console.print(
        Panel(
            f"ID: [cyan]{investigation.id}[/cyan]\nTarget: [bold]{investigation.target_value}[/bold]\n"
            f"Status: [{color}]{investigation.status.value}[/{color}]\n"
            f"Evidence: {outcome.counts['evidence']} · Entities: {outcome.counts['entities']} · "
            f"Relationships: {outcome.counts['relationships']}",
            title=f"UMBRASINT / {outcome.result.module}",
            border_style=color,
        )
    )
    table = Table(title="Evidence preview", show_lines=False)
    table.add_column("Entity", overflow="fold")
    table.add_column("Type", style="cyan")
    table.add_column("Observed value", overflow="fold", max_width=60)
    table.add_column("Source", style="dim")
    for item in outcome.result.evidence[:60]:
        value = json.dumps(item.value, ensure_ascii=False, default=str)
        table.add_row(
            f"{item.entity_type}:{item.entity_value}",
            item.data_type,
            value,
            item.provider,
        )
    if outcome.result.evidence:
        console.print(table)
        if len(outcome.result.evidence) > 60:
            console.print(
                "[dim]Preview limited to 60 items; use JSON output or reports for complete evidence.[/dim]"
            )
    else:
        console.print("[yellow]No evidence collected. Review issues and provider status.[/yellow]")
    for issue in outcome.result.issues:
        console.print(f"[yellow]{issue.source}:[/yellow] {issue.message} [{issue.code}]")
    for limitation in dict.fromkeys(outcome.result.limitations):
        console.print(f"[dim]Limitation: {limitation}[/dim]")


def investigation_options(
    investigation: str | None = None,
    profile: Profile | None = None,
    provider: list[str] | None = None,
    local_only: bool = False,
) -> dict[str, Any]:
    return {
        "investigation": investigation,
        "profile": profile,
        "providers": provider,
        "local_only": local_only,
    }


@app.command()
def domain(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(
        None, "--investigation", "-i", help="Investigation name."
    ),
    profile: Profile | None = typer.Option(None, help="Resource profile override."),
    provider: list[str] | None = typer.Option(
        None, "--provider", help="Use only selected external providers (repeatable)."
    ),
    local_only: bool = typer.Option(False, "--local-only", help="Disable all network collection."),
    no_http: bool = typer.Option(False, "--no-http", help="Skip direct HTTPS observation."),
    consent_external: bool = typer.Option(
        False,
        "--consent-external",
        help="Consent to providers that may scan/share queried indicators.",
    ),
) -> None:
    """Collect DNS, web, RDAP, and public Certificate Transparency intelligence."""
    _run(
        ctx,
        "domain",
        target,
        **investigation_options(investigation, profile, provider, local_only),
        consent_external=consent_external,
        options={"inspect_http": not no_http},
    )


@app.command()
def dns(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    """Observe DNS records, SPF, DMARC, and DNSSEC indicators."""
    _run(ctx, "dns", target, **investigation_options(investigation, profile, local_only=local_only))


@app.command()
def certificate(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
    no_tls: bool = typer.Option(False, "--no-tls", help="Skip the live leaf observation."),
) -> None:
    """Inspect Certificate Transparency identities and the live TLS leaf."""
    _run(
        ctx,
        "certificate",
        target,
        **investigation_options(investigation, profile, provider, local_only),
        options={"inspect_tls": not no_tls},
    )


@app.command()
def subdomain(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    """Discover bounded public subdomain candidates and confirm live DNS."""
    _run(
        ctx,
        "subdomain",
        target,
        **investigation_options(investigation, profile, provider, local_only),
    )


@app.command()
def ip(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
    consent_external: bool = typer.Option(False, "--consent-external"),
) -> None:
    """Collect IP registration, routing, and reverse-DNS intelligence."""
    _run(
        ctx,
        "ip",
        target,
        **investigation_options(investigation, profile, provider, local_only),
        consent_external=consent_external,
    )


@scan_app.command("domain")
def scan_domain(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None, "--profile"),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
    no_http: bool = typer.Option(False, "--no-http"),
    consent_external: bool = typer.Option(False, "--consent-external"),
) -> None:
    _run(
        ctx,
        "domain",
        target,
        **investigation_options(investigation, profile, provider, local_only),
        consent_external=consent_external,
        options={"inspect_http": not no_http},
    )


@scan_app.command("dns")
def scan_dns(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None, "--profile"),
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    _run(ctx, "dns", target, **investigation_options(investigation, profile, local_only=local_only))


@scan_app.command("ip")
def scan_ip(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None, "--profile"),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
    consent_external: bool = typer.Option(False, "--consent-external"),
) -> None:
    _run(
        ctx,
        "ip",
        target,
        **investigation_options(investigation, profile, provider, local_only),
        consent_external=consent_external,
    )


@app.command()
def username(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    """Check exact public username references without making identity claims."""
    _run(
        ctx,
        "username",
        target,
        **investigation_options(investigation, profile, provider, local_only),
    )


@app.command()
def email(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
    consent_external: bool = typer.Option(False, "--consent-external"),
) -> None:
    """Analyze email syntax and domain DNS configuration; never probe mailboxes."""
    _run(
        ctx,
        "email",
        target,
        **investigation_options(investigation, profile, provider, local_only),
        consent_external=consent_external,
    )


@app.command()
def url(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
    no_http: bool = typer.Option(
        False, "--no-http", help="Skip direct public HTTP/TLS observation."
    ),
    submit_urlscan: bool = typer.Option(
        False,
        "--submit-urlscan",
        help="Ask urlscan to visit the URL; requires consent and an API key.",
    ),
    urlscan_visibility: str = typer.Option(
        "private",
        "--urlscan-visibility",
        help="private, unlisted, or public; explicit for every submission.",
    ),
    consent_external: bool = typer.Option(
        False,
        "--consent-external",
        help="Consent to active external scanning/sharing. urlscan history search is keyless and needs no consent.",
    ),
) -> None:
    """Inspect a public URL safely and optionally query external reputation providers."""
    if urlscan_visibility not in {"private", "unlisted", "public"}:
        raise typer.BadParameter("urlscan visibility must be private, unlisted, or public")
    if submit_urlscan and not consent_external:
        raise typer.BadParameter("--submit-urlscan requires --consent-external")
    _run(
        ctx,
        "url",
        target,
        **investigation_options(investigation, profile, provider, local_only),
        consent_external=consent_external,
        options={
            "inspect_http": not no_http,
            "submit_urlscan": submit_urlscan,
            "urlscan_visibility": urlscan_visibility,
        },
    )


@app.command()
def metadata(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
) -> None:
    """Analyze a supplied local file without executing or uploading it."""
    _run(
        ctx,
        "metadata",
        target,
        **investigation_options(investigation, profile),
        options={"file_path": target},
    )


@app.command()
def organization(
    ctx: typer.Context,
    target: str,
    domain_hint: str | None = typer.Option(
        None, "--domain", help="Independently known official domain."
    ),
    github_hint: str | None = typer.Option(
        None, "--github", help="Exact known GitHub organization login."
    ),
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
    no_http: bool = typer.Option(False, "--no-http"),
    consent_external: bool = typer.Option(False, "--consent-external"),
) -> None:
    """Investigate public organizational infrastructure with explicit association hints."""
    _run(
        ctx,
        "organization",
        target,
        **investigation_options(investigation, profile, provider, local_only),
        consent_external=consent_external,
        options={
            "organization_domain": domain_hint,
            "organization_github": github_hint,
            "inspect_http": not no_http,
        },
    )


@app.command()
def asn(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    """Collect autonomous-system registration and routing intelligence."""
    _run(ctx, "asn", target, **investigation_options(investigation, profile, provider, local_only))


@app.command()
def cve(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    """Match a CVE against the cached CISA Known Exploited Vulnerabilities catalog."""
    _run(ctx, "cve", target, **investigation_options(investigation, profile, local_only=local_only))


@app.command()
def phone(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
) -> None:
    """Parse an international phone number with offline libphonenumber metadata."""
    _run(
        ctx,
        "phone",
        target,
        **investigation_options(investigation, profile),
    )


@app.command()
def hash(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    """Look up public malware metadata for an MD5, SHA-1, SHA-256, or SHA-512 digest."""
    _run(ctx, "hash", target, **investigation_options(investigation, profile, provider, local_only))


@app.command()
def investigate(
    ctx: typer.Context,
    target: str,
    module: str | None = typer.Option(
        None,
        "--module",
        "-m",
        help="Override automatic indicator detection.",
    ),
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
    consent_external: bool = typer.Option(False, "--consent-external"),
) -> None:
    """Detect the indicator type and run the matching module in one step."""
    detection = detect_indicator(target)
    selected = (module or detection.module).strip().lower()
    if selected not in Orchestrator.available_modules():
        raise typer.BadParameter(
            f"Unknown module '{selected}'. Available: {', '.join(Orchestrator.available_modules())}"
        )
    if not state_of(ctx).json_output:
        console.print(
            f"[dim]Detected[/dim] [bold]{detection.label}[/bold] [dim]→[/dim] "
            f"[cyan]{selected}[/cyan]"
        )
    _run(
        ctx,
        selected,
        target,
        **investigation_options(investigation, profile, provider, local_only),
        consent_external=consent_external,
    )


@scan_app.command("web")
def scan_web(
    ctx: typer.Context,
    target: str,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    profile: Profile | None = typer.Option(None, "--profile"),
    provider: list[str] | None = typer.Option(None, "--provider"),
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    """Query historical public web archives without initiating new captures."""
    _run(ctx, "web", target, **investigation_options(investigation, profile, provider, local_only))


@sources_app.callback(invoke_without_command=True)
def sources_default(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        sources_list(ctx)


@sources_app.command("list")
def sources_list(ctx: typer.Context) -> None:
    """List provider capabilities without making network requests."""
    settings = load_settings()
    limits = settings.limits()
    http = HttpService(limits)  # Metadata inspection does not open an HTTP client.
    registry = ProviderRegistry(settings, http)
    metadata = registry.metadata()
    if state_of(ctx).json_output:
        emit(ctx, metadata)
        return
    table = Table(title="Intelligence sources")
    for name in ("Provider", "Targets", "Enabled", "Key", "Purpose"):
        table.add_column(name)
    for item in metadata:
        table.add_row(
            item["name"],
            ", ".join(item["supported_targets"]),
            "yes" if item["enabled"] else "no",
            "required"
            if item["requires_api_key"]
            else ("present" if item["key_present"] else "optional"),
            item["description"],
        )
    console.print(table)


@sources_app.command("info")
def sources_info(ctx: typer.Context, provider: str) -> None:
    """Show provider documentation, authentication, and target support."""
    settings = load_settings()
    registry = ProviderRegistry(settings, HttpService(settings.limits()))
    metadata = registry.get(provider).get_metadata()
    emit(
        ctx,
        metadata,
        rendered=Panel(json.dumps(metadata, indent=2), title=metadata["display_name"]),
    )


@sources_app.command("test")
def sources_test(ctx: typer.Context, providers: list[str] | None = typer.Argument(None)) -> None:
    """Run target-free health checks against explicitly selected or configured providers."""
    settings = load_settings()

    async def checks() -> list[dict[str, Any]]:
        async with HttpService(settings.limits()) as http:
            return await ProviderRegistry(settings, http).healthchecks(providers)

    results = asyncio.run(checks())
    if state_of(ctx).json_output:
        emit(ctx, results)
    else:
        table = Table(title="Provider health (live target-free requests)")
        table.add_column("Provider")
        table.add_column("Status")
        table.add_column("Detail")
        for item in results:
            detail = (
                item.get("detail")
                or f"HTTP {item.get('http_status')}; {item.get('latency_ms', '?')} ms"
            )
            table.add_row(item["provider"], item["status"], str(detail))
        console.print(table)
    if any(item["status"] == "failed" for item in results):
        raise typer.Exit(5)


@sources_app.command("status")
def sources_status(ctx: typer.Context) -> None:
    """Show provider health from real local runs; makes no network requests."""
    settings = load_settings()
    registry = ProviderRegistry(settings, HttpService(settings.limits()))
    metadata = registry.metadata()
    with Database(settings.database_path) as database:
        health = database.list_provider_health()
    rows = [{**item, "health": health.get(item["name"])} for item in metadata]
    if state_of(ctx).json_output:
        emit(ctx, rows)
        return
    table = Table(title="Provider health (last local run, not a live probe)")
    for name in ("Provider", "Enabled", "Last status", "Failures", "Last success", "Last error"):
        table.add_column(name)
    for item in rows:
        entry = item["health"] or {}
        table.add_row(
            item["name"],
            "yes" if item["enabled"] else "no",
            entry.get("last_status") or "never run",
            str(entry.get("consecutive_failures", 0)),
            entry.get("last_success_at") or "-",
            entry.get("last_error") or "-",
        )
    console.print(table)


@sources_app.command("enable")
def sources_enable(ctx: typer.Context, provider: str) -> None:
    """Enable a provider; required keys remain separately configurable."""
    _set_provider(ctx, provider, True)


@sources_app.command("disable")
def sources_disable(ctx: typer.Context, provider: str) -> None:
    """Disable a provider without deleting its credentials or cached evidence."""
    _set_provider(ctx, provider, False)


def _set_provider(ctx: typer.Context, provider: str, enabled: bool) -> None:
    available = set(PROVIDER_CLASSES)
    from umbrasint.plugins import plugin_registry

    available.update(plugin_registry.providers)
    if provider not in available:
        raise typer.BadParameter(f"Unknown provider '{provider}'")
    settings = load_settings()
    settings.providers[provider] = enabled
    save_settings(settings)
    emit(
        ctx,
        {"provider": provider, "enabled": enabled},
        rendered=f"{provider}: {'enabled' if enabled else 'disabled'}",
    )


@plugins_app.callback(invoke_without_command=True)
def plugins_default(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        plugins_list(ctx)


@plugins_app.command("list")
def plugins_list(ctx: typer.Context) -> None:
    """List installed plugin entry points and whether each is explicitly enabled."""
    settings = load_settings()
    items = PluginManager(settings).discover()
    if state_of(ctx).json_output:
        emit(ctx, items)
        return
    table = Table(title="Installed plugins")
    for column in ("ID", "Version", "API", "Enabled", "Status", "Detail"):
        table.add_column(column)
    for item in items:
        metadata = item.get("metadata") or {}
        table.add_row(
            item["id"],
            str(metadata.get("version", item.get("distribution_version", "unknown"))),
            str(metadata.get("api_version", "-")),
            "yes" if item["enabled"] else "no",
            item["status"],
            str(item.get("detail") or ""),
        )
    console.print(
        table
        if items
        else "[dim]No plugins installed. Plugins are third-party code and are never loaded unless enabled.[/dim]"
    )


@plugins_app.command("enable")
def plugins_enable(ctx: typer.Context, plugin_id: str) -> None:
    """Explicitly enable an installed plugin entry point by its exact identifier."""
    _set_plugin(ctx, plugin_id, True)


@plugins_app.command("disable")
def plugins_disable(ctx: typer.Context, plugin_id: str) -> None:
    """Disable a plugin; its code is not imported on the next run."""
    _set_plugin(ctx, plugin_id, False)


def _set_plugin(ctx: typer.Context, plugin_id: str, enabled: bool) -> None:
    settings = load_settings()
    manager = PluginManager(settings)
    installed = {item["id"] for item in manager.discover()}
    if plugin_id not in installed:
        raise typer.BadParameter(
            f"No installed plugin entry point named '{plugin_id}'. Run 'umbra plugins list'."
        )
    enabled_ids = [item for item in settings.plugins.enabled if item != plugin_id]
    if enabled:
        enabled_ids.append(plugin_id)
    settings.plugins.enabled = enabled_ids
    save_settings(settings)
    state = PluginManager(settings).discover()
    record = next((item for item in state if item["id"] == plugin_id), {})
    emit(
        ctx,
        {"plugin": plugin_id, "enabled": enabled, "status": record.get("status")},
        rendered=f"{plugin_id}: {'enabled' if enabled else 'disabled'} ({record.get('status', 'unknown')})",
    )


@investigations_app.command("evidence")
def investigations_evidence(
    ctx: typer.Context,
    investigation_id: str,
    limit: int = typer.Option(100, min=1, max=5000),
    offset: int = typer.Option(0, min=0),
    entity_type: str | None = typer.Option(None),
    query: str | None = typer.Option(None),
) -> None:
    """Browse stored evidence with pagination and optional filters."""
    settings = load_settings()
    with Database(settings.database_path) as database:
        resolved = database.get_investigation(investigation_id)
        items = database.list_evidence(
            resolved.id, limit=limit, offset=offset, entity_type=entity_type, query=query
        )
    if state_of(ctx).json_output:
        emit(ctx, items)
        return
    table = Table(title=f"Evidence / {resolved.id[:8]} / offset {offset}")
    for column in ("Entity", "Data type", "Value", "Origin", "Confidence"):
        table.add_column(column)
    for item in items:
        table.add_row(
            f"{item.entity_type}:{item.entity_value}",
            item.data_type,
            json.dumps(item.value, default=str)[:500],
            item.verification_status.value,
            f"{item.confidence:.2f}",
        )
    console.print(table)


@investigations_app.command("resume")
def investigations_resume(ctx: typer.Context, investigation_id: str) -> None:
    """Run the same module again and append newly collected observations."""
    settings = load_settings()
    with Database(settings.database_path) as database:
        stored = database.get_investigation(investigation_id)
        module = stored.metadata.get("module", stored.target_type)
        outcome = asyncio.run(
            Orchestrator(settings, database).run(
                module,
                stored.target_value,
                resume_id=stored.id,
                progress=lambda _event, message: status(ctx, message),
                timeout=state_of(ctx).timeout,
            )
        )
    _render_outcome(ctx, outcome)
    if outcome.investigation.status is InvestigationStatus.TIMED_OUT:
        raise typer.Exit(124)


@app.command()
def graph(
    ctx: typer.Context,
    investigation: str = typer.Option("latest", "--investigation", "-i"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    max_nodes: int = typer.Option(2000, "--max-nodes", min=1, max=10000),
) -> None:
    """Export an evidence-backed relationship graph as JSON."""
    settings = load_settings()
    with Database(settings.database_path) as database:
        document = GraphService(database).export(investigation, max_nodes=max_nodes)
    if output:
        destination = output.expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        temporary.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        temporary.replace(destination)
        with suppress(OSError):
            destination.chmod(0o600)
        emit(
            ctx,
            {
                "path": str(destination),
                "nodes": len(document["nodes"]),
                "edges": len(document["edges"]),
                "truncated": document["truncated"],
            },
            rendered=f"Graph written to {destination}",
        )
        return
    if state_of(ctx).json_output:
        emit(ctx, document)
        return
    nodes = {item["id"]: item for item in document["nodes"]}
    table = Table(title=f"Relationship graph · {len(nodes)} nodes · {len(document['edges'])} edges")
    table.add_column("Source")
    table.add_column("Relationship", style="cyan")
    table.add_column("Target")
    table.add_column("Evidence", style="dim")
    for edge in document["edges"]:
        source = nodes[edge["source"]]
        target = nodes[edge["target"]]
        table.add_row(
            f"{source['type']}:{source['value']}",
            edge["relationship"],
            f"{target['type']}:{target['value']}",
            edge["evidence_id"][:8],
        )
    console.print(table if document["edges"] else "[dim]No relationships recorded.[/dim]")


@app.command()
def report(
    ctx: typer.Context,
    investigation: str | None = typer.Option(None, "--investigation", "-i"),
    latest: bool = typer.Option(False, "--latest", help="Report on the newest investigation."),
    format: str = typer.Option("json", "--format", "-f", help="json, csv, html, md, or pdf."),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Generate a local JSON, CSV, Markdown, PDF, or self-contained HTML report."""
    if latest and investigation:
        raise typer.BadParameter("Use either --latest or --investigation, not both")
    selected = "latest" if latest or not investigation else investigation
    settings = load_settings()
    with Database(settings.database_path) as database:
        result = ReportGenerator(database, settings).generate(selected, format, output)
    emit(
        ctx,
        result,
        rendered=Panel(
            f"Format: {result['format']}\nPath: {result['path']}\nSize: {result['size_bytes']} bytes",
            title="Report generated",
            border_style="green",
        ),
    )


@app.command()
def web(
    ctx: typer.Context,
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address; loopback by default."),
    port: int = typer.Option(8787, "--port", min=1, max=65535),
    allow_remote: bool = typer.Option(
        False, "--allow-remote", help="Permit a non-loopback bind; a token is generated."
    ),
    token: str | None = typer.Option(
        None, "--token", envvar="UMBRA_WEB_TOKEN", help="Bearer token for API access."
    ),
    open_browser: bool = typer.Option(False, "--open", help="Open the local UI in a browser."),
) -> None:
    """Start the optional local web console explicitly; it never starts automatically."""
    import os
    import webbrowser

    from umbrasint.web.security import WebGuard

    settings = load_settings()
    guard = WebGuard(
        host=host, allow_remote=allow_remote, token=token or os.environ.get("UMBRA_WEB_TOKEN")
    )
    if guard.remote:
        console.print(
            Panel(
                "The web console is bound to a non-loopback address. Anyone who can reach this port "
                "and knows the bearer token can read stored evidence and start investigations.\n"
                "Use a trusted network, a firewall, and TLS termination in front of this server.",
                title="[yellow]Remote bind warning[/yellow]",
                border_style="yellow",
            )
        )
        console.print(f"Bearer token: [bold]{guard.token}[/bold]")
    try:
        import uvicorn
    except ImportError as exc:
        raise typer.BadParameter(
            "Web dependencies are not installed. Run: pip install 'umbrasint[web]'"
        ) from exc
    from umbrasint.web.app import create_app

    application = create_app(
        settings,
        host=guard.host,
        allow_remote=guard.allow_remote,
        token=guard.token,
    )
    url = guard.public_base(port)
    console.print(f"UMBRASINT web console: [cyan]{url}[/cyan]")
    if guard.wildcard:
        console.print(
            "[yellow]Bound to all interfaces.[/yellow] Replace 127.0.0.1 with this machine's "
            "address when connecting from another device."
        )
    console.print("[dim]Press Ctrl+C to stop. No telemetry and no automatic uploads.[/dim]")
    if open_browser:
        webbrowser.open(url)
    uvicorn.run(application, host=guard.host, port=port, log_level="info", access_log=False)


@investigations_app.command("compare")
def investigations_compare(ctx: typer.Context, first_id: str, second_id: str) -> None:
    """Compare evidence signatures from two investigations without claiming causality."""
    settings = load_settings()
    with Database(settings.database_path) as database:
        first = database.get_investigation(first_id)
        second = database.get_investigation(second_id)
        result = CorrelationEngine(database).compare(first.id, second.id)
    emit(
        ctx, result, rendered=Panel(json.dumps(result, indent=2), title="Investigation comparison")
    )


@investigations_app.command("export")
def investigations_export(
    ctx: typer.Context,
    investigation_id: str,
    format: str = typer.Option("json", "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Export one stored investigation in a supported report format."""
    settings = load_settings()
    with Database(settings.database_path) as database:
        result = ReportGenerator(database, settings).generate(investigation_id, format, output)
    emit(ctx, result, rendered=f"Report written to {result['path']}")
