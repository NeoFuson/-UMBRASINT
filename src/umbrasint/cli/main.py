"""UMBRASINT's primary command-line interface."""

from __future__ import annotations

import importlib.util
import json
import sys
from typing import Any

import typer

try:  # Typer 0.29+ vendors Click; older releases depend on the standalone package.
    from typer._click.exceptions import UsageError as ClickUsageError
except ImportError:  # pragma: no cover - compatibility with older Typer releases
    from click.exceptions import UsageError as ClickUsageError  # type: ignore[assignment]

from rich.panel import Panel
from rich.table import Table

from umbrasint import __version__
from umbrasint.cli.banner import BANNER, COMPACT_BANNER, TAGLINE
from umbrasint.cli.output import AppState, console, emit, err_console, state_of
from umbrasint.core.exceptions import UmbraError
from umbrasint.core.platform import detect_platform, platform_summary
from umbrasint.core.settings import (
    PROFILES,
    Profile,
    config_path,
    load_settings,
    save_settings,
)
from umbrasint.security.credentials import CredentialStore
from umbrasint.storage.database import Database

_last_state: AppState | None = None


def _active_state() -> AppState | None:
    """Return the state captured by the main callback, if it has run yet."""
    return _last_state


def _json_requested(argv: list[str] | None = None) -> bool:
    state = _active_state()
    if state is not None:
        return state.json_output
    if argv is None:
        argv = sys.argv[1:]
    return "--json" in argv


def _invocation_argv(args: tuple[Any, ...], kwargs: dict[str, Any]) -> list[str] | None:
    """Return explicitly supplied CLI arguments, if any, for pre-parse detection."""
    candidate = kwargs.get("args")
    if candidate is None and args:
        candidate = args[0]
    if isinstance(candidate, (list, tuple)):
        return [str(item) for item in candidate]
    return None


def _emit_error_json(
    code: str,
    message: str,
    *,
    hint: str | None = None,
    exit_code: int = 1,
) -> None:
    payload: dict[str, Any] = {"error": message, "code": code, "exit_code": exit_code}
    if hint:
        payload["hint"] = hint
    typer.echo(json.dumps(payload, ensure_ascii=False, default=str))


class UmbraTyper(typer.Typer):
    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        global _last_state
        _last_state = None
        json_requested = _json_requested(_invocation_argv(args, kwargs))
        call_kwargs = dict(kwargs)
        if json_requested:
            # Let usage errors propagate so they can be rendered as one JSON
            # document on stdout instead of Click's human-readable stderr text.
            call_kwargs["standalone_mode"] = False
        try:
            result = super().__call__(*args, **call_kwargs)
            if (
                json_requested
                and isinstance(result, int)
                and not isinstance(result, bool)
                and result != 0
            ):
                raise SystemExit(result)
            return result
        except ClickUsageError as exc:
            if not json_requested:
                raise
            state = _active_state()
            if not (state and state.json_emitted):
                _emit_error_json(
                    type(exc).__name__,
                    exc.format_message(),
                    exit_code=exc.exit_code,
                )
            raise SystemExit(exc.exit_code) from None
        except typer.Abort:
            if not json_requested:
                raise
            state = _active_state()
            if not (state and state.json_emitted):
                _emit_error_json("Abort", "Aborted.", exit_code=1)
            raise SystemExit(1) from None
        except KeyboardInterrupt:
            state = _active_state()
            if _json_requested() and not (state and state.json_emitted):
                _emit_error_json(
                    "KeyboardInterrupt",
                    "Interrupted. Ongoing work was cancelled.",
                    exit_code=130,
                )
            else:
                err_console.print("\n[yellow]Interrupted. Ongoing work was cancelled.[/yellow]")
            raise SystemExit(130) from None
        except UmbraError as exc:
            state = _active_state()
            if _json_requested() and not (state and state.json_emitted):
                _emit_error_json(
                    type(exc).__name__,
                    exc.message,
                    hint=exc.hint,
                    exit_code=exc.exit_code,
                )
            else:
                err_console.print(f"[red]Error:[/red] {exc.message}")
                if exc.hint:
                    err_console.print(f"[dim]{exc.hint}[/dim]")
            raise SystemExit(exc.exit_code) from None


app = UmbraTyper(
    name="umbra",
    help="Local-first, evidence-driven OSINT intelligence framework.",
    no_args_is_help=False,
    pretty_exceptions_enable=False,
    add_completion=True,
)
config_app = typer.Typer(help="Inspect and change local configuration.")
investigations_app = typer.Typer(help="Browse and manage local investigations.")
app.add_typer(config_app, name="config")
app.add_typer(investigations_app, name="investigations")


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress human-readable output."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show additional diagnostics."),
    timeout: float | None = typer.Option(
        None,
        "--timeout",
        help="Global investigation timeout in seconds (overrides the active profile).",
    ),
) -> None:
    global _last_state
    ctx.obj = AppState(
        json_output=json_output,
        quiet=quiet,
        verbose=verbose,
        timeout=timeout,
    )
    _last_state = ctx.obj
    if ctx.invoked_subcommand is None:
        if json_output:
            emit(
                ctx,
                {
                    "name": "UMBRASINT",
                    "version": __version__,
                    "tagline": "EVERY SHADOW LEAVES A TRACE.",
                },
            )
        elif not quiet:
            width = console.size.width
            console.print(BANNER if width >= 58 else COMPACT_BANNER)
            console.print(TAGLINE)
            console.print(f"[dim]v{__version__} · Local-first · Evidence-driven[/dim]\n")
            console.print("Run [bold cyan]umbra --help[/bold cyan] to see available commands.")
            console.print(
                "Start with [bold cyan]umbra init[/bold cyan] and [bold cyan]umbra doctor[/bold cyan]."
            )


@app.command()
def version(ctx: typer.Context) -> None:
    """Print the installed version."""
    emit(ctx, {"version": __version__}, rendered=f"UMBRASINT {__version__}")


@app.command()
def init(
    ctx: typer.Context, force: bool = typer.Option(False, help="Replace existing configuration.")
) -> None:
    """Initialize local configuration and the SQLite database."""
    settings = (
        load_settings()
        if config_path().exists() and not force
        else load_settings(config_path().with_suffix(".missing"))
    )
    path = save_settings(settings)
    with Database(settings.database_path) as database:
        stats = database.database_stats()
    result = {
        "config": str(path),
        "database": str(settings.database_path),
        "profile": settings.general.profile.value,
    }
    rendered = Panel(
        f"Configuration: [cyan]{path}[/cyan]\nDatabase: [cyan]{settings.database_path}[/cyan]\n"
        f"Profile: [bold]{settings.general.profile.value}[/bold] · Schema: {stats['schema_version']}",
        title="[green]UMBRASINT initialized[/green]",
        border_style="green",
    )
    emit(ctx, result, rendered=rendered)


@app.command()
def doctor(ctx: typer.Context) -> None:
    """Check runtime, configuration, storage, optional features, and permissions."""
    checks: list[dict[str, Any]] = []
    platform_info = detect_platform()
    checks.append(
        {
            "check": "python",
            "status": "ok" if sys.version_info >= (3, 11) else "fail",
            "detail": platform_info.python,
        }
    )
    try:
        settings = load_settings()
        checks.append({"check": "configuration", "status": "ok", "detail": str(config_path())})
    except UmbraError as exc:
        checks.append({"check": "configuration", "status": "fail", "detail": exc.message})
        if state_of(ctx).json_output:
            emit(
                ctx,
                {
                    "platform": platform_summary(),
                    "checks": checks,
                    "error": exc.message,
                    "hint": exc.hint,
                    "code": type(exc).__name__,
                    "exit_code": exc.exit_code,
                },
            )
            raise typer.Exit(exc.exit_code) from None
        raise
    try:
        with Database(settings.database_path) as database:
            stats = database.database_stats()
        checks.append(
            {
                "check": "sqlite",
                "status": "ok" if stats["integrity"] == "ok" else "fail",
                "detail": f"schema {stats['schema_version']}; integrity {stats['integrity']}",
            }
        )
    except UmbraError as exc:
        checks.append({"check": "sqlite", "status": "fail", "detail": exc.message})
    for package, feature in (
        ("fastapi", "web"),
        ("uvicorn", "web"),
        ("PIL", "image metadata"),
        ("pypdf", "PDF metadata"),
        ("phonenumbers", "phone metadata"),
        ("keyring", "OS credential manager"),
    ):
        available = importlib.util.find_spec(package) is not None
        checks.append(
            {
                "check": feature,
                "status": "ok" if available else "optional",
                "detail": f"{package} {'available' if available else 'not installed'}",
            }
        )
    if warning := CredentialStore().permissions_warning():
        checks.append({"check": "credential permissions", "status": "warning", "detail": warning})
    checks.append(
        {
            "check": "profile",
            "status": "ok",
            "detail": f"{settings.general.profile.value}; concurrency {settings.limits().max_concurrency}; timeout {settings.limits().timeout}s",
        }
    )
    if state_of(ctx).json_output:
        emit(ctx, {"platform": platform_summary(), "checks": checks})
    else:
        table = Table(title="UMBRASINT diagnostics", show_lines=False)
        table.add_column("Check")
        table.add_column("Status")
        table.add_column("Detail", overflow="fold")
        for check in checks:
            color = {"ok": "green", "warning": "yellow", "optional": "dim", "fail": "red"}[
                check["status"]
            ]
            table.add_row(check["check"], f"[{color}]{check['status']}[/{color}]", check["detail"])
        console.print(table)
        console.print(
            f"[dim]Platform: {platform_info.system} {platform_info.machine}{' / Termux' if platform_info.termux else ''}[/dim]"
        )
    if any(check["status"] == "fail" for check in checks):
        raise typer.Exit(1)


@config_app.callback(invoke_without_command=True)
def config_default(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        settings = load_settings()
        data = settings.model_dump(mode="json")
        data["database"] = str(settings.database_path)
        if state_of(ctx).json_output:
            emit(ctx, data)
        else:
            table = Table(title="Configuration")
            table.add_column("Setting")
            table.add_column("Value")
            table.add_row("Config file", str(config_path()))
            table.add_row("Database", str(settings.database_path))
            table.add_row("Profile", settings.general.profile.value)
            table.add_row("Local only", str(settings.privacy.local_only))
            table.add_row("Telemetry", str(settings.general.telemetry))
            table.add_row(
                "Enabled providers",
                ", ".join(k for k, v in settings.providers.items() if v) or "none",
            )
            console.print(table)


@config_app.command("profile")
def config_profile(ctx: typer.Context, value: Profile | None = typer.Argument(None)) -> None:
    """Show the active profile or set it to lite, balanced, or performance."""
    settings = load_settings()
    if value is not None:
        settings.general.profile = value
        save_settings(settings)
    limits = settings.limits()
    data = {
        "profile": settings.general.profile.value,
        "limits": limits.model_dump(mode="json"),
        "available": list(PROFILES),
    }
    emit(
        ctx,
        data,
        rendered=Panel(
            json.dumps(data, indent=2), title="Performance profile", border_style="cyan"
        ),
    )


@config_app.command("path")
def config_show_path(ctx: typer.Context) -> None:
    """Show the active configuration path."""
    emit(ctx, {"path": str(config_path())}, rendered=str(config_path()))


@config_app.command("set-key")
def config_set_key(
    ctx: typer.Context,
    provider: str,
    file_backend: bool = typer.Option(
        False, "--file", help="Use the restricted local file instead of keyring."
    ),
) -> None:
    """Securely store an optional provider API key."""
    provider = CredentialStore.validate_provider(provider)
    secret = typer.prompt(f"API key for {provider}", hide_input=True, confirmation_prompt=True)
    backend = CredentialStore().set(provider, secret, prefer_keyring=not file_backend)
    data = {"provider": provider, "backend": backend, "stored": True}
    warning = (
        " OS keyring unavailable; key saved in a 0600 local file."
        if backend == "local-file"
        else ""
    )
    emit(ctx, data, rendered=f"[green]Credential stored using {backend}.[/green]{warning}")


@config_app.command("delete-key")
def config_delete_key(ctx: typer.Context, provider: str) -> None:
    """Delete a provider API key from supported local backends."""
    removed = CredentialStore().delete(provider)
    emit(
        ctx,
        {"provider": provider, "removed": removed},
        rendered=f"Credential {'removed' if removed else 'not found'}.",
    )


@investigations_app.callback(invoke_without_command=True)
def investigations_default(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        investigations_list(ctx)


@investigations_app.command("list")
def investigations_list(
    ctx: typer.Context,
    limit: int = typer.Option(50, min=1, max=500),
    offset: int = typer.Option(0, min=0),
) -> None:
    """List locally stored investigations, newest first."""
    settings = load_settings()
    with Database(settings.database_path) as database:
        items = database.list_investigations(limit=limit, offset=offset)
    if state_of(ctx).json_output:
        emit(ctx, items)
        return
    table = Table(title="Investigations")
    for column in ("ID", "Name", "Target", "Status", "Created"):
        table.add_column(column)
    for item in items:
        table.add_row(
            item.id[:8],
            item.name,
            f"{item.target_type}:{item.target_value}",
            item.status.value,
            item.created_at.isoformat(),
        )
    console.print(table if items else "[dim]No investigations stored.[/dim]")


@investigations_app.command("show")
def investigations_show(ctx: typer.Context, investigation_id: str) -> None:
    """Show investigation metadata and evidence counts; accepts 'latest'."""
    settings = load_settings()
    with Database(settings.database_path) as database:
        item = database.get_investigation(investigation_id)
        counts = database.counts(item.id)
        providers = database.list_provider_runs(item.id)
    data = {
        "investigation": item.model_dump(mode="json"),
        "counts": counts,
        "provider_runs": providers,
    }
    emit(
        ctx,
        data,
        rendered=Panel(
            json.dumps(data, indent=2, default=str),
            title=f"Investigation {item.id[:8]}",
            border_style="cyan",
        ),
    )


@investigations_app.command("delete")
def investigations_delete(
    ctx: typer.Context,
    investigation_id: str,
    yes: bool = typer.Option(False, "--yes", help="Confirm irreversible deletion."),
) -> None:
    """Delete one investigation and its evidence after confirmation."""
    settings = load_settings()
    with Database(settings.database_path) as database:
        item = database.get_investigation(investigation_id)
        if not yes and not typer.confirm(
            f"Delete investigation {item.id} ({item.name}) and all evidence?"
        ):
            raise typer.Abort()
        removed = database.delete_investigation(item.id)
    emit(
        ctx,
        {"id": item.id, "deleted": removed},
        rendered=f"[green]Deleted investigation {item.id}.[/green]",
    )


# Investigation and provider commands are registered by their concrete implementations.
from umbrasint.cli import commands as _commands  # noqa: E402,F401
