"""Output discipline: structured data on stdout, diagnostics on stderr."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import typer
from rich.console import Console

console = Console(stderr=False, highlight=False)
err_console = Console(stderr=True, highlight=False)


@dataclass
class AppState:
    json_output: bool = False
    quiet: bool = False
    verbose: bool = False
    timeout: float | None = None
    json_emitted: bool = False


def state_of(ctx: typer.Context) -> AppState:
    if ctx.obj is None:
        ctx.obj = AppState()
    return ctx.obj


def emit(ctx: typer.Context, data: Any, *, rendered: Any | None = None) -> None:
    state = state_of(ctx)
    if state.json_output:
        if hasattr(data, "model_dump"):
            data = data.model_dump(mode="json")
        elif isinstance(data, list):
            data = [
                item.model_dump(mode="json") if hasattr(item, "model_dump") else item
                for item in data
            ]
        typer.echo(json.dumps(data, ensure_ascii=False, default=str))
        state.json_emitted = True
    elif not state.quiet:
        console.print(rendered if rendered is not None else data)


def status(ctx: typer.Context, message: str) -> None:
    state = state_of(ctx)
    if not state.quiet:
        err_console.print(message)
