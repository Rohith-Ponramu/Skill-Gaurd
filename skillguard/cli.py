"""SkillGuard Typer CLI interface."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from skillguard import __version__
from skillguard.acquisition.engine import acquire_source
from skillguard.config import load_config, save_config
from skillguard.installation.manager import (
    InstallationError,
    install_verified_artifact,
    rollback_artifact,
    uninstall_artifact,
)
from skillguard.intelligence.snyk_taxonomy import SNYK_REFERENCE_NOTE, SNYK_SCANNER_INTEGRATED
from skillguard.models import PrivacyMode, Verdict
from skillguard.pipeline import execute_scan
from skillguard.policy.engine import EXIT_ERROR
from skillguard.privacy.controller import PrivacyController
from skillguard.reporting.reporter import render_report
from skillguard.sandbox.runner import detect_sandbox_backend
from skillguard.scanners.cisco import CiscoSkillScannerAdapter
from skillguard.scanners.nvidia import NvidiaSkillSpectorAdapter
from skillguard.storage.database import SkillGuardDB
from skillguard.utils.hashing import sha256_directory
from skillguard.utils.subprocess_safe import resolve_executable

app = typer.Typer(
    name="skillguard",
    help="Local-first security verification and controlled installation CLI for AI-agent skills.",
    no_args_is_help=True,
)
console = Console()


def _db() -> SkillGuardDB:
    cfg = load_config()
    return SkillGuardDB(cfg.db_path)


@app.command()
def scan(
    source: Annotated[
        str, typer.Argument(help="Local directory, SKILL.md, archive, or Git/HTTPS URL.")
    ],
    use_case: Annotated[str, typer.Option("--use-case", help="Intended skill functionality.")] = "",
    agent: Annotated[
        str, typer.Option("--agent", help="Target AI agent (codex, opencode, claude-code, cursor).")
    ] = "codex",
    scope: Annotated[
        str, typer.Option("--scope", help="Installation scope (project or user).")
    ] = "project",
    ref: Annotated[
        str | None, typer.Option("--ref", help="Exact Git commit, tag, or branch.")
    ] = None,
    privacy_mode: Annotated[
        str | None, typer.Option("--privacy", help="LOCAL-ONLY or STANDARD.")
    ] = None,
    output_format: Annotated[
        str, typer.Option("--format", help="terminal, json, markdown, or sarif.")
    ] = "terminal",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write formatted report to file.")
    ] = None,
) -> None:
    """Scan a skill source without executing or installing it."""
    cfg = load_config()
    mode = PrivacyMode(privacy_mode.upper()) if privacy_mode else cfg.privacy_mode
    try:
        record = execute_scan(
            source,
            cfg,
            use_case=use_case,
            agent=agent,
            scope=scope,
            ref=ref,
            privacy_mode=mode,
        )
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=EXIT_ERROR) from exc

    db = SkillGuardDB(cfg.db_path)
    db.save_scan(record)

    fmt = output_format.lower()
    if fmt in ("json", "markdown", "md", "sarif"):
        rendered = render_report(record, fmt)
        if output:
            output.write_text(rendered, encoding="utf-8")
        else:
            typer.echo(rendered)
    else:
        color = {Verdict.PASS: "green", Verdict.HOLD: "yellow", Verdict.BLOCK: "red"}[
            record.policy.verdict
        ]
        console.print(
            f"\n[bold]SkillGuard {__version__}[/bold] — Scan [cyan]{record.scan_id}[/cyan]"
        )
        console.print(
            f"Skill: [bold]{record.artifact.skill_name}[/bold] | SHA-256: {record.artifact.bundle_sha256[:16]}..."
        )
        console.print(
            f"Verdict: [{color} bold]{record.policy.verdict.value}[/{color} bold] | Compatibility: {record.compatibility.status.value} | Privacy: {record.privacy_mode.value}"
        )
        for r in record.policy.reasons:
            console.print(f"  - {r}")
        if record.findings:
            table = Table(title="Findings")
            table.add_column("Severity")
            table.add_column("Rule")
            table.add_column("Scanner")
            table.add_column("Location")
            table.add_column("Evidence")
            for f in record.findings[:30]:
                table.add_row(
                    f.severity.value,
                    f.original_rule_id,
                    f.scanner_name,
                    f"{f.file_path or '-'}:{f.line or '-'}",
                    (f.evidence or "")[:60],
                )
            console.print(table)
        if output:
            output.write_text(render_report(record, "markdown"), encoding="utf-8")

    raise typer.Exit(code=record.policy.exit_code)


@app.command()
def inspect(
    source: Annotated[str, typer.Argument(help="Skill source to quarantine and inventory.")],
) -> None:
    """Acquire and display the file inventory of a skill without running policy checks."""
    cfg = load_config()
    privacy = PrivacyController(mode=cfg.privacy_mode)
    try:
        manifest = acquire_source(source, cfg, privacy)
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=EXIT_ERROR) from exc

    console.print(f"Artifact: [cyan]{manifest.artifact_id}[/cyan] ({manifest.skill_name})")
    console.print(f"Bundle SHA-256: {manifest.bundle_sha256}")
    console.print(f"Files: {manifest.file_count} ({manifest.total_size_bytes} bytes)")
    for entry in manifest.files:
        console.print(f"  - {entry.relative_path} [{entry.file_type}, {entry.size_bytes}B]")


@app.command()
def verify(
    scan_id: Annotated[str, typer.Argument(help="Scan ID to re-verify quarantine integrity.")],
) -> None:
    """Verify the SHA-256 integrity of a quarantined scan artifact."""
    rec = _db().get_scan(scan_id)
    if rec is None:
        console.print(f"[red]Scan not found:[/red] {scan_id}")
        raise typer.Exit(code=EXIT_ERROR)
    qpath = Path(rec.artifact.quarantine_path)
    if not qpath.exists():
        console.print(f"[red]Quarantine missing:[/red] {qpath}")
        raise typer.Exit(code=EXIT_ERROR)
    actual = sha256_directory(qpath)
    if actual != rec.artifact.bundle_sha256:
        console.print(
            f"[red]INTEGRITY MISMATCH[/red]: expected {rec.artifact.bundle_sha256}, got {actual}"
        )
        raise typer.Exit(code=2)
    console.print(
        f"[green]VERIFIED[/green] ({rec.policy.verdict.value}) — SHA-256 matches {actual}"
    )


@app.command()
def report(
    scan_id: Annotated[str, typer.Argument(help="Scan ID to render.")],
    output_format: Annotated[
        str, typer.Option("--format", help="markdown, json, or sarif.")
    ] = "markdown",
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    """Export a stored scan report in Markdown, JSON, or SARIF."""
    rec = _db().get_scan(scan_id)
    if rec is None:
        console.print(f"[red]Scan not found:[/red] {scan_id}")
        raise typer.Exit(code=EXIT_ERROR)
    text = render_report(rec, output_format)
    if output:
        output.write_text(text, encoding="utf-8")
        console.print(f"Wrote report to {output}")
    else:
        typer.echo(text)


@app.command()
def install(
    scan_id: Annotated[str, typer.Argument(help="PASS scan ID to install.")],
    scope: Annotated[
        str | None, typer.Option("--scope", help="Override scope: project or user.")
    ] = None,
    project_root: Annotated[
        Path | None, typer.Option("--project-root", help="Project directory for project scope.")
    ] = None,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Confirm installation explicitly.")
    ] = False,
) -> None:
    """Install the exact verified artifact from a PASS scan after explicit authorization."""
    cfg = load_config()
    db = SkillGuardDB(cfg.db_path)
    rec = db.get_scan(scan_id)
    if rec is None:
        console.print(f"[red]Scan not found:[/red] {scan_id}")
        raise typer.Exit(code=EXIT_ERROR)

    authorized = yes
    if not authorized:
        authorized = typer.confirm(
            f"Install verified skill '{rec.artifact.skill_name}' (SHA-256 {rec.artifact.bundle_sha256[:16]}...) "
            f"for agent '{rec.compatibility.target_agent}'?"
        )

    try:
        inst = install_verified_artifact(
            rec, cfg, authorized=authorized, project_root=project_root, scope_override=scope
        )
    except InstallationError as exc:
        console.print(f"[red]Installation rejected:[/red] {exc}")
        raise typer.Exit(code=EXIT_ERROR) from exc

    db.save_installation(inst)
    console.print(
        f"[green]INSTALLED[/green] {inst.installation_id} -> {inst.destination_path} (SHA-256 verified)"
    )


@app.command()
def uninstall(
    installation_id: Annotated[str, typer.Argument(help="Installation ID to remove.")],
) -> None:
    """Uninstall a previously installed skill."""
    db = _db()
    rec = db.get_installation(installation_id)
    if rec is None:
        console.print(f"[red]Installation not found:[/red] {installation_id}")
        raise typer.Exit(code=EXIT_ERROR)
    updated = uninstall_artifact(rec)
    db.save_installation(updated)
    console.print(f"[green]UNINSTALLED[/green] {installation_id}")


@app.command()
def rollback(
    installation_id: Annotated[str, typer.Argument(help="Installation ID to roll back.")],
) -> None:
    """Restore the previous installation state before this installation."""
    db = _db()
    rec = db.get_installation(installation_id)
    if rec is None:
        console.print(f"[red]Installation not found:[/red] {installation_id}")
        raise typer.Exit(code=EXIT_ERROR)
    try:
        updated = rollback_artifact(rec)
    except InstallationError as exc:
        console.print(f"[red]Rollback failed:[/red] {exc}")
        raise typer.Exit(code=EXIT_ERROR) from exc
    db.save_installation(updated)
    console.print(f"[green]{updated.status}[/green] {installation_id}")


@app.command()
def history(
    limit: Annotated[int, typer.Option("--limit")] = 20,
) -> None:
    """Show recent SkillGuard scans."""
    rows = _db().list_scans(limit=limit)
    table = Table(title="Scan History")
    table.add_column("Scan ID")
    table.add_column("Skill")
    table.add_column("Verdict")
    table.add_column("SHA-256")
    table.add_column("Created")
    for r in rows:
        table.add_row(
            r["scan_id"], r["skill_name"], r["verdict"], r["bundle_sha256"][:16], r["created_at"]
        )
    console.print(table)


@app.command("config")
def config_cmd(
    set_privacy: Annotated[
        str | None, typer.Option("--set-privacy", help="LOCAL-ONLY or STANDARD.")
    ] = None,
) -> None:
    """View or update SkillGuard configuration."""
    cfg = load_config()
    if set_privacy:
        cfg.privacy_mode = PrivacyMode(set_privacy.upper())
        save_config(cfg)
    typer.echo(json.dumps(cfg.model_dump(mode="json"), indent=2))


@app.command()
def engines() -> None:
    """Report status of all integrated and reference security engines."""
    cfg = load_config()
    nv_ok, nv_info = NvidiaSkillSpectorAdapter(cfg.nvidia_scanner_bin).detect()
    cs_ok, cs_info = CiscoSkillScannerAdapter(cfg.cisco_scanner_bin).detect()
    sandbox = detect_sandbox_backend()

    table = Table(title="SkillGuard Engines")
    table.add_column("Engine")
    table.add_column("Status")
    table.add_column("Details")
    table.add_row("skillguard-local-inspector", "AVAILABLE", f"v{__version__} (built-in)")
    table.add_row(
        "skillguard-dependency-intel", "AVAILABLE", "OSV.dev querybatch + offline JSON support"
    )
    table.add_row("nvidia-skillspector", "AVAILABLE" if nv_ok else "UNAVAILABLE", nv_info)
    table.add_row("cisco-skill-scanner", "AVAILABLE" if cs_ok else "UNAVAILABLE", cs_info)
    table.add_row(
        "snyk-agent-scan",
        "REFERENCE_ONLY" if not SNYK_SCANNER_INTEGRATED else "AVAILABLE",
        SNYK_REFERENCE_NOTE,
    )
    table.add_row(
        "behavioral-sandbox",
        "DETECTED" if sandbox else "NOT_AVAILABLE",
        sandbox or "No docker/podman found",
    )
    console.print(table)


@app.command()
def doctor() -> None:
    """Run local environment health checks."""
    console.print(f"SkillGuard v{__version__} — Python {sys.version.split()[0]} on {sys.platform}")
    for tool in ("git", "skillspector", "skill-scanner", "docker", "podman", "cosign", "gh"):
        found = resolve_executable(tool)
        status = f"[green]FOUND[/green] ({found})" if found else "[yellow]MISSING[/yellow]"
        console.print(f"  {tool:15s}: {status}")
