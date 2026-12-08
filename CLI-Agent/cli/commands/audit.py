# cli/commands/audit.py
#
# WHY THIS FILE EXISTS
# ────────────────────
# This is the pipeline coordinator.  It sequences the five layers in order:
#   1. Load & validate config
#   2. Run the scanner
#   3. Enrich findings with RAG context
#   4. Display findings + optionally prompt for confirmation
#   5. Run self-healing agent loop (unless --dry-run)
#   6. Print healing summary
#
# WHY SEPARATE FROM cli/main.py:
# main.py owns CLI argument parsing (click decorators).  audit.py owns the
# business logic.  This split means we can call execute_audit_pipeline()
# from tests or other callers without spinning up a click context.

from __future__ import annotations

import os
import sys
from pathlib import Path

from rich.console import Console
from rich.prompt import Confirm

from agent.orchestrator import CodeRepairOrchestrator
from cli.display import (
    print_banner,
    print_error,
    print_findings_table,
    print_healing_summary,
    print_success,
    print_warning,
)
from config.loader import load_settings
from rag.retriever import KnowledgeRetriever
from rag.store import VectorStoreManager
from scanner import PythonScanner
from scanner.base import Finding

console = Console()


def _enforce_ci_threshold(findings: list[Finding], fail_on: str | None) -> None:
    severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    threshold = severity_order.get((fail_on or "low").lower(), 0)
    failures = [
        finding
        for finding in findings
        if severity_order.get(finding.severity.lower(), 0) >= threshold
    ]
    if failures:
        print_error(
            f"CI threshold '{(fail_on or 'low').lower()}' not met: "
            f"{len(failures)} unresolved finding(s)."
        )
        sys.exit(1)


def execute_audit_pipeline(
    target_path: str,
    dry_run: bool = False,
    interactive: bool = False,
    ci: bool = False,
    fail_on: str | None = None,
) -> None:
    """
    Main audit pipeline.  Called by the `auditor scan` CLI command.

    Args:
        target_path:  Absolute or relative path to the directory to scan.
        dry_run:      If True, show findings but do not apply any patches.
        interactive:  If True, prompt the user to approve each diff before applying.
        ci:           If True, return a non-zero exit status for unresolved findings.
        fail_on:      Minimum unresolved severity that fails CI; defaults to low.
    """
    print_banner()
    if ci:
        interactive = False

    path_obj = Path(target_path).resolve()
    if not path_obj.exists():
        print_error(f"Target path does not exist: {target_path}")
        sys.exit(1)

    # ── 1. Load settings ─────────────────────────────────────────────────────
    # Load from ~/.auditor/config.yaml and project .auditor.yaml.
    # ValidationError surfaces here with a clear message if YAML is malformed.
    try:
        settings = load_settings(project_root=path_obj)
    except Exception as exc:  # noqa: BLE001
        print_error(f"Configuration error: {exc}")
        sys.exit(1)

    # ── 2. Run scanner ───────────────────────────────────────────────────────
    console.print("[bold cyan]⟳ Step 1 / 3 — Scanning codebase...[/bold cyan]")
    scanner = PythonScanner()
    try:
        findings = (
            scanner.scan_strict(str(path_obj))
            if ci
            else scanner.scan(str(path_obj))
        )
    except RuntimeError as exc:
        print_error(f"Scan incomplete: {exc}")
        sys.exit(1)

    # Filter by min_severity from config
    sev_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    min_sev = sev_order.get(settings.scanner.min_severity.lower(), 1)
    findings = [
        f for f in findings
        if sev_order.get(f.severity.lower(), 0) >= min_sev
    ]

    if not findings:
        print_success("Scan complete — no findings at or above the configured severity threshold.")
        return

    console.print(
        f"[bold yellow]⚠  {len(findings)} finding(s) detected.[/bold yellow]"
    )

    # ── 3. RAG context enrichment ─────────────────────────────────────────────
    console.print("[bold cyan]⟳ Step 2 / 3 — Enriching findings with RAG context...[/bold cyan]")
    try:
        store = VectorStoreManager()
        retriever = KnowledgeRetriever(store_manager=store)
        retriever.enrich_findings(
            findings,
            top_k=settings.rag.top_k,
            final_k=settings.rag.final_k,
        )
        print_success("RAG enrichment complete.")
    except Exception as exc:  # noqa: BLE001
        # RAG is optional — a missing or empty vector store must not stop the scan.
        print_warning(
            f"RAG enrichment skipped (store may not be initialised — run `auditor index`): {exc}"
        )

    # ── 4. Display findings ───────────────────────────────────────────────────
    print_findings_table(findings)

    if dry_run:
        print_warning("--dry-run active: no patches will be applied.")
        if ci:
            _enforce_ci_threshold(findings, fail_on)
        return

    # ── 5. API key check before entering the agent loop ───────────────────────
    provider = settings.agent.provider
    key_map = {"gemini": "GEMINI_API_KEY", "claude": "ANTHROPIC_API_KEY"}
    required_key = key_map.get(provider, "GEMINI_API_KEY")
    if not os.getenv(required_key):
        print_error(
            f"'{required_key}' environment variable is not set.\n"
            f"Set it via: $env:{required_key}='your_key'  (PowerShell)\n"
            f"Or use --dry-run to preview findings without applying patches."
        )
        sys.exit(1)

    # ── 6. Optional interactive approval ─────────────────────────────────────
    if interactive:
        confirmed = Confirm.ask(
            f"\nReady to run the self-healing agent on {len(findings)} finding(s)?",
            default=True,
        )
        if not confirmed:
            print_warning("Agent loop cancelled by user.")
            return

    # ── 7. Self-healing agent loop ────────────────────────────────────────────
    console.print("[bold cyan]⟳ Step 3 / 3 — Running self-healing agent loop...[/bold cyan]")
    orchestrator = CodeRepairOrchestrator(
        repo_path=str(path_obj),
        provider=settings.agent.provider,
        model=settings.agent.model,
    )

    results = orchestrator.execute_self_healing_loop(
        findings=findings,
        max_iterations=settings.agent.max_iterations,
    )

    # ── 8. Final summary ──────────────────────────────────────────────────────
    print_healing_summary(results)
    if ci:
        unresolved = [
            result.finding
            for result in results
            if result.status != "fixed"
        ]
        _enforce_ci_threshold(unresolved, fail_on)
