# cli/main.py
#
# WHY THIS FILE EXISTS
# ────────────────────
# This is the entry point for the `auditor` CLI binary (defined in
# pyproject.toml under [project.scripts]).
#
# It only defines Click command signatures and delegates to execute_audit_pipeline()
# in cli/commands/audit.py for all business logic.
#
# WHY CLICK:
# Click gives us automatic --help text generation, type-safe argument parsing,
# composable command groups (`auditor scan`, `auditor init`, `auditor index`),
# and shell completion support with almost zero boilerplate.

from __future__ import annotations

from pathlib import Path

import click
from rich.console import Console

from cli.commands.audit import execute_audit_pipeline
from config.loader import load_settings
from rag.indexer import KnowledgeIndexer
from rag.store import VectorStoreManager

console = Console()


# ─── Root command group ───────────────────────────────────────────────────────

@click.group()
@click.version_option(version="0.1.0", message="CodeAuditor v%(version)s")
def cli() -> None:
    """
    CodeAuditor — Verified, architecture-aware security & quality CLI agent.

    Scans your codebase for vulnerabilities, enriches findings with your
    repo's own conventions via local RAG, and applies verified, surgical
    patches using an AI self-healing loop.
    """


# ─── `auditor init` ──────────────────────────────────────────────────────────

@cli.command(name="init")
def init() -> None:
    """
    Initialise the local CodeAuditor workspace.

    Creates the persistent ChromaDB vector store directory at
    ~/.auditor/vectorstore and verifies the configuration can be loaded.
    Run this once before the first scan.
    """
    console.print("[bold blue]Initialising CodeAuditor workspace...[/bold blue]")

    store = VectorStoreManager()
    console.print(
        f"[bold green]✓[/bold green] Vector store ready at: [yellow]{store.db_dir}[/yellow]"
    )

    try:
        settings = load_settings()
        console.print(
            f"[bold green]✓[/bold green] Config loaded — "
            f"provider=[cyan]{settings.agent.provider}[/cyan], "
            f"model=[cyan]{settings.agent.model}[/cyan]"
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"[yellow]⚠  Config warning: {exc}[/yellow]")

    console.print(
        "\nAll good. Next steps:\n"
        "  1. Run [magenta]auditor index --repo .[/magenta] to index your repo's conventions.\n"
        "  2. Run [magenta]auditor scan <path> --dry-run[/magenta] to preview findings.\n"
        "  3. Run [magenta]auditor scan <path>[/magenta] to apply verified patches.\n"
    )


# ─── `auditor index` ─────────────────────────────────────────────────────────

@cli.command(name="index")
@click.option(
    "--repo",
    "repo_path",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    default=".",
    show_default=True,
    help="Root of the repository to index as internal conventions.",
)
@click.option(
    "--add",
    "extra_docs",
    multiple=True,
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    help="Additional markdown/text files to add to the knowledge base. Can be repeated.",
)
def index(repo_path: str, extra_docs: tuple) -> None:
    """
    Index your repository's conventions and optional documentation into the
    local vector store so the AI agent uses your team's patterns when fixing bugs.

    Examples:

    \b
        auditor index --repo .
        auditor index --repo . --add ./docs/security-guidelines.md
    """
    console.print("[bold blue]Indexing knowledge base...[/bold blue]")

    settings = load_settings(project_root=repo_path)
    store    = VectorStoreManager()
    indexer  = KnowledgeIndexer(store_manager=store)

    # Index internal convention directories defined in .auditor.yaml
    root = Path(repo_path).resolve()
    for conv_dir in settings.rag.convention_dirs:
        dir_path = root / conv_dir
        if dir_path.exists():
            console.print(f"  Indexing convention dir: [cyan]{conv_dir}[/cyan]")
            indexer.index_directory(dir_path)
        else:
            console.print(f"  [dim]Skipping '{conv_dir}' (not found)[/dim]")

    # Index any extra docs passed with --add
    for doc_path in extra_docs:
        p = Path(doc_path)
        console.print(f"  Indexing extra doc: [cyan]{p.name}[/cyan]")
        indexer.index_markdown_file(p)

    console.print("[bold green]✓ Knowledge base indexing complete.[/bold green]")


# ─── `auditor scan` ──────────────────────────────────────────────────────────

@cli.command(name="scan")
@click.argument(
    "target_path",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Show findings without applying any patches.",
)
@click.option(
    "--interactive",
    is_flag=True,
    default=False,
    help="Prompt for confirmation before each patch is applied.",
)
@click.option(
    "--ci",
    is_flag=True,
    default=False,
    help="CI mode: suppress prompts, exit non-zero if unfixed findings remain.",
)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    default=None,
    help="In --ci mode, exit non-zero if any finding at or above this severity is unfixed.",
)
def scan(
    target_path: str,
    dry_run: bool,
    interactive: bool,
    ci: bool,
    fail_on: str | None,
) -> None:
    """
    Scan TARGET_PATH for security vulnerabilities and code quality issues,
    then run the self-healing agent to apply verified patches.

    Examples:

    \b
        auditor scan ./myproject --dry-run
        auditor scan ./myproject --interactive
        auditor scan ./myproject --ci --fail-on high
    """
    # In CI mode, force non-interactive and suppress the approval prompt.
    if ci:
        interactive = False

    execute_audit_pipeline(
        target_path=target_path,
        dry_run=dry_run,
        interactive=interactive,
        ci=ci,
        fail_on=fail_on,
    )


# ─── Entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    cli()
