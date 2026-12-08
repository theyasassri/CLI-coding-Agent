# agent/orchestrator.py
#
# WHY THIS FILE EXISTS
# ────────────────────
# The orchestrator is the "brain" that connects every other layer:
#   Scanner findings  →  RAG context  →  Gemini/Claude LLM  →  tools.py  →  verified patch
#
# DESIGN DECISIONS
# ─────────────────
# 1. PROVIDER ABSTRACTION
#    We define a small _LLMProvider protocol-style base class so the caller
#    can swap Gemini for Claude (or a local Ollama model) by changing one line
#    in .auditor.yaml.  No conditional spaghetti throughout the loop.
#
# 2. SNAPSHOT → PATCH → VERIFY → ROLLBACK CYCLE
#    Before touching each file we snapshot its content in memory.
#    If any validation gate fails and max_iterations is exhausted, we restore
#    the snapshot from memory (zero disk reads) and mark the finding as
#    NEEDS_HUMAN_REVIEW.  The developer always gets back a clean tree.
#
# 3. TOOL NAMES ARE SINGLE SOURCE OF TRUTH
#    The system prompt, the registered genai tool list, and the tool_functions
#    dispatch map all use the exact same function names from tools.py.
#    Previously the prompt said "write_file_patch" while the Python function
#    was "write_file_content" — that mismatch caused the LLM to call an
#    unregistered tool and silently do nothing.
#
# 4. STRUCTURED PER-FINDING RESULT
#    Every finding ends with a Healing Result dict (status, applied, message)
#    so the display layer and GitHub PR builder can consume them without
#    parsing log strings.

from __future__ import annotations

import difflib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

# Google GenAI SDK — official client for Gemini's native function-calling API.
from google import genai
from google.genai import types as genai_types
from rich.console import Console
from rich.panel import Panel

from agent.tools import (
    _resolve_safe,
    read_file_content,
    replace_code_block,
    validate_patch_integrity,
)
from scanner.base import Finding
from scanner.python_scanner import PythonScanner

console = Console()


def _restore_snapshot(relative_path: str, repo_path: str, snapshot: str) -> None:
    target = _resolve_safe(relative_path, repo_path)
    target.write_text(snapshot, encoding="utf-8")


# ─── Healing result ──────────────────────────────────────────────────────────

@dataclass
class HealingResult:
    """
    Structured output for a single finding's self-healing attempt.
    Consumed by the display layer, report exporter, and PR builder.
    """
    finding: Finding
    status: str          # "fixed" | "needs_review" | "skipped" | "rollback_failed"
    gate_failed: str     # "none" | "syntax" | "rescan" | "tests" | "rollback"
    diff: str            # unified diff string (empty if no patch was applied)
    message: str         # human-readable explanation


# ─── LLM provider abstraction ────────────────────────────────────────────────

class GeminiProvider:
    """
    Thin wrapper around google-genai's chat interface.

    WHY A WRAPPER:
    The orchestrator loop is provider-agnostic.  Swapping to Claude only
    requires implementing the same two methods (create_chat, send) in a new
    class and pointing config["provider"] at it.
    """

    def __init__(self, model: str, system_prompt: str, tools: list):
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise EnvironmentError(
                "GEMINI_API_KEY environment variable is not set. "
                "Export it or add it to .env before running."
            )
        client = genai.Client(api_key=api_key)

        # temperature=0.1: low temperature makes the LLM deterministic and
        # focused — we do NOT want creative code rewrites, we want exact,
        # minimal surgical patches.
        config = genai_types.GenerateContentConfig(
            system_instruction=system_prompt,
            temperature=0.1,
            tools=tools,
            tool_config=genai_types.ToolConfig(
                function_calling_config=genai_types.FunctionCallingConfig(
                    # AUTO lets Gemini decide when to call a tool vs. reply in text.
                    # We guide it strongly via the system prompt.
                    mode=genai_types.FunctionCallingConfigMode.AUTO,
                )
            ),
        )
        self._chat = client.chats.create(model=model, config=config)

    def send(self, message: Any):
        """Send a message (str or list of tool response Parts) and return the response."""
        return self._chat.send_message(message)

    @property
    def function_calls(self):
        """Sugar used in the loop."""
        return None  # accessed on the response object directly


# ─── Main orchestrator ───────────────────────────────────────────────────────

class CodeRepairOrchestrator:
    """
    Drives the self-healing loop for a list of scanner Findings.

    Flow per Finding:
        1. Snapshot the original file content.
        2. Build a context-rich user message (finding + RAG context).
        3. Open an LLM chat session and start the agentic loop:
           a. LLM calls read_file_content → sees exact current code.
           b. LLM calls replace_code_block → surgical patch applied.
           c. validate_patch_integrity runs 3 gates (syntax / rescan / tests).
           d. If any gate fails, the error is fed back; LLM retries.
        4. If max_iterations exhausted → rollback snapshot, mark NEEDS_REVIEW.
        5. Collect HealingResult for every finding and return the list.
    """

    # System prompt given to the LLM at the start of every chat session.
    # Rules are explicit and numbered so the model follows them reliably.
    _SYSTEM_PROMPT = (
        "You are an elite, autonomous AI security remediation engineer.\n"
        "Your ONLY way to view or edit code is by calling the provided functions.\n\n"
        "Rules you MUST follow:\n"
        "1. NEVER output code blocks in plain text — always use function calls.\n"
        "2. ALWAYS call 'read_file_content' first to see the current file content.\n"
        "3. ALWAYS call 'replace_code_block' to apply the patch. Supply:\n"
        "   - original_snippet: the exact lines to replace (copy from the file).\n"
        "   - replacement_snippet: the corrected lines.\n"
        "   The snippet must be unique in the file — include enough surrounding\n"
        "   lines if needed to make it unambiguous.\n"
        "4. After patching, the validation framework runs automatically.\n"
        "   If validation fails you will receive the error; fix it and retry.\n"
        "5. Apply the MINIMUM change needed. Do not reformat unrelated code.\n"
        "6. Use the repository's own helper utilities when the RAG context\n"
        "   provides them — do NOT invent new abstractions.\n"
    )

    def __init__(self, repo_path: str, provider: str = "gemini", model: str = "gemini-2.5-flash"):
        self.repo_path = str(Path(repo_path).resolve())
        self.provider_name = provider
        self.model = model

        # Tool functions dispatched by name from the LLM's function_call.name
        # WHY A DICT: Avoids if/elif chains; adding a new tool is one line here.
        self._tool_functions: Dict[str, Any] = {
            "read_file_content": read_file_content,
            "replace_code_block": replace_code_block,
        }

    def _build_user_message(self, finding: Finding) -> str:
        """
        Build the opening message for the LLM chat session.
        Includes every piece of context the model needs to produce a good patch:
        severity, location, description, internal RAG conventions, and clear
        instruction to use function calls.
        """
        msg = (
            f"Security Vulnerability Detected:\n"
            f"  File     : {finding.file}\n"
            f"  Line     : {finding.line}, Column: {finding.col}\n"
            f"  Severity : {finding.severity}\n"
            f"  CWE      : {finding.cwe_id}\n"
            f"  Issue    : {finding.description}\n"
        )
        if finding.fix_hint:
            msg += f"\nFix Guidance:\n{finding.fix_hint}\n"

        msg += (
            f"\nTask:\n"
            f"1. Call read_file_content(relative_path='{finding.file}') to inspect the code.\n"
            f"2. Apply a minimal, correct patch using replace_code_block.\n"
            f"3. Validation will run automatically after each patch call.\n"
        )
        return msg

    def _dispatch_tool_call(self, call) -> str:
        """
        Execute one LLM tool call and return the string result.

        WHY THIS IS A SEPARATE METHOD:
        It keeps the main loop readable and centralises all argument
        extraction logic so we can't accidentally miss a parameter.
        """
        tool_name = call.name or ""
        tool_args = call.args if call.args is not None else {}

        console.print(
            f"  [yellow]→ Gemini calls:[/yellow] [magenta]{tool_name}()[/magenta]"
        )

        if tool_name not in self._tool_functions:
            return f"ERROR: Unknown tool '{tool_name}'. Available: {list(self._tool_functions)}"

        relative_path = str(tool_args.get("relative_path", ""))

        if tool_name == "read_file_content":
            return read_file_content(relative_path, self.repo_path)

        if tool_name == "replace_code_block":
            original  = str(tool_args.get("original_snippet", ""))
            replacement = str(tool_args.get("replacement_snippet", ""))
            return replace_code_block(relative_path, self.repo_path, original, replacement)

        return f"ERROR: Tool '{tool_name}' has no executor registered."

    def _print_diff(self, old: str, new: str, relative_path: str) -> str:
        """
        Print a coloured unified diff to the terminal and return the raw
        diff string (for HealingResult storage).
        """
        diff_lines = list(
            difflib.unified_diff(
                old.splitlines(),
                new.splitlines(),
                fromfile=f"a/{relative_path}",
                tofile=f"b/{relative_path}",
                lineterm="",
            )
        )
        if not diff_lines:
            return ""

        console.print(Panel("[bold yellow]Proposed Diff[/bold yellow]", expand=False))
        for line in diff_lines:
            if line.startswith("+") and not line.startswith("+++"):
                console.print(f"[green]{line}[/green]")
            elif line.startswith("-") and not line.startswith("---"):
                console.print(f"[red]{line}[/red]")
            elif line.startswith("@@"):
                console.print(f"[cyan]{line}[/cyan]")
            else:
                console.print(f"[dim]{line}[/dim]")

        return "\n".join(diff_lines)

    def execute_self_healing_loop(
        self,
        findings: List[Finding],
        max_iterations: int = 3,
    ) -> List[HealingResult]:
        """
        Main entry point.  Processes every finding and returns a HealingResult
        for each one.  Called by cli/commands/audit.py.
        """
        results: List[HealingResult] = []

        console.print(
            f"\n[bold purple]🤖 Activating Self-Healing Agent "
            f"(provider={self.provider_name}, model={self.model}, "
            f"max_cycles={max_iterations})[/bold purple]\n"
        )

        for idx, finding in enumerate(findings, 1):
            console.print(
                f"[bold cyan]─── Finding #{idx}/{len(findings)}: "
                f"{finding.cwe_id} in {finding.file} (L{finding.line}) ───[/bold cyan]"
            )

            # ── 1. Snapshot original file content for rollback ────────────────
            snapshot = read_file_content(finding.file, self.repo_path)
            if snapshot.startswith("ERROR"):
                results.append(HealingResult(
                    finding=finding,
                    status="skipped",
                    gate_failed="none",
                    diff="",
                    message=f"Could not read source file: {snapshot}",
                ))
                continue

            try:
                target = _resolve_safe(finding.file, self.repo_path)
                baseline_findings = PythonScanner().scan_file(
                    target,
                    root_path=self.repo_path,
                )
            except (OSError, UnicodeError, SyntaxError, ValueError, RuntimeError) as exc:
                results.append(HealingResult(
                    finding=finding,
                    status="skipped",
                    gate_failed="rescan",
                    diff="",
                    message=f"Could not establish a security baseline: {exc}",
                ))
                continue

            # ── 2. Create a fresh LLM chat session for this finding ───────────
            # A new session per finding means conversation history from one
            # finding never bleeds into another's reasoning.
            provider = GeminiProvider(
                model=self.model,
                system_prompt=self._SYSTEM_PROMPT,
                tools=[read_file_content, replace_code_block],
            )

            user_message = self._build_user_message(finding)
            current_input: Any = user_message
            patch_applied = False
            applied_diff = ""
            final_status = "needs_review"
            final_gate = "none"
            final_message = "Max iterations reached without a verified fix."

            # ── 3. Agentic loop ───────────────────────────────────────────────
            for iteration in range(1, max_iterations + 1):
                console.print(
                    f"  [dim]Cycle {iteration}/{max_iterations}...[/dim]"
                )

                response = provider.send(current_input)

                # ── 3a. LLM wants to call tools ──────────────────────────────
                if response.function_calls:
                    tool_responses = []

                    for call in response.function_calls:
                        # Capture file content BEFORE writing so we can diff
                        pre_patch_content = read_file_content(
                            str((call.args or {}).get("relative_path", "")),
                            self.repo_path,
                        )

                        result_str = self._dispatch_tool_call(call)

                        # If a replace_code_block call succeeded, run validation
                        if call.name == "replace_code_block" and result_str.startswith("SUCCESS"):
                            patch_applied = True

                            # Show the diff
                            post_patch = read_file_content(
                                str((call.args or {}).get("relative_path", "")),
                                self.repo_path,
                            )
                            applied_diff = self._print_diff(
                                pre_patch_content, post_patch,
                                str((call.args or {}).get("relative_path", "")),
                            )

                            # Run 3-gate validation
                            console.print("  [dim]Running verification gates...[/dim]")
                            val = validate_patch_integrity(
                                str((call.args or {}).get("relative_path", "")),
                                self.repo_path,
                                original_cwe_id=finding.cwe_id,
                                baseline_findings=baseline_findings,
                            )

                            if val["success"]:
                                console.print(f"  [bold green]✓ {val['feedback']}[/bold green]")
                                final_status = "fixed"
                                final_gate = "none"
                                final_message = val["feedback"]
                                result_str += f"\n\nVERIFICATION: {val['feedback']}"
                            else:
                                console.print(
                                    f"  [bold red]✗ Gate '{val['gate']}' failed:[/bold red] "
                                    f"{val['feedback']}"
                                )
                                result_str += (
                                    f"\n\nVERIFICATION FAILED (gate={val['gate']}):\n"
                                    f"{val['feedback']}"
                                )
                                final_gate = val["gate"]
                                final_message = val["feedback"]

                        # Pack tool response for the next LLM turn
                        tool_responses.append(
                            genai_types.Part.from_function_response(
                                name=call.name,
                                response={"result": result_str},
                            )
                        )

                    # If validation passed, stop looping for this finding
                    if final_status == "fixed":
                        break

                    current_input = tool_responses

                # ── 3b. LLM concluded with a text response (no more tool calls) ─
                else:
                    console.print(
                        f"  [bold green]✓ Agent concluded:[/bold green] "
                        f"{response.text}"
                    )
                    if patch_applied and final_status != "fixed":
                        # LLM stopped but validation never passed → needs review
                        final_status = "needs_review"
                    break

            # ── 4. Rollback if not fixed ──────────────────────────────────────
            if final_status != "fixed" and patch_applied:
                console.print(
                    f"  [bold red]⟲ Rolling back changes to '{finding.file}'...[/bold red]"
                )
                try:
                    _restore_snapshot(finding.file, self.repo_path, snapshot)
                    console.print("  [yellow]↩ File restored to original state.[/yellow]")
                except Exception as exc:  # noqa: BLE001
                    final_status = "rollback_failed"
                    final_gate = "rollback"
                    final_message = (
                        f"{final_message} Rollback failed; manually restore "
                        f"'{finding.file}': {exc}"
                    )
                    console.print(f"  [bold red]{final_message}[/bold red]")

            results.append(HealingResult(
                finding=finding,
                status=final_status,
                gate_failed=final_gate,
                diff=applied_diff,
                message=final_message,
            ))

            status_colour = {
                "fixed": "green",
                "rollback_failed": "red",
            }.get(final_status, "yellow")
            console.print(
                f"  [bold {status_colour}]Status: {final_status.upper()}[/bold {status_colour}]\n"
            )

        return results
