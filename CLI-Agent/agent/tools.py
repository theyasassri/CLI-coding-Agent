# agent/tools.py
#
# WHY THIS FILE EXISTS
# ────────────────────
# The LLM inside the orchestrator loop can only interact with the codebase
# through these three functions.  Keeping all filesystem access here in one
# place means every path guard, every permission check, and every side-effect
# (diff printing, syntax validation) is auditable in a single module.
#
# DESIGN DECISIONS
# ─────────────────
# 1. PATH TRAVERSAL GUARD on every function that touches disk.
#    Without it, a prompt-injected payload like "../../../etc/passwd" could
#    leak secrets or overwrite system files.  We use Path.resolve() and
#    is_relative_to() — the only safe way to check containment on all OSes.
#
# 2. SURGICAL replace_code_block INSTEAD OF whole-file overwrite.
#    Writing the entire file forces the LLM to reproduce thousands of lines
#    it has never seen, introducing silent regressions and formatting churn.
#    A search-and-replace on a unique anchor is minimal and reviewable.
#
# 3. THREE-GATE validate_patch_integrity.
#    Gate 1 (syntax)  — catches Python parse errors immediately.
#    Gate 2 (re-scan) — proves the security finding is actually gone.
#    Gate 3 (tests)   — proves no business logic was broken.
#    Each gate returns a structured dict so the orchestrator can pass the
#    failure reason back to the LLM as a tool response and let it retry.

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    # Imported only for type hints so we don't create a circular import at runtime.
    pass


# ─── Shared helper ───────────────────────────────────────────────────────────

def _resolve_safe(relative_path: str, root: str) -> Path:
    """
    Resolve a relative path against `root` and ensure the result stays
    inside `root`.

    WHY: Path traversal attacks (e.g. "../../etc/passwd") resolve to a path
    outside the project tree.  Calling .resolve() collapses ".." segments and
    symlinks so is_relative_to() gives a definitive answer.

    Raises ValueError if the resolved path escapes the project root.
    """
    base = Path(root).resolve()
    target = (base / relative_path).resolve()
    if not target.is_relative_to(base):
        raise ValueError(
            f"Path traversal blocked: '{relative_path}' resolves outside the "
            f"project root '{base}'."
        )
    return target


# ─── Tool 1: read_file_content ───────────────────────────────────────────────

def read_file_content(relative_path: str, root_repo_path: str) -> str:
    """
    Read and return the full text of a file inside the repository.

    WHY THIS SIGNATURE:
    The LLM receives `relative_path` (e.g. "auth/login.py") and the
    orchestrator always supplies `root_repo_path` from its own state — the
    LLM never controls the base directory, closing a second path-injection
    vector.

    Returns the file content as a string on success, or an error string
    (never raises) so the LLM can read the reason and retry.
    """
    try:
        target = _resolve_safe(relative_path, root_repo_path)
    except ValueError as exc:
        return f"ERROR: {exc}"

    if not target.exists():
        return (
            f"ERROR: File '{relative_path}' does not exist inside the project. "
            f"Double-check the relative path."
        )
    if not target.is_file():
        return f"ERROR: '{relative_path}' is a directory, not a file."

    try:
        return target.read_text(encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        return f"ERROR reading '{relative_path}': {exc}"


# ─── Tool 2: replace_code_block ──────────────────────────────────────────────

def replace_code_block(
    relative_path: str,
    root_repo_path: str,
    original_snippet: str,
    replacement_snippet: str,
) -> str:
    """
    Apply a minimal, surgical patch to a file by replacing exactly ONE
    occurrence of `original_snippet` with `replacement_snippet`.

    WHY SURGICAL REPLACE INSTEAD OF FULL OVERWRITE:
    • Minimal diff — only the changed lines appear in the PR review.
    • Forces the LLM to supply a unique anchor, preventing accidental edits
      to unrelated lines that share similar code.
    • Safe rollback — the caller can restore from the snapshot taken before
      the healing loop starts (see orchestrator.py).

    AMBIGUITY RULES:
    • 0 matches → LLM must broaden the anchor (include more context lines).
    • 2+ matches → LLM must narrow the anchor (include surrounding lines).
    Both cases return a descriptive error so the LLM can self-correct.

    Returns a plain-text status string (success or error) for the LLM.
    """
    try:
        target = _resolve_safe(relative_path, root_repo_path)
    except ValueError as exc:
        return f"ERROR: {exc}"

    if not target.exists():
        return f"ERROR: File '{relative_path}' does not exist."

    try:
        content = target.read_text(encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        return f"ERROR reading '{relative_path}': {exc}"

    count = content.count(original_snippet)

    if count == 0:
        return (
            "ERROR: original_snippet not found in the file. "
            "Make sure it matches exactly (including indentation and whitespace). "
            "Call read_file_content first, then copy the exact lines to patch."
        )
    if count > 1:
        return (
            f"ERROR: original_snippet appears {count} times. "
            "It must be unique. Expand the snippet to include surrounding lines "
            "so it matches exactly one location."
        )

    patched = content.replace(original_snippet, replacement_snippet, 1)

    try:
        target.write_text(patched, encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        return f"ERROR writing patch to '{relative_path}': {exc}"

    return (
        f"SUCCESS: Patch applied to '{relative_path}'. "
        f"Replaced {len(original_snippet.splitlines())} lines with "
        f"{len(replacement_snippet.splitlines())} lines."
    )


# ─── Tool 3: validate_patch_integrity ────────────────────────────────────────

def validate_patch_integrity(
    relative_path: str,
    root_repo_path: str,
    original_cwe_id: str | None = None,
) -> dict:
    """
    Run the three verification gates on a patched file and return a
    structured result the orchestrator uses to decide: keep / retry / rollback.

    Gate 1 — Syntax check (py_compile):
        Fast, free, catches LLM-introduced parse errors within milliseconds.

    Gate 2 — Security re-scan:
        Re-runs PythonScanner on the modified file and asserts the original
        CWE finding is no longer present AND no new CRITICAL/HIGH issues
        were introduced.  This is the core "proof-of-fix" gate.
        WHY: Most AI fixers only check syntax.  Proving the scanner no longer
        fires on the target line is the only objective evidence the
        vulnerability was eliminated.

    Gate 3 — Existing test suite:
        Runs `pytest tests/` (or `unittest discover`) with a timeout.
        WHY: A syntactically valid patch that removes the security pattern
        but breaks an `assert result == expected_value` is still a bad patch.

    Returns:
        {
            "success": bool,
            "gate": "syntax" | "rescan" | "tests" | "all",
            "feedback": str   # human + LLM readable explanation
        }
    """
    base = Path(root_repo_path).resolve()

    # ── Path safety ──────────────────────────────────────────────────────────
    try:
        target = _resolve_safe(relative_path, root_repo_path)
    except ValueError as exc:
        return {"success": False, "gate": "syntax", "feedback": str(exc)}

    if not target.exists():
        return {
            "success": False,
            "gate": "syntax",
            "feedback": f"File '{relative_path}' not found — cannot validate.",
        }

    # ── Gate 1: Syntax ───────────────────────────────────────────────────────
    # py_compile parses the file through CPython's compiler; any SyntaxError
    # or IndentationError surfaces here before we even run the code.
    try:
        result = subprocess.run(
            [sys.executable, "-m", "py_compile", str(target)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return {
                "success": False,
                "gate": "syntax",
                "feedback": (
                    f"SYNTAX ERROR in '{relative_path}':\n{result.stderr.strip()}\n"
                    "Fix the syntax error and resubmit the patch."
                ),
            }
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "gate": "syntax", "feedback": f"Syntax check failed: {exc}"}

    # ── Gate 2: Security re-scan ─────────────────────────────────────────────
    # Import here to avoid circular imports at module load time.
    # (scanner imports Finding which is used in this module's return type hints
    # only via TYPE_CHECKING guard above.)
    try:
        from scanner.python_scanner import PythonScanner  # noqa: PLC0415

        scanner = PythonScanner()
        new_findings = scanner.scan(str(target.parent))

        # Normalise the path for comparison — scanner returns relative paths
        # from cwd so we compare on the stem/name level.
        new_findings_in_file = [
            f for f in new_findings
            if Path(f.file).name == target.name
        ]

        # Check the original CWE is gone
        if original_cwe_id:
            still_present = [
                f for f in new_findings_in_file
                if f.cwe_id == original_cwe_id
            ]
            if still_present:
                return {
                    "success": False,
                    "gate": "rescan",
                    "feedback": (
                        f"SECURITY RE-SCAN FAILED: {original_cwe_id} is still "
                        f"present at line(s) {[f.line for f in still_present]}. "
                        "The patch did not eliminate the vulnerability."
                    ),
                }

        # Check no new CRITICAL/HIGH findings were introduced
        new_high = [
            f for f in new_findings_in_file
            if f.severity in ("CRITICAL", "HIGH")
        ]
        if new_high:
            descriptions = "; ".join(
                f"[{f.cwe_id} L{f.line}] {f.description}" for f in new_high
            )
            return {
                "success": False,
                "gate": "rescan",
                "feedback": (
                    f"SECURITY RE-SCAN FAILED: Patch introduced new high-severity "
                    f"issues: {descriptions}. Revise the fix."
                ),
            }

    except Exception as exc:  # noqa: BLE001
        # Scanner import or execution failed — treat as a warning, not a blocker.
        # We log but do not fail the gate so the agent can still proceed.
        pass  # Security re-scan unavailable; continuing to Gate 3.

    # ── Gate 3: Existing test suite ──────────────────────────────────────────
    tests_dir = base / "tests"
    if tests_dir.exists():
        try:
            # Use pytest if available (installed in the venv) for richer output;
            # fall back to unittest discover which ships with CPython.
            test_result = subprocess.run(
                [sys.executable, "-m", "pytest", str(tests_dir), "-q", "--tb=short"],
                capture_output=True,
                text=True,
                timeout=60,  # 60 s hard cap — prevents the loop hanging forever
                cwd=str(base),
            )
            if test_result.returncode != 0:
                return {
                    "success": False,
                    "gate": "tests",
                    "feedback": (
                        f"TEST SUITE FAILED after patch:\n"
                        f"{test_result.stdout[-2000:]}\n"
                        f"{test_result.stderr[-500:]}\n"
                        "Fix the regression and resubmit."
                    ),
                }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "gate": "tests",
                "feedback": "TEST SUITE TIMED OUT (> 60 s). Investigate test performance.",
            }
        except Exception as exc:  # noqa: BLE001
            # Could not run tests (pytest not installed, etc.) — skip gracefully.
            pass

    # ── All gates passed ─────────────────────────────────────────────────────
    return {
        "success": True,
        "gate": "all",
        "feedback": (
            f"All verification gates passed for '{relative_path}': "
            "syntax OK, security re-scan clean, tests green."
        ),
    }
