# tests/unit/test_scanner.py
#
# WHY THESE TESTS MATTER
# ──────────────────────
# The scanner is the only source-of-truth detector.  If it misses a pattern or
# fires a false positive, every downstream layer (RAG, agent, PR) produces
# garbage.  These tests pin the exact line numbers and CWE IDs the scanner
# must produce for known vulnerable code — regressions are caught immediately.

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from scanner.base import Finding
from scanner.python_scanner import PythonScanner


@pytest.fixture()
def scanner() -> PythonScanner:
    return PythonScanner()


@pytest.fixture()
def temp_py_file(tmp_path: Path):
    """
    Helper: write Python source to a temp file and return the path.
    Using tmp_path (pytest's built-in) guarantees cleanup after each test.
    """
    def _write(code: str) -> Path:
        f = tmp_path / "target.py"
        f.write_text(textwrap.dedent(code), encoding="utf-8")
        return f
    return _write


# ─── eval() detection ────────────────────────────────────────────────────────

class TestEvalDetection:
    def test_bare_eval_is_detected(self, scanner, temp_py_file):
        """eval(user_input) must produce a CWE-95 CRITICAL finding."""
        f = temp_py_file("""\
            def run(user_input):
                return eval(user_input)
        """)
        findings = scanner.scan(str(f.parent))
        cwe_ids = [f.cwe_id for f in findings]
        assert "CWE-95" in cwe_ids, "eval() must trigger CWE-95"

    def test_eval_severity_is_critical(self, scanner, temp_py_file):
        f = temp_py_file("eval('1+1')\n")
        findings = scanner.scan(str(f.parent))
        cwe_95 = [f for f in findings if f.cwe_id == "CWE-95"]
        assert all(f.severity == "CRITICAL" for f in cwe_95)

    def test_literal_eval_is_safe(self, scanner, temp_py_file):
        """ast.literal_eval must NOT produce a CWE-95 finding."""
        f = temp_py_file("""\
            import ast
            def run(data):
                return ast.literal_eval(data)
        """)
        findings = scanner.scan(str(f.parent))
        cwe_ids = [f.cwe_id for f in findings]
        assert "CWE-95" not in cwe_ids, "ast.literal_eval() must not trigger CWE-95"

    def test_eval_line_number_is_exact(self, scanner, temp_py_file):
        """The reported line number must match the actual eval() call."""
        code = "x = 1\ny = 2\nresult = eval(input())\n"
        f = temp_py_file(code)
        findings = scanner.scan(str(f.parent))
        cwe_95 = [f for f in findings if f.cwe_id == "CWE-95"]
        assert len(cwe_95) == 1
        assert cwe_95[0].line == 3  # eval() is on line 3


# ─── subprocess shell=True detection ────────────────────────────────────────

class TestSubprocessDetection:
    def test_shell_true_is_detected(self, scanner, temp_py_file):
        """subprocess.run(..., shell=True) must produce a CWE-78 HIGH finding."""
        f = temp_py_file("""\
            import subprocess
            def run(cmd):
                subprocess.run(cmd, shell=True)
        """)
        findings = scanner.scan(str(f.parent))
        cwe_ids = [f.cwe_id for f in findings]
        assert "CWE-78" in cwe_ids

    def test_shell_false_is_safe(self, scanner, temp_py_file):
        """subprocess.run(['ls', '-la'], shell=False) must NOT fire."""
        f = temp_py_file("""\
            import subprocess
            subprocess.run(['ls', '-la'], shell=False)
        """)
        findings = scanner.scan(str(f.parent))
        cwe_ids = [f.cwe_id for f in findings]
        assert "CWE-78" not in cwe_ids

    def test_subprocess_without_shell_kwarg_is_safe(self, scanner, temp_py_file):
        """subprocess.run(['ls']) with no shell kwarg must NOT fire."""
        f = temp_py_file("""\
            import subprocess
            subprocess.run(['ls'])
        """)
        findings = scanner.scan(str(f.parent))
        cwe_ids = [f.cwe_id for f in findings]
        assert "CWE-78" not in cwe_ids


# ─── Clean file ───────────────────────────────────────────────────────────────

class TestCleanFile:
    def test_no_findings_on_clean_code(self, scanner, temp_py_file):
        """A file with no vulnerabilities must return an empty findings list."""
        f = temp_py_file("""\
            import ast

            def safe_eval(data: str):
                return ast.literal_eval(data)

            def run_command(args: list):
                import subprocess
                subprocess.run(args, check=True)
        """)
        findings = scanner.scan(str(f.parent))
        assert findings == [], f"Expected no findings, got: {findings}"


def test_scan_file_propagates_parse_errors(scanner, temp_py_file):
    source = temp_py_file("def broken(:\n    pass\n")

    with pytest.raises(SyntaxError):
        scanner.scan_file(source, root_path=source.parent)


def test_strict_scan_does_not_skip_parse_errors(scanner, temp_py_file):
    source = temp_py_file("def broken(:\n    pass\n")

    with pytest.raises(RuntimeError, match="Could not scan"):
        scanner.scan_strict(str(source.parent))


# ─── Finding dataclass ────────────────────────────────────────────────────────

class TestFindingDataclass:
    def test_to_dict_round_trip(self):
        """Finding.to_dict() must produce a dict with all expected keys."""
        f = Finding(
            file="auth/login.py",
            line=42,
            col=8,
            severity="HIGH",
            cwe_id="CWE-78",
            description="shell=True detected",
            fix_hint="Use a list instead.",
        )
        d = f.to_dict()
        assert d["file"] == "auth/login.py"
        assert d["line"] == 42
        assert d["cwe_id"] == "CWE-78"
        assert d["severity"] == "HIGH"
