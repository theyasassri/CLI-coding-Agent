# tests/unit/test_tools.py
#
# WHY THESE TESTS MATTER
# ──────────────────────
# agent/tools.py is the only code that actually writes to disk on behalf of the
# LLM.  Every path guard, every error message format, and every edge case in
# replace_code_block must be pinned here.  If a path traversal guard breaks
# or the ambiguity detection regresses, an adversarial prompt could escape the
# project root or silently corrupt the wrong file.

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

import pytest

from agent.tools import (
    _resolve_safe,
    read_file_content,
    replace_code_block,
    validate_patch_integrity,
)
from scanner.base import Finding
from scanner.python_scanner import PythonScanner


@pytest.fixture()
def project(tmp_path: Path):
    """
    Create a minimal temporary project tree:
        <tmp>/
            myfile.py
            subdir/
                nested.py
    """
    (tmp_path / "myfile.py").write_text("x = eval(input())\n", encoding="utf-8")
    sub = tmp_path / "subdir"
    sub.mkdir()
    (sub / "nested.py").write_text("print('hello')\n", encoding="utf-8")
    return tmp_path


# ─── _resolve_safe ────────────────────────────────────────────────────────────

class TestResolveSafe:
    def test_valid_path_resolves(self, project):
        p = _resolve_safe("myfile.py", str(project))
        assert p == project / "myfile.py"

    def test_nested_path_resolves(self, project):
        p = _resolve_safe("subdir/nested.py", str(project))
        assert p == project / "subdir" / "nested.py"

    def test_traversal_raises(self, project):
        """../../etc/passwd must be blocked."""
        with pytest.raises(ValueError, match="Path traversal blocked"):
            _resolve_safe("../../etc/passwd", str(project))

    def test_absolute_path_inside_root_blocked(self, project, tmp_path):
        """Absolute paths outside root must be blocked (posix-style)."""
        outside = Path(tempfile.mkdtemp())
        with pytest.raises(ValueError):
            _resolve_safe(str(outside / "evil.py"), str(project))


# ─── read_file_content ────────────────────────────────────────────────────────

class TestReadFileContent:
    def test_reads_existing_file(self, project):
        content = read_file_content("myfile.py", str(project))
        assert "eval" in content

    def test_missing_file_returns_error_string(self, project):
        result = read_file_content("nonexistent.py", str(project))
        assert result.startswith("ERROR")

    def test_directory_returns_error_string(self, project):
        result = read_file_content("subdir", str(project))
        assert result.startswith("ERROR")

    def test_traversal_returns_error_string(self, project):
        result = read_file_content("../../etc/passwd", str(project))
        assert result.startswith("ERROR")


# ─── replace_code_block ──────────────────────────────────────────────────────

class TestReplaceCodeBlock:
    def test_successful_replacement(self, project):
        result = replace_code_block(
            "myfile.py",
            str(project),
            original_snippet="x = eval(input())\n",
            replacement_snippet="import ast\nx = ast.literal_eval(input())\n",
        )
        assert result.startswith("SUCCESS")
        content = (project / "myfile.py").read_text()
        assert "ast.literal_eval" in content
        # The bare dangerous pattern "= eval(" must be gone;
        # "literal_eval(" is safe and expected to remain.
        assert "= eval(" not in content

    def test_snippet_not_found_returns_error(self, project):
        result = replace_code_block(
            "myfile.py",
            str(project),
            original_snippet="this_line_does_not_exist()\n",
            replacement_snippet="pass\n",
        )
        assert result.startswith("ERROR")
        assert "not found" in result.lower()

    def test_ambiguous_snippet_returns_error(self, project):
        """When original_snippet appears twice, the tool must refuse to patch."""
        (project / "myfile.py").write_text(
            "x = 1\nx = 1\n", encoding="utf-8"
        )
        result = replace_code_block(
            "myfile.py",
            str(project),
            original_snippet="x = 1\n",
            replacement_snippet="x = 2\n",
        )
        assert result.startswith("ERROR")
        assert "2 times" in result or "appears" in result

    def test_traversal_returns_error(self, project):
        result = replace_code_block(
            "../../evil.py",
            str(project),
            original_snippet="x",
            replacement_snippet="y",
        )
        assert result.startswith("ERROR")

    def test_missing_file_returns_error(self, project):
        result = replace_code_block(
            "ghost.py",
            str(project),
            original_snippet="x",
            replacement_snippet="y",
        )
        assert result.startswith("ERROR")


# ─── validate_patch_integrity ─────────────────────────────────────────────────

class TestValidatePatchIntegrity:
    def test_valid_syntax_passes_gate1(self, project):
        # myfile.py starts with valid Python
        result = validate_patch_integrity("myfile.py", str(project))
        # May fail gate 2 or 3 but gate 1 must pass (no syntax error returned)
        assert result["gate"] != "syntax" or result["success"]

    def test_syntax_error_fails_gate1(self, project):
        (project / "broken.py").write_text(
            "def foo(\n    # intentional syntax error\n", encoding="utf-8"
        )
        result = validate_patch_integrity("broken.py", str(project))
        assert result["success"] is False
        assert result["gate"] == "syntax"
        assert "SYNTAX" in result["feedback"].upper()

    def test_missing_file_fails(self, project):
        result = validate_patch_integrity("ghost.py", str(project))
        assert result["success"] is False

    def test_traversal_fails(self, project):
        result = validate_patch_integrity("../../etc/passwd", str(project))
        assert result["success"] is False

    def test_rescan_error_fails_closed(self, project, monkeypatch):
        def fail_scan(self, file_path, root_path=None):
            raise RuntimeError("scanner unavailable")

        monkeypatch.setattr(PythonScanner, "scan_file", fail_scan)
        result = validate_patch_integrity("myfile.py", str(project))

        assert result["success"] is False
        assert result["gate"] == "rescan"
        assert result["gates"] == {
            "syntax": "passed",
            "rescan": "failed",
            "tests": "not_run",
        }
        assert "scanner unavailable" in result["feedback"]

    def test_same_basename_finding_is_not_attributed_to_target(self, project, monkeypatch):
        (project / "myfile.py").write_text("value = 1\n", encoding="utf-8")
        other_file_finding = Finding(
            file=f"{project.name}/other/myfile.py",
            line=1,
            col=0,
            severity="CRITICAL",
            cwe_id="CWE-95",
            description="Finding belongs to a different file.",
            fix_hint="",
        )
        monkeypatch.setattr(
            PythonScanner,
            "scan_file",
            lambda self, file_path, root_path=None: [other_file_finding],
        )
        result = validate_patch_integrity("myfile.py", str(project))

        assert result["gate"] == "tests"
        assert result["gates"]["rescan"] == "passed"
        assert result["gates"]["tests"] == "not_run"

    def test_preexisting_high_finding_is_not_reported_as_new(self, project, monkeypatch):
        (project / "myfile.py").write_text("value = 1\n", encoding="utf-8")
        existing_finding = Finding(
            file=f"{project.name}/myfile.py",
            line=1,
            col=0,
            severity="HIGH",
            cwe_id="CWE-78",
            description="Pre-existing high severity finding.",
            fix_hint="",
        )
        monkeypatch.setattr(
            PythonScanner,
            "scan_file",
            lambda self, file_path, root_path=None: [existing_finding],
        )

        result = validate_patch_integrity(
            "myfile.py",
            str(project),
            original_cwe_id="CWE-95",
            baseline_findings=[existing_finding],
        )

        assert result["gate"] == "tests"
        assert result["gates"]["rescan"] == "passed"

    def test_new_high_finding_fails_against_baseline(self, project, monkeypatch):
        (project / "myfile.py").write_text("value = 1\n", encoding="utf-8")
        introduced_finding = Finding(
            file=f"{project.name}/myfile.py",
            line=1,
            col=0,
            severity="HIGH",
            cwe_id="CWE-78",
            description="New high severity finding.",
            fix_hint="",
        )
        monkeypatch.setattr(
            PythonScanner,
            "scan_file",
            lambda self, file_path, root_path=None: [introduced_finding],
        )

        result = validate_patch_integrity(
            "myfile.py",
            str(project),
            baseline_findings=[],
        )

        assert result["success"] is False
        assert result["gate"] == "rescan"
        assert "introduced new high-severity" in result["feedback"]

    def test_baseline_cwe_count_must_decrease(self, project, monkeypatch):
        (project / "myfile.py").write_text("value = 1\n", encoding="utf-8")
        baseline = [
            Finding(
                file=f"{project.name}/myfile.py",
                line=line,
                col=0,
                severity="CRITICAL",
                cwe_id="CWE-95",
                description="Direct eval finding.",
                fix_hint="",
            )
            for line in (1, 2)
        ]
        monkeypatch.setattr(
            PythonScanner,
            "scan_file",
            lambda self, file_path, root_path=None: baseline[:1],
        )

        result = validate_patch_integrity(
            "myfile.py",
            str(project),
            original_cwe_id="CWE-95",
            baseline_findings=baseline,
        )

        assert result["gate"] == "tests"
        assert result["gates"]["rescan"] == "passed"

    def test_missing_test_suite_does_not_count_as_verified(self, project, monkeypatch):
        (project / "myfile.py").write_text("value = 1\n", encoding="utf-8")
        monkeypatch.setattr(
            PythonScanner,
            "scan_file",
            lambda self, file_path, root_path=None: [],
        )

        result = validate_patch_integrity("myfile.py", str(project))

        assert result["success"] is False
        assert result["gate"] == "tests"
        assert result["gates"]["tests"] == "not_run"
        assert "cannot be verified" in result["feedback"]

    def test_test_runner_error_fails_closed(self, project, monkeypatch):
        (project / "myfile.py").write_text("value = 1\n", encoding="utf-8")
        (project / "tests").mkdir()
        monkeypatch.setattr(
            PythonScanner,
            "scan_file",
            lambda self, file_path, root_path=None: [],
        )

        def fail_pytest(command, **kwargs):
            if "py_compile" in command:
                return subprocess.CompletedProcess(command, 0, "", "")
            raise OSError("pytest could not start")

        monkeypatch.setattr("agent.tools.subprocess.run", fail_pytest)
        result = validate_patch_integrity("myfile.py", str(project))

        assert result["success"] is False
        assert result["gate"] == "tests"
        assert result["gates"]["tests"] == "failed"
        assert "pytest could not start" in result["feedback"]

    def test_all_gates_must_pass_for_verified_success(self, project, monkeypatch):
        (project / "myfile.py").write_text("value = 1\n", encoding="utf-8")
        tests_dir = project / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
        monkeypatch.setattr(
            PythonScanner,
            "scan_file",
            lambda self, file_path, root_path=None: [],
        )

        result = validate_patch_integrity("myfile.py", str(project))

        assert result["success"] is True
        assert result["gate"] == "all"
        assert result["gates"] == {
            "syntax": "passed",
            "rescan": "passed",
            "tests": "passed",
        }
