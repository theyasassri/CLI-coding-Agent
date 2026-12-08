from __future__ import annotations

from types import SimpleNamespace

from rich.console import Console

import agent.orchestrator as orchestrator_module
import cli.display as display
from scanner.base import Finding


def test_rollback_failure_is_reported_in_result_and_summary(tmp_path, monkeypatch):
    source = tmp_path / "source.py"
    source.write_text("value = 1\n", encoding="utf-8")
    finding = Finding(
        file="source.py",
        line=1,
        col=0,
        severity="CRITICAL",
        cwe_id="CWE-95",
        description="Test finding",
        fix_hint="",
    )

    class FakeProvider:
        def __init__(self, **kwargs):
            pass

        def send(self, message):
            return SimpleNamespace(
                function_calls=[
                    SimpleNamespace(
                        name="replace_code_block",
                        args={
                            "relative_path": "source.py",
                            "original_snippet": "value = 1\n",
                            "replacement_snippet": "value = 2\n",
                        },
                    )
                ],
                text="",
            )

    def fail_rollback(relative_path, repo_path, snapshot):
        raise OSError("disk write failed")

    monkeypatch.setattr(orchestrator_module, "GeminiProvider", FakeProvider)
    monkeypatch.setattr(
        orchestrator_module,
        "validate_patch_integrity",
        lambda *args, **kwargs: {
            "success": False,
            "gate": "tests",
            "feedback": "Tests failed.",
        },
    )
    monkeypatch.setattr(orchestrator_module, "_restore_snapshot", fail_rollback)

    orchestrator = orchestrator_module.CodeRepairOrchestrator(str(tmp_path))
    results = orchestrator.execute_self_healing_loop([finding], max_iterations=1)

    assert results[0].status == "rollback_failed"
    assert results[0].gate_failed == "rollback"
    assert "disk write failed" in results[0].message
    assert source.read_text(encoding="utf-8") == "value = 2\n"

    recorded_console = Console(record=True, width=120)
    monkeypatch.setattr(display, "console", recorded_console)
    display.print_healing_summary(results)
    summary = recorded_console.export_text()

    assert "ROLLBACK_FAILED" in summary
    assert "1 rollback failed" in summary


def test_baseline_refreshes_before_each_finding(tmp_path, monkeypatch):
    source = tmp_path / "source.py"
    source.write_text(
        "value = eval(input())\nsubprocess.run(command, shell=True)\n",
        encoding="utf-8",
    )
    findings = [
        Finding(
            file="source.py",
            line=1,
            col=8,
            severity="CRITICAL",
            cwe_id="CWE-95",
            description="Direct eval finding.",
            fix_hint="",
        ),
        Finding(
            file="source.py",
            line=2,
            col=0,
            severity="HIGH",
            cwe_id="CWE-78",
            description="Shell execution finding.",
            fix_hint="",
        ),
    ]
    captured_baselines = []

    def scan_file(self, file_path, root_path=None):
        contents = source.read_text(encoding="utf-8")
        relative_file = f"{tmp_path.name}/source.py"
        results = []
        if "eval(" in contents:
            results.append(
                Finding(
                    file=relative_file,
                    line=1,
                    col=8,
                    severity="CRITICAL",
                    cwe_id="CWE-95",
                    description="Direct eval finding.",
                    fix_hint="",
                )
            )
        if "shell=True" in contents:
            results.append(
                Finding(
                    file=relative_file,
                    line=2,
                    col=0,
                    severity="HIGH",
                    cwe_id="CWE-78",
                    description="Shell execution finding.",
                    fix_hint="",
                )
            )
        return results

    class FakeProvider:
        instances = 0

        def __init__(self, **kwargs):
            self.index = FakeProvider.instances
            FakeProvider.instances += 1

        def send(self, message):
            calls = [
                {
                    "relative_path": "source.py",
                    "original_snippet": "value = eval(input())\n",
                    "replacement_snippet": "value = 1\n",
                },
                {
                    "relative_path": "source.py",
                    "original_snippet": "subprocess.run(command, shell=True)\n",
                    "replacement_snippet": "subprocess.run(['echo', 'safe'])\n",
                },
            ]
            return SimpleNamespace(
                function_calls=[
                    SimpleNamespace(name="replace_code_block", args=calls[self.index])
                ],
                text="",
            )

    def validate(relative_path, repo_path, original_cwe_id, baseline_findings):
        captured_baselines.append([finding.cwe_id for finding in baseline_findings])
        return {"success": True, "gate": "all", "feedback": "Verified."}

    monkeypatch.setattr(orchestrator_module.PythonScanner, "scan_file", scan_file)
    monkeypatch.setattr(orchestrator_module, "GeminiProvider", FakeProvider)
    monkeypatch.setattr(orchestrator_module, "validate_patch_integrity", validate)

    orchestrator = orchestrator_module.CodeRepairOrchestrator(str(tmp_path))
    results = orchestrator.execute_self_healing_loop(findings, max_iterations=1)

    assert [result.status for result in results] == ["fixed", "fixed"]
    assert captured_baselines == [["CWE-95", "CWE-78"], ["CWE-78"]]


def test_baseline_scan_error_skips_remediation(tmp_path, monkeypatch):
    source = tmp_path / "source.py"
    source.write_text("value = 1\n", encoding="utf-8")
    finding = Finding(
        file="source.py",
        line=1,
        col=0,
        severity="HIGH",
        cwe_id="CWE-78",
        description="Test finding",
        fix_hint="",
    )

    def fail_scan(self, file_path, root_path=None):
        raise OSError("source cannot be read")

    def unexpected_provider(**kwargs):
        raise AssertionError("Provider must not start when baseline scan fails")

    monkeypatch.setattr(orchestrator_module.PythonScanner, "scan_file", fail_scan)
    monkeypatch.setattr(orchestrator_module, "GeminiProvider", unexpected_provider)

    orchestrator = orchestrator_module.CodeRepairOrchestrator(str(tmp_path))
    results = orchestrator.execute_self_healing_loop([finding], max_iterations=1)

    assert results[0].status == "skipped"
    assert results[0].gate_failed == "rescan"
    assert "Could not establish a security baseline" in results[0].message
