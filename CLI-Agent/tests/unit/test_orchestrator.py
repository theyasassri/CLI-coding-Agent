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
