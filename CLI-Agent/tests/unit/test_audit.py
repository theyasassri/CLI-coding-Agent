from __future__ import annotations

from types import SimpleNamespace

import pytest
from click.testing import CliRunner

import cli.commands.audit as audit
import cli.main as main
from cli.commands.audit import _enforce_ci_threshold
from scanner.base import Finding


def make_finding(severity: str) -> Finding:
    return Finding(
        file="sample.py",
        line=1,
        col=0,
        severity=severity,
        cwe_id="CWE-95",
        description="Test finding",
        fix_hint="",
    )


def test_ci_threshold_exits_for_unresolved_findings() -> None:
    with pytest.raises(SystemExit) as exc_info:
        _enforce_ci_threshold([make_finding("HIGH")], "medium")

    assert exc_info.value.code == 1


def test_ci_threshold_ignores_findings_below_threshold() -> None:
    _enforce_ci_threshold([make_finding("LOW")], "high")


def test_ci_dry_run_exits_when_finding_meets_threshold(tmp_path, monkeypatch) -> None:
    settings = SimpleNamespace(
        scanner=SimpleNamespace(min_severity="low"),
        rag=SimpleNamespace(top_k=1, final_k=1),
    )
    finding = make_finding("HIGH")

    class Scanner:
        def scan(self, path):
            return [finding]

        def scan_strict(self, path):
            return self.scan(path)

    class Retriever:
        def __init__(self, store_manager):
            pass

        def enrich_findings(self, findings, top_k, final_k):
            pass

    monkeypatch.setattr(audit, "load_settings", lambda **kwargs: settings)
    monkeypatch.setattr(audit, "PythonScanner", Scanner)
    monkeypatch.setattr(audit, "VectorStoreManager", lambda: object())
    monkeypatch.setattr(audit, "KnowledgeRetriever", Retriever)

    with pytest.raises(SystemExit) as exc_info:
        audit.execute_audit_pipeline(
            target_path=str(tmp_path),
            dry_run=True,
            ci=True,
            fail_on="high",
        )

    assert exc_info.value.code == 1


def test_ci_exits_when_initial_scan_is_incomplete(tmp_path, monkeypatch) -> None:
    settings = SimpleNamespace(
        scanner=SimpleNamespace(min_severity="low"),
    )

    class Scanner:
        def scan_strict(self, path):
            raise RuntimeError("could not parse source")

    monkeypatch.setattr(audit, "load_settings", lambda **kwargs: settings)
    monkeypatch.setattr(audit, "PythonScanner", Scanner)

    with pytest.raises(SystemExit) as exc_info:
        audit.execute_audit_pipeline(
            target_path=str(tmp_path),
            ci=True,
        )

    assert exc_info.value.code == 1


def test_scan_forwards_ci_options_to_pipeline(tmp_path, monkeypatch) -> None:
    calls = []

    def fake_pipeline(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(main, "execute_audit_pipeline", fake_pipeline)
    result = CliRunner().invoke(
        main.cli,
        ["scan", str(tmp_path), "--ci", "--fail-on", "high"],
    )

    assert result.exit_code == 0
    assert calls == [
        {
            "target_path": str(tmp_path),
            "dry_run": False,
            "interactive": False,
            "ci": True,
            "fail_on": "high",
        }
    ]
