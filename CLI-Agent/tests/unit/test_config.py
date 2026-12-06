# tests/unit/test_config.py
#
# WHY THESE TESTS MATTER
# ──────────────────────
# Config is loaded at startup.  If the deep-merge logic or Pydantic validation
# regresses, every scan run will silently use wrong defaults (e.g. wrong model,
# wrong min_severity).  These tests pin the exact merge priority and validate
# that env vars win over YAML.

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from config.loader import load_settings, _deep_update
from config.schema import AuditorSettings


# ─── _deep_update ────────────────────────────────────────────────────────────

class TestDeepUpdate:
    def test_simple_key_override(self):
        base     = {"a": 1, "b": 2}
        override = {"b": 99}
        assert _deep_update(base, override) == {"a": 1, "b": 99}

    def test_nested_dict_merges_not_replaces(self):
        """
        A nested key in override must only change the specified sub-key,
        not wipe out unrelated sub-keys in base.
        """
        base     = {"scanner": {"languages": ["python"], "exclude": [".venv/"]}}
        override = {"scanner": {"min_severity": "high"}}
        result   = _deep_update(base, override)
        # Both original and new keys must coexist
        assert result["scanner"]["languages"] == ["python"]
        assert result["scanner"]["exclude"]   == [".venv/"]
        assert result["scanner"]["min_severity"] == "high"

    def test_override_wins_on_flat_key(self):
        base     = {"x": "old"}
        override = {"x": "new"}
        assert _deep_update(base, override)["x"] == "new"

    def test_base_unchanged(self):
        """_deep_update must not mutate the base dict in-place."""
        base = {"a": {"nested": 1}}
        _deep_update(base, {"a": {"nested": 2}})
        assert base["a"]["nested"] == 1  # base untouched


# ─── load_settings ────────────────────────────────────────────────────────────

class TestLoadSettings:
    def test_defaults_load_without_any_yaml(self, tmp_path, monkeypatch):
        """With no config files anywhere, Pydantic defaults must apply."""
        # Redirect home so ~/.auditor/config.yaml does not interfere
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))

        settings = load_settings(project_root=tmp_path)
        assert isinstance(settings, AuditorSettings)
        assert settings.agent.provider == "gemini"
        assert settings.agent.model   == "gemini-2.5-flash"

    def test_project_yaml_overrides_defaults(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))

        (tmp_path / ".auditor.yaml").write_text(
            yaml.dump({"agent": {"model": "gemini-2.5-pro"}}),
            encoding="utf-8",
        )
        settings = load_settings(project_root=tmp_path)
        assert settings.agent.model == "gemini-2.5-pro"

    def test_env_var_overrides_yaml(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
        monkeypatch.setenv("AUDITOR_MODEL", "gemini-2.5-flash-lite")

        (tmp_path / ".auditor.yaml").write_text(
            yaml.dump({"agent": {"model": "gemini-2.5-pro"}}),
            encoding="utf-8",
        )
        settings = load_settings(project_root=tmp_path)
        # Env var must beat the YAML value
        assert settings.agent.model == "gemini-2.5-flash-lite"

    def test_invalid_yaml_raises(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))

        (tmp_path / ".auditor.yaml").write_text("key: [invalid yaml\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Invalid YAML"):
            load_settings(project_root=tmp_path)

    def test_min_severity_enum_validates(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))

        (tmp_path / ".auditor.yaml").write_text(
            yaml.dump({"scanner": {"min_severity": "ultra"}}),
            encoding="utf-8",
        )
        with pytest.raises(Exception):  # pydantic.ValidationError
            load_settings(project_root=tmp_path)
