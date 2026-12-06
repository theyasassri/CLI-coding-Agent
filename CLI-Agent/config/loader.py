# config/loader.py
#
# WHY THIS FILE EXISTS
# ────────────────────
# Config is loaded from two places (layered priority):
#   1. ~/.auditor/config.yaml  — user-global defaults (created once on first run)
#   2. .auditor.yaml           — project-local overrides (committed to the repo)
#
# Project-level keys always win.  This matches the convention used by tools
# like ESLint (.eslintrc), ruff (pyproject.toml), and black.
#
# WHY PYDANTIC + YAML INSTEAD OF raw dict:
#   • Pydantic validates every field (wrong type → clear error at startup, not
#     a cryptic KeyError deep inside the scan loop).
#   • Fields have documented defaults so a minimal .auditor.yaml only needs
#     to override what matters.
#   • deep_update() merges nested dicts so you can override just one scanner
#     key without having to repeat all the others.

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from config.schema import AuditorSettings


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _deep_update(base: dict, override: dict) -> dict:
    """
    Recursively merge `override` into `base`.

    WHY RECURSIVE (not dict.update):
    A flat update would completely replace a nested dict key.  For example:
        base     = {"scanner": {"languages": ["python"], "exclude": [".venv/"]}}
        override = {"scanner": {"min_severity": "high"}}
    A flat update would erase "languages" and "exclude".  Deep update merges
    each sub-dict key-by-key, so only "min_severity" is changed.
    """
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_update(result[key], value)
        else:
            result[key] = value
    return result


def _load_yaml_safe(path: Path) -> dict:
    """
    Load a YAML file and return its contents as a dict.
    Returns an empty dict if the file does not exist or is empty.
    Uses yaml.safe_load() — NEVER yaml.load() — to prevent arbitrary Python
    object deserialization (a known yaml security footgun).
    """
    if not path.exists():
        return {}
    try:
        content = path.read_text(encoding="utf-8")
        data = yaml.safe_load(content)
        return data if isinstance(data, dict) else {}
    except yaml.YAMLError as exc:
        # Surface a readable error so the developer can fix the YAML
        raise ValueError(f"Invalid YAML in '{path}': {exc}") from exc


# ─── Public API ──────────────────────────────────────────────────────────────

def load_settings(project_root: str | Path | None = None) -> AuditorSettings:
    """
    Load, merge, and validate CodeAuditor settings.

    Priority (highest last wins):
        Pydantic defaults  <  global config  <  project config  <  env vars

    Args:
        project_root: Directory to search for .auditor.yaml.
                      Defaults to the current working directory.

    Returns:
        A fully-validated AuditorSettings instance.

    Raises:
        ValueError: if either YAML file has invalid syntax.
        pydantic.ValidationError: if a field has the wrong type.
    """
    # ── 1. Global defaults from ~/.auditor/config.yaml ───────────────────────
    global_config_path = Path.home() / ".auditor" / "config.yaml"
    global_data = _load_yaml_safe(global_config_path)

    # ── 2. Project-local overrides from .auditor.yaml ────────────────────────
    root = Path(project_root).resolve() if project_root else Path.cwd()
    project_config_path = root / ".auditor.yaml"
    project_data = _load_yaml_safe(project_config_path)

    # ── 3. Deep-merge (project wins on every key it defines) ─────────────────
    merged = _deep_update(global_data, project_data)

    # ── 4. Environment variable overrides ────────────────────────────────────
    # Allow the most common per-run overrides to be set via env vars,
    # which is the safest way to pass secrets in CI pipelines.
    env_overrides: dict[str, Any] = {}

    if os.getenv("AUDITOR_PROVIDER"):
        env_overrides.setdefault("agent", {})["provider"] = os.environ["AUDITOR_PROVIDER"]

    if os.getenv("AUDITOR_MODEL"):
        env_overrides.setdefault("agent", {})["model"] = os.environ["AUDITOR_MODEL"]

    if os.getenv("AUDITOR_MAX_ITERATIONS"):
        try:
            env_overrides.setdefault("agent", {})["max_iterations"] = int(
                os.environ["AUDITOR_MAX_ITERATIONS"]
            )
        except ValueError:
            pass  # Ignore malformed env var — Pydantic default will apply

    merged = _deep_update(merged, env_overrides)

    # ── 5. Validate & return ─────────────────────────────────────────────────
    # Pydantic will raise ValidationError with a clear message if any field
    # fails type coercion.  Let it bubble up — the CLI catches it and prints
    # a user-friendly error.
    return AuditorSettings.model_validate(merged)
