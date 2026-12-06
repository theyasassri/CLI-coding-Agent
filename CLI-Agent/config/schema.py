# config/schema.py
#
# WHY PYDANTIC MODELS:
# Every field is typed, has a default, and is validated on load.
# If a developer writes "min_severity: ultra" in .auditor.yaml, Pydantic
# raises a clear error at startup — not a silent KeyError mid-scan.

from __future__ import annotations

from pydantic import BaseModel, Field
from typing import List, Literal


class ScannerConfig(BaseModel):
    # Languages to scan.  Each value maps to a concrete BaseScanner subclass.
    languages: List[str] = Field(default_factory=lambda: ["python"])

    # Relative directory patterns to skip during file traversal.
    exclude: List[str] = Field(
        default_factory=lambda: ["tests/", "node_modules/", ".venv/", "env/", "dist/", "build/"]
    )

    # Only findings at or above this severity are reported.
    # Literal enforces the allowed values at config-load time.
    min_severity: Literal["critical", "high", "medium", "low"] = "medium"


class QualityThresholds(BaseModel):
    # Minimum test coverage percentage (0–100).
    min_coverage: int = Field(default=80, ge=0, le=100)

    # Maximum cyclomatic complexity per function (Radon cc metric).
    max_complexity: int = Field(default=10, ge=1)

    # Maximum defect density: vulnerabilities per 100 lines of code.
    max_defect_density: float = Field(default=0.1, ge=0.0)


class AgentConfig(BaseModel):
    # LLM provider to use.
    provider: Literal["gemini", "claude"] = "gemini"

    # Model name for the chosen provider.
    # WHY NOT HARDCODE: users on different plans or regions need different models.
    model: str = "gemini-2.5-flash"

    # Maximum self-healing retry cycles per finding before giving up.
    max_iterations: int = Field(default=3, ge=1, le=10)

    # Hard token spending cap per full audit run.
    # 200k tokens ≈ ~10 medium findings at gemini-2.5-flash pricing.
    max_tokens_budget: int = Field(default=200_000, ge=1000)

    # If True, apply verified patches without prompting.
    # If False (default), show diffs and ask [a]pply/[s]kip.
    auto_fix: bool = False


class RagConfig(BaseModel):
    # Directories inside the project whose source files are indexed as
    # "internal conventions" (security helpers, auth utilities, sanitizers).
    convention_dirs: List[str] = Field(
        default_factory=lambda: ["security/", "auth/", "utils/"]
    )

    # Number of nearest-neighbour candidates to fetch from ChromaDB before
    # Maximal Marginal Relevance (MMR) re-ranking.
    top_k: int = Field(default=15, ge=1)

    # Number of final passages passed to the agent after MMR de-duplication.
    final_k: int = Field(default=4, ge=1)


class GitHubConfig(BaseModel):
    # Create a pull request automatically after verified patches are applied.
    auto_pr: bool = False

    # The branch pull requests will target.
    base_branch: str = "main"


class AuditorSettings(BaseModel):
    version: str = "1"
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    quality: QualityThresholds = Field(default_factory=QualityThresholds)
    agent: AgentConfig = Field(default_factory=AgentConfig)
    rag: RagConfig = Field(default_factory=RagConfig)
    github: GitHubConfig = Field(default_factory=GitHubConfig)
