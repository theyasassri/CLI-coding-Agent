# Implementation Plan — CodeAuditor (Start to Finish)

This document defines the complete, step-by-step engineering plan to take **CodeAuditor** from its current early prototype to a production-grade, verified, architecture-aware CLI security & quality agent.

## Current Baseline (Verified 2026-12-08)

This section records the state of the current workspace, not a released product. The README describes intended capabilities; treat a capability as complete only when its acceptance criteria below pass.

### Implemented in the current workspace

- Python packaging metadata, a Click CLI, and Pydantic/YAML configuration loading.
- A Python AST scanner for direct `eval()` calls and `subprocess.run(..., shell=True)`.
- Local ChromaDB indexing and retrieval, including an MMR selection implementation.
- Path-contained file access, unique-snippet patching, and rollback-oriented remediation orchestration.
- A test suite with 53 passing tests under system Python 3.14.3 (`python -m pytest -q`).

### Partial, missing, or not yet demonstrated

- The scanner currently runs Python rules only. `scanner/context.py`, `scanner/node_scanner.py`, and `cli/commands/report.py` are empty; context extraction, Node scanning, SARIF/JSON/Markdown export, and their tests are not implemented.
- `--ci` and `--fail-on` now reach the audit pipeline and fail the process for unresolved findings at or above the threshold (`low` by default); dry-run findings are all unresolved. The report command is not registered.
- The remediation path currently constructs the Gemini provider only. Selecting Claude in configuration does not provide a Claude implementation.
- Verification now reports per-gate `passed`/`failed`/`not_run` outcomes, fails closed when required gates cannot run, matches the target by normalized path, and compares high-severity findings with a fresh pre-patch baseline for each finding. CI scans fail if any Python file cannot be scanned; rollback failures are represented distinctly in results and summaries. Non-CI repository scans retain tolerant behavior and log unreadable or unparsable files.
- Interactive mode asks for approval before starting the healing run, not separately for each proposed diff.
- The GitHub PR manager is not wired into the CLI; it stages all changes with `git add .` and does not yet enforce the planned clean-tree, explicit-file, or secret-scrubbing protections.
- The indexer records file hashes but does not yet use them to skip unchanged files. Chunk IDs are based on file stems, so same-named files can collide.
- No benchmark results, end-to-end remediation evidence, release package, or measured performance/cost results are present yet.
- The current `.venv` lacks pytest. The observed 53-test pass used the system Python; standardize and document the supported test environment.

### Recommended execution order

Keep the first deliverable deliberately narrow: a dependable Python-only workflow. Do not start automatic PRs, more languages, or additional LLM providers until the core workflow can prove its behavior.

1. **P0 — Finish making verification and CI outcomes truthful.** This branch implements explicit gate outcomes, fail-closed handling for unavailable verification, exact target-path matching, fresh per-finding baselines, strict CI scan failures, explicit rollback failure reporting, and CI threshold exits. Remaining: decide whether tolerant non-CI scan skips need an aggregate incomplete-scan status, fix index identity/cache issues, and make interactive approval correspond to each diff. Treat P0 as complete only after those protections pass tests.
2. **P1 — Establish a measurable Python baseline.** Add deterministic fixtures and tests for detection, false positives, path boundaries, patch rollback, and verification failures. Record scan duration and detector outcomes.
3. **P2 — Complete a small end-to-end product slice.** Support Python scanning, a useful JSON report, human-reviewed remediation, and reproducible verification from a clean install. Document exactly which checks ran.
4. **P3 — Add CI and interoperability.** Register SARIF export and add an example CI workflow. Severity thresholds and CI exit behavior are implemented in the current working tree but need broader end-to-end coverage before release.
5. **P4 — Expand capability after the baseline is stable.** Add context extraction, Node scanning, repository-convention indexing improvements, and provider alternatives as separate measured increments.
6. **P5 — Harden integrations and prepare a release.** Only then wire explicit-file GitHub PR creation, secret handling, benchmarks, packaging, and release documentation.

### P0 progress and remaining implementation

Implemented in this milestone:

- Verification gate states and fail-closed behavior for re-scan exceptions, missing test suites, test-runner failures, and timeouts.
- Exact file-path matching and pre-patch baseline comparison during re-scan; existing high-severity findings no longer automatically fail a patch, while new findings and unreduced target findings do.
- Strict single-file scans now fail verification when a target cannot be read or parsed; a fresh baseline is captured immediately before each finding is remediated. CI uses strict repository scanning and exits if any Python file cannot be scanned.
- Explicit `rollback_failed` result status, gate, message, and red summary count when restoring the original file fails.
- `--ci`/`--fail-on` propagation and non-zero exits for unresolved findings at or above the requested severity; when `--fail-on` is omitted, the threshold is `low`.
- Regression tests for those cases; all 53 project tests pass, and the changed Python files pass Ruff `E`, `F`, and `I` checks.

Remaining before P0 is complete:

1. Decide whether tolerant non-CI scans should return an aggregate incomplete-scan status instead of only logging skipped files.
2. Finish the P0 index identity/cache and per-diff approval safeguards after the verification/CI behavior is stable.

Acceptance for the implemented slice: all 53 tests pass; no missing or failed gate can yield a verified fix; same-basename findings are not misattributed; per-finding baselines reflect prior successful fixes; pre-existing high findings are distinguished from new ones; rollback failures are explicit; CI fails on incomplete scans and exits non-zero when unresolved findings meet the configured threshold. After remaining P0 safeguards pass, take up deterministic Python fixtures and baseline metrics. Do not start Node.js scanning or SARIF export yet.

### Completion and performance measures

For each milestone, record evidence in tests or benchmark output. At minimum track detection precision/recall on labeled fixtures, verified-fix rate, regressions/rollback rate, scan duration, startup/model initialization time, and LLM/API cost per run. A gate that did not run is **not** a pass. Do not claim production readiness from unit-test success alone.

---

## End-to-End System Workflow

```text
[1. CLI & Config]
   auditor audit <path>
   ├─ Load & merge ~/.auditor/config.yaml + .auditor.yaml (Pydantic)
   └─ Check git status (ensure clean tree or stash warning)
          │
          ▼
[2. Multi-Signal Scanner + Context Extractor]
   ├─ Run language scanners (Python: AST/Bandit/Ruff/Radon; JS: ESLint/npm audit)
   ├─ Extract enclosing function, imports, & caller taint path per Finding
   └─ Score reachability / deduplicate findings
          │
          ▼
[3. Architecture-Aware RAG]
   ├─ Query local ChromaDB (MMR) for repo's internal security helpers & team rules
   └─ Attach matched conventions to each Finding
          │
          ▼
[4. Self-Healing Agent Loop (Per Finding)]
   ├─ Inspect file via read_file_content (path-traversal guarded)
   ├─ (Optional) Generate minimal exploit/reproduction test in isolated temp/sandbox
   ├─ Apply surgical diff via replace_code_block (never whole-file overwrite)
   └─ Run 3-Gate Verification:
        ├─ Gate 1: Syntax & Types (py_compile / mypy / tsc)
        ├─ Gate 2: Security Re-Scan (confirm Finding is eliminated)
        └─ Gate 3: Existing Tests + Exploit-Regression Test
             │
             ├── PASS ──► Keep patch, record Confidence + Diff
             └── FAIL ──► Retry (up to max_iterations) ──► Still failing? Auto-rollback & mark NEEDS_HUMAN_REVIEW
          │
          ▼
[5. Interactive Review / Export / GitHub PR]
   ├─ Terminal summary table + optional --interactive [a]pply/[s]kip prompt
   ├─ Optional SARIF / JSON / Markdown report export
   └─ If --pr: create branch, stage ONLY modified files, scrub secrets, open PR
```

---

## Step-by-Step Build Plan

### Phase 0: Stabilize the Current Prototype (Foundation & Bug Fixes)
**Goal:** Fix existing broken stubs, mismatches, and safety gaps so the current codebase runs cleanly and has a test harness.

1. **Package & Environment Setup**
   - Create `pyproject.toml` (dependencies: `click`, `rich`, `pydantic`, `pyyaml`, `chromadb`, `sentence-transformers`, `google-genai`, `pytest`, `ruff`, `mypy`).
   - Add `.auditor.yaml.example` and `.gitignore`.
2. **Fix Tool & Prompt Mismatch ([agent/orchestrator.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/agent/orchestrator.py) & [agent/tools.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/agent/tools.py))**
   - Align the system prompt (`write_file_patch` → `write_file_content` or unified `replace_code_block`) with the actual registered tool function names.
   - Remove unused/out-of-sync `AVAILABLE_TOOLS_MANIFEST` or generate schemas directly from the Python functions.
3. **Add Path-Traversal & Sandbox Guards ([agent/tools.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/agent/tools.py))**
   - Enforce `target_path.resolve().is_relative_to(base_path)` in `read_file_content`, `write_file_content`, and `validate_patch_integrity` so the LLM can never read/write outside the target repository.
4. **Replace Broken Stubs**
   - Implement [cli/display.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/cli/display.py) using `rich.table.Table` and `rich.panel.Panel` for findings, diffs, and final audit summaries.
   - Implement [rag/retriever.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/rag/retriever.py) with a clean `KnowledgeRetriever` class.
   - Implement [config/loader.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/config/loader.py) to load `~/.auditor/config.yaml`, merge project `.auditor.yaml`, and validate via `AuditorSettings`.
5. **Baseline Test Suite (`tests/unit/`)**
   - Add unit tests for `PythonScanner`, `tools.py` path guards, `config/loader.py`, and `CodeRepairOrchestrator` (using mocked LLM responses).

**Exit Criteria:** `pytest` passes, `auditor scan ./sandbox --dry-run` renders a clean Rich table, and `auditor scan ./sandbox` patches `eval()` safely with zero tool-name errors.

---

### Phase 1: Multi-Signal Scanner & Reachability Context
**Goal:** Replace toy 2-rule AST scanning with real static analysis + call-site context.

1. **Extend `Finding` Dataclass ([scanner/base.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/scanner/base.py))**
   - Add fields: `rule_id`, `confidence` (`HIGH`/`MEDIUM`/`LOW`), `enclosing_symbol`, `code_snippet`, and `tool_source` (`ast`/`bandit`/`ruff`/`eslint`).
2. **Upgrade Python Scanner ([scanner/python_scanner.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/scanner/python_scanner.py))**
   - Keep fast custom AST checks for high-signal patterns (`eval`, `exec`, `pickle.loads`, `subprocess(..., shell=True)`, `yaml.load` without `SafeLoader`).
   - Add subprocess wrappers for **Bandit** (`bandit -f json`) and **Radon** (`radon cc -j` for complexity thresholds), normalizing outputs into `List[Finding]`.
   - Deduplicate overlapping findings by `(file, line, cwe_id)`.
3. **Add Context & Reachability Extractor (`scanner/context.py`)**
   - Given a `(file, line)`, extract the enclosing function/class, relevant imports, and simple intra-repo callers (via `ast` symbol search) so the LLM knows whether user input reaches the sink.
4. **Add Node/JS/React Scanner (`scanner/node_scanner.py`)**
   - Wrap `eslint --format json` (security + React hooks/XSS rules) and `npm audit --json`.
5. **Add SARIF & JSON Exporters (`cli/commands/report.py`)**
   - Implement `auditor report --format sarif|json|md` so CI pipelines and GitHub Security tabs can ingest results natively.

**Exit Criteria:** Running `auditor scan` on a mixed Python/JS fixture repo detects seeded vulnerabilities from Bandit/ESLint with enclosing context and exports a valid `.sarif` file.

---

### Phase 2: Architecture-Aware RAG Engine
**Goal:** Make RAG genuinely useful by indexing *repository conventions* instead of only generic OWASP text.

1. **Repo-Convention Indexer ([rag/indexer.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/rag/indexer.py))**
   - Add `index_repository(repo_path)` to scan internal helper directories (configurable in `.auditor.yaml`, e.g., `security/`, `auth/`, `utils/`), extracting function/class docstrings and signatures.
   - Add SHA-256 file-hash caching in metadata so `auditor index` only re-embeds changed files.
2. **MMR Retriever ([rag/retriever.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/rag/retriever.py))**
   - Query top-K (e.g., 15) candidates from ChromaDB and apply **Maximal Marginal Relevance (MMR)** to select the top 4–5 diverse passages.
   - Filter by metadata (`language`, `source_type`: `repo_convention` vs `custom_rule`).
3. **Wire `auditor index` Command ([cli/main.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/cli/main.py))**
   - Support `auditor index --repo .` and `auditor index --add ./team-standards.md`.

**Exit Criteria:** Indexing a repo with a custom `safe_execute()` helper causes the retriever to surface `safe_execute()` when a raw SQL/command finding is queried.

---

### Phase 3: Surgical Self-Healing & 3-Gate Verification Loop
**Goal:** Guarantee that AI-generated patches are minimal, verified, and never silently break code.

1. **Surgical Diff Tool (`replace_code_block`)**
   - Replace whole-file `write_file_content` with `replace_code_block(relative_path, original_snippet, replacement_snippet, reason)`.
   - Reject ambiguous matches (if `original_snippet` appears 0 or >1 times) and return clear feedback so the agent provides a unique anchor.
2. **3-Gate Verification ([agent/tools.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/agent/tools.py))**
   - **Gate 1 (Syntax & Types):** Run `py_compile` + optional `mypy` (Python) or `tsc --noEmit` (TS).
   - **Gate 2 (Security Re-Scan):** Re-run the relevant `BaseScanner` on the modified file and assert the target `Finding` is no longer present and no new `HIGH`/`CRITICAL` findings were introduced.
   - **Gate 3 (Tests + Exploit Regression):** Run `pytest`/`unittest` (or `jest`). Optionally generate a targeted exploit-regression test in a temporary isolated runner to prove dangerous input is rejected while valid input still works.
3. **Auto-Rollback & Triage State**
   - Snapshot original file content before each finding's loop.
   - If `max_iterations` is exhausted without passing all 3 gates, restore the snapshot and record the finding as `NEEDS_HUMAN_REVIEW` with the exact gate failure log.
4. **Provider Abstraction & Token Budget**
   - Abstract the LLM client behind a small interface (`GeminiProvider`, `ClaudeProvider`) driven by `.auditor.yaml`.
   - Track cumulative input/output tokens and abort gracefully if `max_tokens_budget` is reached.

**Exit Criteria:** On a fixture repo with `eval()` for math (`"10 + 20"`) and `eval()` for JSON (`"{'a': 1}"`), the agent safely patches the JSON case (passing all 3 gates) and flags or handles the math case without silently breaking unit tests.

---

### Phase 4: Interactive Flow, Safe GitHub PRs & CI/CD
**Goal:** Make the developer experience effortless and safe for real-world repos.

1. **Interactive Approval Mode (`--interactive`)**
   - Display each verified patch diff in the terminal and prompt: `[a]pply / [s]kip / [q]uit`.
2. **Harden [github_integration/pr_manager.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/github_integration/pr_manager.py)**
   - Verify clean working tree (or warn) before creating `auditor/fix-<timestamp>`.
   - Stage **only** the explicit list of files modified by the agent (`git add <files>`) — never `git add .`.
   - Add regex secret-scrubbing on PR titles/bodies before calling `gh pr create` or PyGitHub.
   - Wire `GitHubPRManager` into [cli/commands/audit.py](file:///c:/newproject/CLI-coding-Agent/CLI-Agent/cli/commands/audit.py) behind `--pr` / `--no-pr`.
3. **CI Mode (`--ci --fail-on <severity>`)**
   - Implemented in the current working tree: exit non-zero if unresolved findings meet the configured threshold; `--fail-on` defaults to `low`.
   - Still needed: provide a ready-to-use `.github/workflows/auditor.yml` template and add broader CI integration coverage.

**Exit Criteria:** Running `auditor audit . --pr` on a test GitHub repo creates a clean branch, commits only fixed files, and opens a PR with verification gate results.

---

### Phase 5: Benchmarking & Release
**Goal:** Prove effectiveness with measurable data before publishing.

1. **Fixture Benchmark Suite (`tests/integration/fixtures/`)**
   - Build 5+ small realistic vulnerable apps (Flask SQLi, FastAPI command injection, Path traversal, React XSS, unsafe YAML/pickle) with unit tests.
2. **Track & Publish Metrics**
   - Detection rate on seeded bugs.
   - Verified fix rate (passes all 3 gates).
   - False-positive / unnecessary-churn rate.
   - Average tokens & cost per 10k LOC.
3. **Release**
   - Publish package (`pip install code-auditor-agent`) and documentation.
