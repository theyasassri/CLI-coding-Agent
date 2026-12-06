# CodeAuditor — Verified, Architecture-Aware Security & Quality CLI Agent

> **Stop merging unverified AI patches. Stop triaging noisy linter alerts.**  
> CodeAuditor is a terminal-first, autonomous security & code-quality remediation agent that **proves** a vulnerability is fixed without breaking your app—using your own codebase's conventions, not generic AI guesses.

---

## Why Use CodeAuditor Instead of Other Tools?

Most existing tools fall into two frustrating buckets:
1. **Static Scanners (Bandit, Semgrep, ESLint, Ruff):** Great at finding patterns, but they dump hundreds of alerts on you—including unreachable false positives—and leave you to fix everything manually.
2. **Generic AI Autofixers (Copilot Autofix, CodeRabbit, raw LLM scripts):** They rewrite whole blocks of code using generic StackOverflow/OWASP patterns, ignore your repo's internal helpers, and rarely prove that the fix actually eliminates the vulnerability *or* preserves your business logic.

**CodeAuditor bridges the gap:**
- **Proof-of-Fix, Not "Trust Me Bro":** Every patch must pass a **3-Gate Verification Loop** (syntax/type check → security re-scan → existing tests + generated exploit-regression test) before it is ever proposed for a PR.
- **Follows *Your* Architecture:** Instead of wasting tokens retrieving generic OWASP textbook definitions, CodeAuditor's local RAG indexes **your repository's own security helpers, auth decorators, sanitizers, and past accepted fixes** so patches match your team's conventions.
- **Reachability-First Triage:** Combines deterministic scanners with call-chain context to separate *actual exploitable paths* from harmless constant calls.
- **Surgical Diffs & Auto-Rollback:** Never rewrites entire files. Applies minimal, line-anchored diffs and automatically rolls back any patch that fails verification.
- **Local-First & Provider-Agnostic:** Runs from your CLI or CI pipeline with your own API key (Gemini / Claude / local models) and local ChromaDB—no forced SaaS lock-in.

---

## Core Features

### 1. Multi-Signal Deterministic Scanning
- **Python & JS/TS/React Engines:** Built on an extensible `BaseScanner` strategy interface wrapping **AST analysis + Bandit + Ruff + Radon + `pip-audit`** (Python) and **ESLint + `npm audit`** (Node/React).
- **Context & Reachability Extraction:** Captures enclosing functions, imports, and caller paths for every finding so the agent sees *how* data flows to the sink.
- **Standard SARIF & Report Export:** Outputs terminal tables, JSON, and `.sarif` files compatible with GitHub Code Scanning and VS Code.

### 2. Architecture-Aware Local RAG (`auditor index`)
- **Repo-Convention Indexing:** Indexes your internal utilities (e.g., `auth/`, `security/`, `utils/`), `.auditor.yaml` policies, and custom team rules into a local persistent ChromaDB (`~/.auditor/vectorstore`).
- **MMR Retrieval:** Uses Maximal Marginal Relevance (`all-MiniLM-L6-v2`) to retrieve diverse, relevant internal patterns without flooding the context window.

### 3. Self-Healing Agentic Remediation (`auditor scan` / `auditor audit`)
- **Surgical Patching:** Line-anchored search-and-replace (`replace_code_block`) with live colored `unified_diff` previews.
- **3-Gate Verification Loop:**
  1. **Compile/Type Gate:** `py_compile` / `mypy` / `tsc --noEmit`.
  2. **Security Re-Scan Gate:** Re-runs the scanner on the patched file to prove the CWE is gone and no new issues were introduced.
  3. **Behavioral + Exploit Gate:** Runs existing `pytest`/`jest` tests plus an agent-generated minimal exploit-regression test in an isolated sandbox.
- **Auto-Rollback & Confidence Triage:** Patches that fail any gate are reverted automatically and flagged `NEEDS_HUMAN_REVIEW` with the exact failure reason (for example, when `eval()` is used for math expressions where `ast.literal_eval()` would break behavior).

### 4. Developer-Friendly Flow & Missing-Gap Features
To keep the workflow fast and zero-friction:
- **`--interactive` Approval Mode:** Step through each verified diff in the terminal (`[a]pply / [s]kip / [e]dit / [q]uit`) before committing.
- **`--dry-run` & `--fix-only` Modes:** Preview findings and diffs without touching disk or opening PRs.
- **Secret-Scrubbed Auto-PR:** Creates an isolated `auditor/fix-<timestamp>` branch, stages *only* agent-modified files, scrubs any accidental secrets from PR text, and opens a GitHub PR with verification badges and diff summaries.
- **Token & Cost Budget Caps:** Hard per-run token/cost limits and `--ci --fail-on high` exit codes for GitHub Actions.

---

## Quick Start (Target CLI Flow)

```bash
# 1. Initialize local workspace & vector store
auditor init

# 2. Index your repo's conventions + custom rules
auditor index --repo .

# 3. Scan only (no edits)
auditor audit . --dry-run

# 4. Run verified self-healing + interactive approval
auditor audit . --interactive

# 5. Full autonomous CI/PR mode
auditor audit . --ci --fail-on high
```
