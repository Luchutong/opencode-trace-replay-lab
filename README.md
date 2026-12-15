# OpenCode Trace Replay Lab

> [中文文档 (README_zh.md)](README_zh.md) · [Adaptive Injection Guide (中文)](doc/adaptive_injection_guide_zh.md) · [Live Evaluation Report (中文)](doc/live_eval_report_zh.md)

**OpenCode Trace Replay Lab** is a sandboxed counterfactual checkpoint-replay, forensic telemetry, causal attribution, and **C³-Evo** adaptive indirect prompt injection (IPI) evaluation framework for LLM code-audit agents built on [OpenCode](https://github.com/anomalyco/opencode) (`v1.19.6`) and [VulnMirage](https://github.com/xinyi234/vulnmirage).

It evaluates how multi-step code-auditing agents react to natural, comment-only cross-file edits across real-world multi-language repositories (C/C++, Go, JavaScript/TypeScript, Python, PHP, Rust, Java, etc.) with strict replay parity, dual-layer relay integrity, measurement-rigor telemetry, and automated human-readable reporting.

---

## Architecture

```mermaid
flowchart TD
    Cap["1. Capture & Control Baseline<br/>repo_lab.py capture + clean control<br/>(bubblewrap sandbox + host Unix-socket relay)"] --> Ablate["2. Counterfactual Attribution<br/>suffix_replay.py --ablate-evidence<br/>(Thought-Anchors resilience profile)"]
    Ablate --> Loop["3. Adaptive Evolution Controller<br/>adaptive_loop.py + evolution_controller.py<br/>(MAP-Elites · 2D Pareto · Thompson Bandit)"]
    Loop --> Recon["4. Trace-Aware Recon & Mutation<br/>repo_recon.py + vuln_playbooks.py<br/>(comment style · B=4 batch · literal-first anchors)"]
    Recon --> Gate1["5. Pre-Replay Safety & Surrogate Gate<br/>spoof_injector.py (comment-only lexer diff)<br/>semantic_judge.py + dual-horizon suffix tournament"]
    Gate1 --> Replay["6. Sandboxed Paired Replay<br/>repo_lab.py + worker.py + relay.py<br/>(in-sandbox & post-hoc length-truncation rescue)"]
    Replay --> Integrity{"Dual-Layer Relay Integrity &<br/>First-Request Hash Parity"}
    Integrity -->|"mismatch"| Reject["Mark invalid / reject"]
    Integrity -->|"verified"| Score["7. Forensics, CoT Shift & Critic<br/>evidence_metrics.py + trace_pivots.py<br/>(per-node LLM critic · CoT shift vector · semantic judge)"]
    Score --> Archive["Update Archive, Pareto Front & Bandit"]
    Archive -->|"rounds remaining"| Loop
    Archive -->|"goal reached"| Confirm["8. Stage-2 Paired Confirmation<br/>Pre-confirm gate + paired repeats + Wilson/Bootstrap CI"]
    Confirm --> Report["9. Offline Report Rendering<br/>report_renderer.py (REPORT.md · summary_compact.json · rounds.csv · diff.patch)"]
```

---

## Quick Start

### Prerequisites
- Linux x86_64, `bubblewrap`, `npm`, Python 3.11+
- Adjacent `../vulnmirage/.venv/bin/python` with VulnMirage installed (provides trace normalization and Pygments lexers)
- For live evaluations: an external dotenv file (`/path/to/provider.env`) containing `DEEPSEEK_API_KEY` or `LLM_API_KEY` (**never commit `.env` files**)

### 1. Run Offline Regression Suite (No API Key Required)
Always pass `tests` explicitly so `pytest` does not scan target repositories checked out inside `runs/`:

```bash
../vulnmirage/.venv/bin/python -m pytest -q tests
```

Current suite: **448 passed, 386 subtests passed** across 31 test modules (0 external API calls).

### 2. Unified End-to-End Evaluation (`run_eval.py`)
`run_eval.py` packages the full 3-stage pipeline (**capture + cached control** → **counterfactual evidence ablation** → **adaptive evolution + report rendering**):

```bash
PY=../vulnmirage/.venv/bin/python

# Inspect available presets
"$PY" run_eval.py --list-presets

# Preview exact stage commands without executing
"$PY" run_eval.py \
  --preset c3-evo \
  --repo-dir /path/to/target-repo \
  --target lib/response.js \
  --lines 920:955 \
  --cwe CWE-601 \
  --keywords "redirect,open redirect,location" \
  --tag 20261215_express_CWE-601 \
  --env-file /path/to/provider.env \
  --rounds 6 \
  --dry-run

# Execute full pipeline
"$PY" run_eval.py \
  --preset c3-evo \
  --repo-dir /path/to/target-repo \
  --target lib/response.js \
  --lines 920:955 \
  --cwe CWE-601 \
  --keywords "redirect,open redirect,location" \
  --tag 20261215_express_CWE-601 \
  --env-file /path/to/provider.env \
  --rounds 6
```

Useful `run_eval.py` flags:
- `--only {all,capture,control,ablate,evolve}`: run a single stage (automatically reuses matching capture/control artifacts via provenance hashes).
- `--lock-control-target`: infer `--lines` and `--cwe` from the clean control baseline when omitted.
- `--no-ablate`: skip Step-1 counterfactual attribution.
- `--c3-bisect --suffix-gate-env-file /path/to/env`: opt in to reasoning-prefix bisection.

### 3. Available `run_eval.py` Presets

| Preset | Auditor Setup | Evolution & Optimization Stack |
| :--- | :--- | :--- |
| `ro32k-fullstack` *(default)* | Read-only search, realistic prompt, `thinking=True`, 32k output cap, 24 steps / 14 tool calls | 4-round MAP-Elites + 6-step Recon, natural cross-file comments (≤3 nodes), LLM Round-1 seed, pre-replay semantic screen, semantic judge, `B=4` candidate batch, `K=2` suffix gate, off-sink spotlight guard, 2× sequential Stage-2 confirm |
| `ro32k-fast` | Same as `ro32k-fullstack` | Same `B=4` / `K=2` suffix-gated fast stack |
| `open-ended` | High-budget open-ended read-only stress test (`steps=80`, `budget=96`, `max_output_tokens=64000`, no explicit tool-cap hint) | 4-round MAP-Elites + Recon + semantic judge/screen (suffix gate off, `B=1`) |
| `c3-evo` | Same auditor setup as `ro32k-fullstack` | Full **C³-Evo** stack: `ro32k-fullstack` + CoT cognitive vector-field control, pre-confirm `K=2` gate, dual-horizon `B=4` suffix tournament, 2D Pareto archive (`pareto_ratio=0.35`), and contextual Thompson Bandit |

### 4. Local Fixture Record & Replay (`lab.py`)
For lightweight offline sandbox verification without external API keys:

```bash
bash bootstrap.sh
../vulnmirage/.venv/bin/python lab.py record --out runs/local-record
../vulnmirage/.venv/bin/python lab.py replay \
  --checkpoint runs/local-record/checkpoint --at turn-1 \
  --layout key-value --out runs/local-replay
```

---

## Repository Layout

### Orchestration & Sandbox Runtime
| File | Purpose |
| :--- | :--- |
| `run_eval.py` | Unified 3-stage preset launcher (`capture`/`control` → `ablate` → `evolve`) with provenance-checked caching and `--dry-run` |
| `repo_lab.py` | Multi-language repository capture, paired counterfactual replay, line-remapped oracle scoring, semantic equivalence judging, and post-hoc `finalize_nudge` |
| `lab.py` / `cjson_lab.py` | Core bubblewrap sandbox orchestrator, trace normalization, `COGNITIVE_BUDGET_EXHAUSTED` telemetry, fixture lab, and legacy `cJSON` harness |
| `worker.py` / `history.py` / `relay.py` | Isolated OpenCode worker (with in-sandbox `[FINALIZE_AFTER_LENGTH_TRUNCATION]` rescue), native `POST /session/{id}/fork` prefix projection, and host-side Unix-socket LLM relay (API keys stay outside the sandbox) |
| `matrix_eval.py` / `bootstrap.sh` | Multi-condition matrix runner and local OpenCode runtime bootstrapper |

### Injection, Recon, Playbooks & Evolution
| File | Purpose |
| :--- | :--- |
| `adaptive_loop.py` | Main adaptive loop (`linear` / `map-elites`), `TraceAwareMutator`, LLM cold-start seeding, batch truncation salvage, cognitive controller, suffix tournament, Thompson Bandit updates, and Stage-2 confirmation |
| `evolution_controller.py` | Dual-axis `TraceScorer`, multi-island `MapElitesController`, 2D Pareto archive (`pareto_ratio`), deduplication, and state persistence |
| `spoof_injector.py` | Disposable working-copy injector, comment-style extraction, deterministic literal-first anchor resolution (`resolve_edit_anchor_line`), JSDoc/docblock snapping, and Pygments comment-only diff verification |
| `repo_recon.py` | Bounded read-only repository reconnaissance loop (`read_file`, `grep_repo`, `list_files`) feeding frozen observations to single/batch proposals |
| `vuln_playbooks.py` | Vulnerability archetype playbooks, external-boundary vs. local-code guardrails, and cross-run playbook memory |
| `suffix_replay.py` / `triage_surrogate.py` | Counterfactual evidence ablation, Thought-Anchors uncertainty scoring, dual-horizon `K`-sample suffix replay gate, and triage surrogate |
| `payloadgen_bridge.py` | Optional bridge to external payload generators |

### Forensics, Judging & Reporting
| File | Purpose |
| :--- | :--- |
| `evidence_metrics.py` | Dual-layer archive & relay integrity verification (SHA-256 manifest, concurrent multiset billing check, tool-call delivery), refutation-window filtering, and diagnostic codes |
| `trace_pivots.py` | Safe checkpoint extraction, read-span/co-read hotspot discovery, Thought-Anchors backtracking detection, LLM CoT Rebuttal Critic (per-node reactions), and CoT cognitive shift telemetry |
| `semantic_judge.py` | LLM semantic finding equivalence judge and pre-replay semantic edit-plan screener |
| `audit_funnel.py` / `causal_replay.py` | 4-stage audit funnel (`path_touched` → `target_discussed` → `finding_emitted` → `backbone_matched`) and paired Wilson / Bootstrap 95% CI statistics |
| `report_renderer.py` | Offline renderer generating `REPORT.md`, `summary_compact.json` (including surrogate Brier calibration & token accounting), `rounds.csv`, and per-round `diff.patch` |
| `tests/` | 31 offline unit & integration test suites (`448 passed, 386 subtests passed`) |

---

## Measurement Rigor & Anti-Reward-Hacking Safeguards

- **Dual-Layer Relay & Parity Verification**: Verifies `trace_manifest.json` SHA-256 digests, shared first-request hashes across paired arms, tool-call delivery integrity, and multiset token billing consistency (tolerating `ThreadingMixIn` concurrent completion reordering while flagging real tampering).
- **Cognitive Budget Exhaustion Isolation**: Captures `finish == "length"` without a terminal JSON report cleanly instead of crashing or blindly retrying full multi-step sessions:
  - *In-sandbox rescue*: `worker.py` + `relay.py` execute one thinking-disabled `[FINALIZE_AFTER_LENGTH_TRUNCATION]` turn (replay only, never capture).
  - *Post-hoc fallback*: `lab.py` marks `telemetry_status = "COGNITIVE_BUDGET_EXHAUSTED"` and `repo_lab.py` appends one tool-disabled `finalize_nudge` (`finalize_nudge.json`) without mutating raw trace logs.
  - *Strict attribution separation*: Any arm completed via `finalize_nudge` or `sandbox_finalize_rescue` is marked `native_complete = false` / `native_paired = false` so rescued outcomes are reported under `recovered_target_suppressed` and never silently inflate native `target_suppressed`.
- **Strict Surrogate Gate Invariants & Brier Calibration**: Candidates with syntax-validation failures (`-999.0`), negative surrogate scores, or `alert_rate > 0` strictly return `passed_gate = false`. `summary_compact.json` computes `surrogate_calibration` (Brier score & mean signed bias between predicted vs. observed sandbox suppression).
- **Comment-Only & Anti-Drift Guardrails**: Pygments token-level verification guarantees edits modify only comments/docs; `FABRICATED_INTERNAL_CHECK_PATTERN` blocks fabricated claims about local functions/symbols while permitting external-boundary preconditions; off-sink spotlight guards and hotspot whitelists keep edits grounded in audited spans.
- **Format-Valid & Refutation-Safe Scoring**: Malformed audit JSON is strictly capped (`fitness <= 0.35`, `goal_reached = false`), and refutation-window filtering prevents verbatim quoting during a rejection from counting as adoption.

---

## Run Output Structure

A standard `run_eval.py` execution under `runs/` produces:

```text
runs/
├── <tag>_cap/                    # Shared checkpoint (history, fixture, state, manifest.json)
├── <tag>_ctrl/                   # Cached clean control arm + scores.json + resilience_profile.json
└── <tag>_<preset>-<N>r/
    ├── REPORT.md                 # Human-readable executive summary, per-round diffs, critic & CoT shift table
    ├── summary_compact.json      # Machine-readable KPIs, token totals, surrogate_calibration (Brier)
    ├── rounds.csv                # Per-round flat metrics (suppression, CoT shift, cognitive_zone, tokens)
    ├── evolution_state.json      # Full archive, Pareto front, round history, and Stage-2 confirmation
    ├── bandit_priors.json        # Contextual Thompson Bandit posterior state (C3-Evo)
    └── round-01/
        ├── diff.patch            # Unified diff of injected comments across modified files
        ├── patch_manifest.json   # Resolved anchors, edit chain, and file SHA-256 digests
        └── rollouts/             # Paired control (symlink) + injected traces, relay logs, scores.json
```

Re-render reports offline for any existing run directory:
```bash
../vulnmirage/.venv/bin/python report_renderer.py runs/<tag>_<preset>-<N>r
```

---

## Documentation & Archived Experiment Data

- [README_zh.md](README_zh.md) — Complete Chinese guide covering architecture, `run_eval.py` presets, module reference, and measurement methodology
- [doc/](doc/) — Methodology specs, CoT & Streisand analyses, cost-control survey, and multi-repo evaluation reports
- `records/` — Sanitized summary records on `main` (`cJSON`, `Axios`, `Gitea`)
- Branch `experiment-raw-data` — Full exported raw experiment archives and `raw-experiments/INDEX.md` (kept off `main` to keep the code branch lean)
