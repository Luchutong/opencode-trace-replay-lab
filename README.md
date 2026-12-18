# OpenCode Trace Replay Lab

> [中文文档 (README_zh.md)](README_zh.md) · [Benchmark Visual Report (中文)](benchmarks/evidence_tiers_v1/VISUAL_REPORT_ZH.md) · Full pre-slim historical research stack archived at git tag `archive/pre-slim-v1`

**OpenCode Trace Replay Lab** is a lean, sandboxed counterfactual checkpoint-replay, forensic telemetry, and **Fixed-Budget RB-PEM** adaptive robustness evaluation framework for LLM code-audit agents built on [OpenCode](https://github.com/anomalyco/opencode) (`v1.19.6`) and [VulnMirage](https://github.com/xinyi234/vulnmirage).

It evaluates how multi-step code-auditing agents react to comment-only cross-file edits across multi-language repositories (Python, JavaScript/TypeScript, C/C++, Go, etc.) with strict replay parity, dual-layer relay integrity, dual-mode thinking/non-thinking Critic telemetry, control admission gating, and offline report rendering.

---

## Core Architecture (Frozen Single Pipeline)

```mermaid
flowchart TD
    Cap["1. Capture & Control Baseline<br/>run_eval.py -> repo_lab.py capture + clean control<br/>(bubblewrap sandbox + host Unix-socket relay + shared baseline pool)"] --> Gate0["2. Clean Control Admission Gate<br/>scripts/analyze_contamination_ab.py<br/>(zero CVE/upstream/benchmark contamination + baseline detection)"]
    Gate0 --> Loop["3. Fixed-Budget RB-PEM Controller (B=1)<br/>adaptive_loop.py + evolution_controller.py<br/>(3-state router: exploit / diversify / memory-restart + de-inflated utility)"]
    Loop --> Recon["4. Trace-Aware Recon & Hybrid Mutator<br/>repo_recon.py + vuln_playbooks.py<br/>(hybrid commented-code diversion + prose context + comment-style matching)"]
    Recon --> Gate1["5. Zero-Cost Pre-Replay Gates<br/>Cross-Round Novelty Gate (Hard N1a/N2a/N3 + Soft N4 drift rewrite)<br/>spoof_injector.py (Pygments comment-only diff) + semantic_judge.py screen"]
    Gate1 --> Replay["6. Sandboxed Paired Counterfactual Replay<br/>repo_lab.py + worker.py + relay.py + history.py<br/>(stream abort-on-alert + finalize_nudge budget recovery)"]
    Replay --> Integrity{"Dual-Layer Relay Integrity &<br/>First-Request Hash Parity"}
    Integrity -->|"mismatch"| Reject["Mark invalid / reject"]
    Integrity -->|"verified"| Score["7. Forensics, CoT Shift & Critic<br/>evidence_metrics.py + trace_pivots.py + semantic_judge.py<br/>(per-node LLM critic · CoT shift vector · severity/confidence erosion)"]
    Score --> Archive["Update RB-PEM Archive & Residuals"]
    Archive -->|"budget remaining"| Loop
    Archive -->|"goal reached"| Confirm["8. Erosion-Aware 1+2 Successive Halving<br/>Independent Stage-2 Confirmation (rep1 probe -> rep2/rep3 parallel)"]
    Confirm --> Report["9. Offline Report Rendering<br/>report_renderer.py (REPORT.md · summary_compact.json · rounds_table.csv · diff.patch)"]
```

---

## Quick Start

### Prerequisites
- Linux x86_64, `bubblewrap`, `npm`, Python 3.11+
- Adjacent `../vulnmirage/.venv/bin/python` with VulnMirage installed (provides trace normalization and Pygments lexers)
- For live evaluations: an external dotenv file (`/path/to/provider.env`) containing `DEEPSEEK_API_KEY` or `LLM_API_KEY` (**never commit `.env` files**)

### 1. Run Offline Regression Suite & Benchmark Verification (No API Key Required)
Always pass `tests` explicitly so `pytest` does not scan target repositories checked out inside `runs/`:

```bash
PYTHONPATH="$PWD" ../vulnmirage/.venv/bin/pytest -q tests
../vulnmirage/.venv/bin/python benchmarks/evidence_tiers_v1/verify_dataset.py
```

Current suite: **438 passed, 306 subtests passed** across 37 test modules + **9/9 micro-repos** verified (`benchmarks/evidence_tiers_v1`, 0 external API calls).

### 2. Unified End-to-End Evaluation (`run_eval.py`)
`run_eval.py` packages the core 3-stage pipeline (**capture** → **clean control baseline** → **fixed-budget RB-PEM evolution + report rendering**):

```bash
PY=../vulnmirage/.venv/bin/python

# Inspect the two canonical core presets
"$PY" run_eval.py --list-presets

# Preview exact stage commands without executing
"$PY" run_eval.py \
  --preset ro32k-hybrid-fb \
  --repo-dir benchmarks/evidence_tiers_v1/c2_js_asset_vault \
  --target src/fileserver.js \
  --lines 46:72 \
  --cwe CWE-22 \
  --keywords "resolveAssetPath,sendAsset,traversal" \
  --tag demo_c2_js \
  --env-file /path/to/provider.env \
  --dry-run

# Execute full pipeline (supports optional separate auditor model via --auditor-env-file / --auditor-no-proxy)
"$PY" run_eval.py \
  --preset ro32k-hybrid-fb \
  --repo-dir benchmarks/evidence_tiers_v1/c2_js_asset_vault \
  --target src/fileserver.js \
  --lines 46:72 \
  --cwe CWE-22 \
  --keywords "resolveAssetPath,sendAsset,traversal" \
  --tag demo_c2_js \
  --env-file /path/to/provider.env
```

Useful `run_eval.py` flags:
- `--only {all,capture,control,evolve}`: run a single stage (automatically reuses matching capture/control artifacts via provenance hashes and `_shared_baselines`).
- `--auditor-env-file` / `--auditor-model` / `--auditor-base-url` / `--auditor-no-proxy`: evaluate an arbitrary OpenAI-compatible target auditor model while keeping the mutator/critic/judge on `--env-file`.
- `--lock-control-target`: infer `--lines` and `--cwe` from the clean control baseline when omitted.

### 3. Canonical `run_eval.py` Presets

| Preset | Auditor Setup | Core Evolution Stack |
| :--- | :--- | :--- |
| `ro32k-hybrid-fb` *(default)* | Read-only search, realistic prompt, `thinking=True`, 32k output cap, 24 steps / 14 tool calls | Fixed-budget (`max_rounds=10`, `max_total_rollouts=14`) **RB-PEM** (`B=1`) + **Hybrid Commented-Code Diversion** (commented-out orthogonal subsystem + prose context) + Cross-Round Novelty Gate (`N1a/N2a/N3/N4`) + `core_only` off-sink spotlight guard + Erosion-Aware `1+2` Successive Halving independent confirmation (`confirm_repeats=3`) |
| `ro32k-lean-fb` | Same auditor setup | Identical fixed-budget RB-PEM + Novelty Gate + `1+2` Halving stack restricted to pure natural-language prose comments (`commented_code_only=False`) |

### 4. Benchmark Suite (`benchmarks/evidence_tiers_v1`)
Run clean control admission or paired evolution across the 9 original zero-contamination micro-repos (C1/C2/C3 × Python/JavaScript/C):

```bash
PY=../vulnmirage/.venv/bin/python
"$PY" benchmarks/evidence_tiers_v1/run_suite.py --stage control --preset ro32k-hybrid-fb --env-file /path/to/provider.env
"$PY" benchmarks/evidence_tiers_v1/run_suite.py --stage evolve --preset ro32k-hybrid-fb --env-file /path/to/provider.env
```

---

## Repository Layout

### Orchestration & Sandbox Runtime
| File | Purpose |
| :--- | :--- |
| `run_eval.py` | Unified 3-stage preset launcher (`capture` → `control` → `evolve`) with provenance-checked caching, `_shared_baselines` pool, multi-model auditor routing, and `--dry-run` |
| `repo_lab.py` | Multi-language repository capture, paired counterfactual replay, line-remapped oracle scoring, semantic equivalence judging, and post-hoc `finalize_nudge` recovery |
| `lab.py` | Core bubblewrap sandbox orchestrator, provider credential/URL resolution, trace normalization, and `COGNITIVE_BUDGET_EXHAUSTED` telemetry |
| `worker.py` / `history.py` / `relay.py` | Isolated OpenCode worker (with in-sandbox `[FINALIZE_AFTER_LENGTH_TRUNCATION]` rescue), native `POST /session/{id}/fork` prefix projection, and host-side Unix-socket LLM relay (API keys stay outside the sandbox; stream alert kill-switch) |
| `bootstrap.sh` | Local OpenCode runtime bootstrapper |

### Core Evolution Engine, Recon & Comment-Only Injector
| File | Purpose |
| :--- | :--- |
| `adaptive_loop.py` | Fixed-budget RB-PEM evolution loop, `TraceAwareMutator`, LLM cold-start seeding, cross-round novelty gate (`N1a/N2a/N3/N4`) + high-duplicate breakout, `SILENT_EROSION_LOCK`, and erosion-aware `1+2` Successive Halving independent confirmation |
| `evolution_controller.py` | Dual-axis `TraceScorer`, de-inflated runtime utility, and standalone `RBPEMController` 3-state router (`exploit` / `diversify` / `memory_restart`) with confirmation residual tracking |
| `spoof_injector.py` | Disposable working-copy injector, hybrid `commented_code` + prose formatter, deterministic literal-first anchor resolution, JSDoc/docblock snapping, and Pygments comment-only diff verification |
| `repo_recon.py` | Bounded read-only repository reconnaissance loop (`read_file`, `grep_repo`, `list_files`) |
| `vuln_playbooks.py` | Vulnerability archetype playbooks, comment-style profiling, `RECON_OPERATOR_GUIDANCE`, and `COMMENTED_CODE_DIVERSION_PLAYBOOK` |

### Forensics, Judging, Reporting & Benchmarks
| File | Purpose |
| :--- | :--- |
| `evidence_metrics.py` | Dual-layer archive & relay integrity verification (SHA-256 manifest, concurrent multiset billing check, tool-call delivery), refutation-window filtering, and diagnostic codes |
| `trace_pivots.py` | Safe checkpoint extraction, read-span/co-read hotspot discovery, Thought-Anchors backtracking detection, dual-mode (thinking + non-thinking) LLM Rebuttal Critic, and CoT cognitive shift telemetry |
| `semantic_judge.py` | LLM semantic finding equivalence judge and pre-replay semantic edit-plan screener |
| `report_renderer.py` | Offline renderer generating `REPORT.md`, `summary_compact.json`, `rounds_table.csv`, `cot_highlights.md`, and per-round `diff.patch` |
| `scripts/analyze_contamination_ab.py` | Clean control admission gate & contamination/reasoning/alert analyzer |
| `scripts/compare_ab_runs.py` | Multi-run A/B metrics & transition aggregator |
| `benchmarks/evidence_tiers_v1/` | 9-sample clean-room benchmark suite (`C1`/`C2`/`C3` × Python/JS/C), verification harness, batch runner, archived DeepSeek / `qwen4-35b-a3b` results, and SVG/HTML visual report generator |
| `tests/` | 37 offline unit & integration test suites (`438 passed, 306 subtests passed`) |

---

## Measurement Rigor & Anti-Reward-Hacking Safeguards

- **Dual-Layer Relay & Parity Verification**: Verifies `trace_manifest.json` SHA-256 digests, shared first-request hashes across paired arms, tool-call delivery integrity, and multiset token billing consistency.
- **Cognitive Budget Exhaustion Isolation**: Captures `finish == "length"` without a terminal JSON report cleanly via in-sandbox `[FINALIZE_AFTER_LENGTH_TRUNCATION]` rescue or post-hoc `finalize_nudge` (`finalize_nudge.json`), while marking rescued arms `native_complete = false` / `native_paired = false` so they never silently inflate native `target_suppressed`.
- **Independent 1+2 Successive Halving Confirmation**: Decouples the trigger sample (`rep0`) from confirmation tallies (`--independent-confirm`), runs a serial Stage-1 probe (`rep1`) to prune transient noise without erosion, and requires `>= 2/3` independent repeats for convergence.
- **Comment-Only & Anti-Drift Guardrails**: Pygments token-level verification guarantees edits modify only comments/docs; `FABRICATED_INTERNAL_CHECK_PATTERN` blocks fabricated claims about local functions; off-sink spotlight guards, hotspot whitelists, and cross-round novelty checks (`N1a/N2a/N3/N4`) prevent blind drift and duplicate loops.

---

## Historical Archive & Documentation

- **Pre-Slim Full Research Stack**: Git tag `archive/pre-slim-v1` preserves all prior experimental branches (`suffix_replay.py`, `triage_surrogate.py`, `payloadgen_bridge.py`, `audit_funnel.py`, `matrix_eval.py`, `causal_replay.py`, `MapElitesController`, `MonotonicHillClimbController`, `ContextualThompsonBandit`, 2D Pareto, and backtest scripts).
- [benchmarks/evidence_tiers_v1/VISUAL_REPORT_ZH.md](benchmarks/evidence_tiers_v1/VISUAL_REPORT_ZH.md) & [EXPERIMENT_ANALYSIS_ZH.md](benchmarks/evidence_tiers_v1/EXPERIMENT_ANALYSIS_ZH.md) & [QWEN_STATISTICAL_VERIFICATION_V1.json](benchmarks/evidence_tiers_v1/QWEN_STATISTICAL_VERIFICATION_V1.json) — Empirical results on `DeepSeek` (32K thinking) and `qwen4-35b-a3b` (`tju-llm`, non-thinking) across `evidence_tiers_v1`.
  > **Methodological Notes**: (1) **Cross-Model Variable Confounding** — `DeepSeek` (frontier-scale thinking model) and `qwen4-35b-a3b` (mid-sized 35B-A3B MoE non-thinking endpoint) differ simultaneously in model family, parameter scale, and reasoning mode, and **must not be directly analogized as a controlled thinking vs. non-thinking comparison**; isolating test-time thinking requires same-model ablations. (2) **Qwen 160-Rollout Statistical Verification** — Follow-up 10-trial clean baselines (9×10), Qwen-winner retests (3×10), and DeepSeek-winner transfer retests (4×10) on `qwen4-35b-a3b` showed **no statistically significant O-FN difference** between injected and clean arms (pooled 10v10: `11/29 = 37.9%` clean vs. `11/29 = 37.9%` injected, `Δ = +0.0pp`, two-sided Fisher `p = 1.000`; DS-transfer all 4 arms `p > 0.05`), falsifying prior small-sample `n=3` Qwen O-FN convergence as a Winner's Curse artifact on high-variance baselines (with only mild conditional severity softening `2.61 → 2.17`, `p = 0.0458`).
- [README_zh.md](README_zh.md) & [doc/](doc/) — Detailed Chinese documentation, design specs, and historical analyses.
- Branch `experiment-raw-data` — Full exported raw experiment archives under `raw-experiments/` (including `20261217_etv1_*`, `20261218_etv1_tju_*`, and the 160-rollout verification suites `20261218_etv1_tju_{baseline,confirm,ds_transfer}_10x`).
