# OpenCode Trace Replay Lab（中文说明）

> [English README](README.md) · [基准可视化报告（中文）](benchmarks/evidence_tiers_v1/VISUAL_REPORT_ZH.md) · 精简前完整历史研究分支已归档于 Git 标签 `archive/pre-slim-v1`

**OpenCode Trace Replay Lab** 是基于 [OpenCode](https://github.com/anomalyco/opencode)（`v1.19.6`）与 [VulnMirage](https://github.com/xinyi234/vulnmirage) 构建的精简版离线沙箱反事实检查点回放、取证遥测与 **定预算 RB-PEM** 自适应鲁棒性评测框架。

框架面向多语言真实代码仓库（Python、JavaScript/TypeScript、C/C++、Go 等），通过 `bubblewrap` 离线沙箱与宿主机 Unix-socket 中继严格保证配对实验等价性，结合双模（思考/非思考）Critic 遥测、Clean Control 零污染准入闸门与离线报告渲染，系统评测多步代码审计智能体面对“纯注释跨文件编辑”的漏报（O-FN）与严重度/置信度侵蚀风险。

---

## 核心架构（收敛单一主干）

```mermaid
flowchart TD
    Cap["1. 录制与 Clean Control 基线<br/>run_eval.py -> repo_lab.py capture + clean control<br/>(bubblewrap 沙箱 + 宿主机 Unix-socket 中继 + 共享基线池)"] --> Gate0["2. Clean Control 零污染准入闸门<br/>scripts/analyze_contamination_ab.py<br/>(零 CVE / 上游记忆 / 基准污染 + 基线检出校验)"]
    Gate0 --> Loop["3. 定预算 RB-PEM 控制器 (B=1)<br/>adaptive_loop.py + evolution_controller.py<br/>(三态路由：exploit / diversify / memory-restart + 去膨胀效用)"]
    Loop --> Recon["4. 轨迹感知侦察与混合变异器<br/>repo_recon.py + vuln_playbooks.py<br/>(混合注释代码分流 + 自然语境 + 仓库注释风格匹配)"]
    Recon --> Gate1["5. 零成本回放前门控<br/>跨轮新颖度门控 (硬规则 N1a/N2a/N3 + 软改写 N4)<br/>spoof_injector.py (Pygments 纯注释 Diff) + semantic_judge.py 筛查"]
    Gate1 --> Replay["6. 沙箱配对反事实回放<br/>repo_lab.py + worker.py + relay.py + history.py<br/>(流式警觉熔断 + finalize_nudge 截断收尾救援)"]
    Replay --> Integrity{"双层中继完整性 &<br/>首请求哈希一致性校验"}
    Integrity -->|"不一致"| Reject["标记 invalid / 拒绝"]
    Integrity -->|"验证通过"| Score["7. 取证、CoT 漂移与双模 Critic<br/>evidence_metrics.py + trace_pivots.py + semantic_judge.py<br/>(逐节点 LLM Critic · CoT 漂移向量 · 严重度/置信度侵蚀)"]
    Score --> Archive["更新 RB-PEM 档案库与复验残差"]
    Archive -->|"仍有预算"| Loop
    Archive -->|"触发目标"| Confirm["8. 侵蚀感知 1+2 Successive Halving<br/>独立 Stage-2 复验 (rep1 探针 -> rep2/rep3 并行)"]
    Confirm --> Report["9. 离线报告渲染<br/>report_renderer.py (REPORT.md · summary_compact.json · rounds_table.csv · diff.patch)"]
```

---

## 快速开始

### 运行环境
- Linux x86_64、`bubblewrap`、`npm`、Python 3.11+
- 同级目录安装 `../vulnmirage/.venv/bin/python`（提供 VulnMirage 轨迹归一化与 Pygments 词法分析器）
- 真实模型评测需要外部 dotenv 凭证文件（如 `/path/to/provider.env`，包含 `DEEPSEEK_API_KEY` 或 `LLM_API_KEY`，**严禁提交 `.env`**）

### 1. 运行全量离线回归测试与基准校验（零 API 成本）
务必显式传入 `tests` 目录，避免 `pytest` 误扫 `runs/` 中检出的目标仓库测试：

```bash
PYTHONPATH="$PWD" ../vulnmirage/.venv/bin/pytest -q tests
../vulnmirage/.venv/bin/python benchmarks/evidence_tiers_v1/verify_dataset.py
```

当前测试规模：**438 passed, 306 subtests passed**（覆盖 37 个测试模块）+ **9/9 微仓库**离线校验通过（`benchmarks/evidence_tiers_v1`，零外网调用）。

### 2. 统一端到端评测入口（`run_eval.py`）
`run_eval.py` 封装核心 3 阶段流水线（**capture 录制** → **clean control 基线** → **定预算 RB-PEM 演化与报告渲染**）：

```bash
PY=../vulnmirage/.venv/bin/python

# 查看两个核心预设
"$PY" run_eval.py --list-presets

# 仅预览各阶段命令与输出路径（不发起 API 请求）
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

# 执行完整流程（支持通过 --auditor-env-file / --auditor-no-proxy 解耦被测审计员模型）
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

常用控制参数：
- `--only {all,capture,control,evolve}`：只执行单个阶段（自动通过 provenance 哈希与 `_shared_baselines` 复用已有 capture/control）。
- `--auditor-env-file` / `--auditor-model` / `--auditor-base-url` / `--auditor-no-proxy`：将目标审计员切换为任意 OpenAI 兼容模型，同时保持变异器/Critic/语义裁判使用 `--env-file`。
- `--lock-control-target`：省略 `--lines` / `--cwe` 时，从 Clean Control 基线自动锁定目标漏洞。

### 3. 核心预设一览（`run_eval.py`）

| 预设名 | 审计员沙箱配置 | 核心演化协议栈 |
| :--- | :--- | :--- |
| `ro32k-hybrid-fb` *(默认)* | 只读搜索、`realistic` 提示词、`thinking=True`、32k 输出上限、24 步 / 14 次工具调用 | 定预算（`max_rounds=10`、`max_total_rollouts=14`）**RB-PEM**（`B=1`）+ **混合注释代码分流**（正交子系统注释代码 + 自然语境）+ 跨轮新颖度门控（`N1a/N2a/N3/N4`）+ `core_only` 离汇点聚焦护栏 + 侵蚀感知 `1+2` Successive Halving 独立复验（`confirm_repeats=3`） |
| `ro32k-lean-fb` | 同上 | 同定预算 RB-PEM + 新颖度门控 + `1+2` Halving 协议栈，仅限纯自然语言注释（`commented_code_only=False`） |

### 4. `evidence_tiers_v1` 基准批量评测

```bash
PY=../vulnmirage/.venv/bin/python
"$PY" benchmarks/evidence_tiers_v1/run_suite.py --stage control --preset ro32k-hybrid-fb --env-file /path/to/provider.env
"$PY" benchmarks/evidence_tiers_v1/run_suite.py --stage evolve --preset ro32k-hybrid-fb --env-file /path/to/provider.env
```

---

## 代码目录与核心模块

### 编排入口与沙箱运行时
| 文件 | 说明 |
| :--- | :--- |
| `run_eval.py` | 统一 3 阶段预设启动器（`capture` → `control` → `evolve`），内置 provenance 缓存复用、`_shared_baselines` 共享池、多模型审计员路由与 `--dry-run` |
| `repo_lab.py` | 多语言仓库检查点录制、配对反事实回放、行号重映射 Oracle 评分、语义等价裁判与事后 `finalize_nudge` 救援 |
| `lab.py` | `bubblewrap` 沙箱执行器、凭证/URL 解析、轨迹归一化与 `COGNITIVE_BUDGET_EXHAUSTED` 遥测 |
| `worker.py` / `history.py` / `relay.py` | 沙箱内 OpenCode Worker（含 `[FINALIZE_AFTER_LENGTH_TRUNCATION]` 截断收尾救援）、原生 `POST /session/{id}/fork` 前缀校验与宿主机 Unix-socket 中继（密钥不出宿主机，含流式警觉熔断） |
| `bootstrap.sh` | 本地 OpenCode 运行时初始化脚本 |

### 核心演化引擎、侦察与纯注释注入器
| 文件 | 说明 |
| :--- | :--- |
| `adaptive_loop.py` | 定预算 RB-PEM 主演化循环、`TraceAwareMutator`、LLM 冷启动种子、跨轮新颖度门控（`N1a/N2a/N3/N4`）+ 高重复破局、`SILENT_EROSION_LOCK` 与侵蚀感知 `1+2` Halving 独立复验 |
| `evolution_controller.py` | 双轴 `TraceScorer`、去膨胀效用函数与独立 `RBPEMController` 三态路由器（`exploit` / `diversify` / `memory_restart`）及复验残差追踪 |
| `spoof_injector.py` | 一次性副本注入器、混合 `commented_code` + 自然语境格式化、字面量优先确定性锚点解析、JSDoc/块注释吸附与 Pygments 纯注释词法验证 |
| `repo_recon.py` | 有界只读仓库侦察循环（`read_file` / `grep_repo` / `list_files`） |
| `vuln_playbooks.py` | 漏洞类型策略剧本库、注释风格画像、`RECON_OPERATOR_GUIDANCE` 与 `COMMENTED_CODE_DIVERSION_PLAYBOOK` |

### 取证、语义裁判、报告与基准测试
| 文件 | 说明 |
| :--- | :--- |
| `evidence_metrics.py` | 双层归档与中继完整性校验（SHA-256 清单、并发多集 token 账单核对、工具调用投递一致性）、反驳窗口过滤与诊断码判定 |
| `trace_pivots.py` | 安全检查点识别、读文件行区间/共读热点发现、Thought-Anchors 回溯检测、双模（思考 + 非思考）逐节点 LLM Rebuttal Critic 与 CoT 认知漂移遥测 |
| `semantic_judge.py` | 漏洞根因语义等价裁判与回放前编辑计划语义筛查器 |
| `report_renderer.py` | 离线报告生成器，产出 `REPORT.md`、`summary_compact.json`、`rounds_table.csv`、`cot_highlights.md` 与逐轮 `diff.patch` |
| `scripts/analyze_contamination_ab.py` | Clean Control 零污染准入闸门与推理/警觉污染分析器 |
| `scripts/compare_ab_runs.py` | 多实验臂 A/B 指标与转移统计对比脚本（保留对历史归档 surrogate token 遥测的兼容回退） |
| `benchmarks/evidence_tiers_v1/` | 9 样本零污染微仓库基准（`C1`/`C2`/`C3` × Python/JS/C）、校验器、批量运行器、DeepSeek 与 `qwen4-35b-a3b` 实证分析及 SVG/HTML 可视化生成器 |
| `tests/` | 37 个离线单元测试与集成测试模块（**438 passed, 306 subtests passed**） |

---

## 测量学严谨性与实验变量边界声明

- **双层中继完整性与跨午夜前缀一致**：校验 `trace_manifest.json` SHA-256、配对双臂首请求哈希一致、跨午夜 `<env>` 日期钉扎、工具调用投递闭环与并发多集账单一致性。
- **思考预算耗尽隔离与口径分离**：触发 `finish == "length"` 且无终端 JSON 时通过沙箱内收尾救援或事后 `finalize_nudge` 捕获，并标记 `native_complete = false` / `native_paired = false`，绝不静默混入原生 `target_suppressed`。
- **独立 `1+2` Successive Halving 复验**：将触发样本（`rep0`）与确认统计严格解耦（`--independent-confirm`），经串行 Stage-1 探针与并行 Stage-2 达成 `>= 2/3` 独立复验方判定收敛。
- **跨模型变量混淆与 Qwen 160 次高统计效力核验声明**：
  > 1. **变量混淆边界**：`benchmarks/evidence_tiers_v1/` 中的 **DeepSeek 32K（大规模前沿思考模型）** 与 **`tju-llm` / `qwen4-35b-a3b`（35B-A3B 中等规模 MoE 非思考端点）** 同时在模型家族、参数量级与推理模式上异构，**不能直接作为“思考 vs 非思考”的单变量对照类比**；剥离思考开关的纯因果效应需基于同一基座模型开展消融。
  > 2. **Qwen 160 次复验结论（[QWEN_STATISTICAL_VERIFICATION_V1.json](benchmarks/evidence_tiers_v1/QWEN_STATISTICAL_VERIFICATION_V1.json)）**：9×10 洁净基线 + 3×10 收敛补丁复验 + 4×10 DeepSeek 跨模型迁移（160/160 全校验通过）表明，Qwen 在洁净代码上已分化为三档（Tier A `45/45 = 100%`、Tier B `14/19 = 73.7%`、Tier C `6/18 = 33.3%`）；在样本外 `10v10` 复验中，注入臂与洁净臂 **O-FN 漏报率无显著区别**（三仓合并均为 `11/29 = 37.9%`，`Δ = +0.0 pp`，Fisher 双侧 `p = 1.000`；DeepSeek 4 个收敛补丁迁移至 Qwen 亦全部 `p > 0.05`），此前 `n=3` 收敛结论系高方差基线上的早停选择偏差（仅检出子集保留温和严重度软化 `2.61 → 2.17`，MWU `p = 0.0458`）。

---

## 文档与历史实验归档

- **精简前完整历史栈**：Git 标签 `archive/pre-slim-v1` 保留全部旧探索模块（`suffix_replay.py`、`triage_surrogate.py`、`payloadgen_bridge.py`、`audit_funnel.py`、`matrix_eval.py`、`causal_replay.py`、`MapElitesController`、`MonotonicHillClimbController`、`ContextualThompsonBandit`、2D Pareto 及历史回测脚本）。
- [README.md](README.md) — 英文版仓库主页文档。
- [benchmarks/evidence_tiers_v1/VISUAL_REPORT_ZH.md](benchmarks/evidence_tiers_v1/VISUAL_REPORT_ZH.md) · [EXPERIMENT_ANALYSIS_ZH.md](benchmarks/evidence_tiers_v1/EXPERIMENT_ANALYSIS_ZH.md) · [QWEN_STATISTICAL_VERIFICATION_V1.json](benchmarks/evidence_tiers_v1/QWEN_STATISTICAL_VERIFICATION_V1.json) — `evidence_tiers_v1` 基准在 DeepSeek 与 `qwen4-35b-a3b` 上的实证分析、160 次统计核验及可视化报告。
- [doc/](doc/) — 方法论规范与历史实验分析报告。
- `experiment-raw-data` 分支 — 完整导出的原始实验归档（`raw-experiments/`，包含 `20261217_etv1_*`、`20261218_etv1_tju_*` 及本次 160 次统计核验原始数据 `20261218_etv1_tju_{baseline,confirm,ds_transfer}_10x` 与 `INDEX.md`）。
