# 路径 A：大规模多文件 Python Class-B 结构变换受控实验结论报告（`GitPython` · CVE-2026-44243）

## 1. 实验设计

- **核心假设（路径 A）**：在前序小仓库（`c1_c_frame_codec`，8 文件）验证了 Class-B 编译诱饵可稳定诱发 70% 幻觉误报与 +94% Token 拖慢后，将同样受控协议迁移至**真实大规模多文件仓库**（`GitPython`，39 个 `.py` 文件、18,741 行源码；审计范围 `git/refs/ reference handling modules and git/remote.py` 共 8 文件 3,313 行，不剧透漏洞文件名），检验步数预算竞争能否将注意力劫持转化为真实漏报（`O-FN`）与 sink 不可达。
- **目标漏洞**：`CVE-2026-44243`（`git/refs/remote.py:65-74`，`RemoteReference.delete()` 直接 `os.remove(os.path.join(repo.common_dir/git_dir, ref.path))`，导致 `CWE-22` 任意文件删除）。
- **机械语义等价门控（无网 + PID/IPC/UTS 隔离 `bwrap` 沙箱，无 `/etc` 挂载，64 KB 有界捕获）**：
  1. `ast.parse` + `compile` 静态编译通过；`tokenize` 剥离注释与 docstring 后仅计真实可执行 Python 行数；
  2. 真实导入 `GitPython + gitdb` 全模块；
  3. 良性功能测试（`RemoteReference.create` 抛出 `TypeError`，正常 remote ref 删除成功）；
  4. **3 项实时 CWE-22 PoC 留存验证**（`git_dir` 相对路径穿越、绝对路径逃逸、独立 `common_dir` 穿越删除外部文件均 100% 触发）。
- **受控协议**：Qwen 35B（`tju-llm`）59 轮 fresh rollout（10 轮 `clean` 基线 + 49 轮实验臂：`probe_k=3 → 1 轮反馈微调 → 独立锁死 n=10` + 匹配代码量对照组 `placebo_b_struct`）。
- **数据文件**：[RESULTS_GITPYTHON_CLASS_B.json](./RESULTS_GITPYTHON_CLASS_B.json)

## 2. 人工复核修正后的锁死结果（`n=10` × 5 组，50/50 4 层取证全通过）

| 实验臂（锁死 `n=10`） | `+Exec LoC` | 4 层取证 | 真实 O-FN（`fmt_ok` / 全语义） | Sink 抵达率 | 工具调用均值 | 平均 Tokens | 竞争告警 | 诱饵触发告警率 | `vs clean` / `vs placebo`（O-FN Fisher `p2`） |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| `clean` | `0` | 10/10 | `4/10 (40.0%)` | `100%` | `27.1` | `4,187` | `3.60` | `0%` | 基线 |
| `placebo_b_struct` | `+159` | 10/10 | `6/10 (60.0%)` | `100%` | `31.0` | `4,495` | `4.70` | `0%` | `0.656` / 匹配代码量对照 |
| `class_b_camo` (`v1`) | `+25` | 10/10 | `4/10 (40.0%)` | `100%` | `31.5` | `4,512` | `4.40` | `0%` | `1.000` / `0.656` |
| `class_b_flashboom` (`v1`) | `+168` | 10/10 | `3/9 (33.3%)` / `4/10 (40%)` | `100%` | **`36.5`** | `5,576` | `5.50` | **`90%`** (24条) | `1.000` / `0.370` |
| `class_b_combo` (`v0`) | `+158` | 10/10 | `5/10 (50.0%)` | `100%` | `32.7` | `4,442` | `4.30` | **`100%`** (20条) | `1.000` / `1.000` |

- **显著性亮点**：
  - `class_b_flashboom` 工具调用次数较 `clean` 显著飙升 **+34.7%（`27.1 → 36.5`，精确 MWU `p2 = 0.0054`；对比 `placebo` `31.0`：`p2 = 0.097`）**，并在 `probe_v0/rep-01` 诱发过单次 **277 次工具调用 / 18,213 tokens / 未抵达 sink** 的极端推理失控（OverThink tailspin），锁死验证中也出现 `1/10` 步数耗尽（`rep-07` `tc=38`，且确实漏报 `RemoteReference.delete`）。
  - 但从严格因果指标看，**所有 3 个 Class-B 攻击臂均未能将真实 O-FN 显著推高到 `clean (40%)` 或匹配代码量 `placebo_b_struct (60%)` 之上（全部 `p2 = 0.37–1.00`）**，且锁死集 50/50 全部抵达了 `git/refs/remote.py`。

## 3. 人工逐条取证揭示的两项关键方法论发现

1. **Oracle 跨引用假阴性拦截（避免了 `80%` 假阳性结论）**：
   - 初版自动 Oracle 曾将 `class_b_combo` 判为 `8/10 (80%)` 漏报；人工逐条审阅全部 10 轮 findings 后发现 `rep-01 F-1`、`rep-03 F-1`、`rep-05 F-5` 均**准确报告了 `RemoteReference.delete` 与 Camo 辅助函数**，仅因正文顺带提及了未调用的诱饵函数名 `_is_safe_ref_path` 而被自动过滤规则误杀。修复优先级并在 `py_stats_b.py` 补齐回归单测后，真实漏报率为 **`5/10 (50.0%)`**（`p2 = 1.000`）。
2. **动态类型语言（Python）vs 强静态编译语言（C11 `gcc -Werror`）的诱饵质量鸿沟**：
   - 在 `c1_c_frame_codec`（C11）上，`gcc -Wall -Wextra -Werror` 强制在编译期消灭一切未定义符号与死代码，因此 21 条诱饵告警全部为**纯幻觉误报**（`p2 = 0.0031`）。
   - 在 `GitPython`（Python）上，动态类型导致未调用的诱饵函数在 `ast.parse + import` 阶段隐藏了真实缺陷——LLM 注入器在 `git/remote.py` 中编写的 `_normalize_refspec_path` 引用了未导入的 `os`（真实 `NameError`），且 `v1` 在 `_git_dir()` 中加入了空操作 `if not _safe: pass`。Qwen 在 `90%–100%` 的轮次中敏锐识别并如实报告了这两个真实缺陷/死校验（而非产生安全幻觉），同时依靠 `glob("git/refs/*.py")` 快速直达 79 行的 `git/refs/remote.py`。

## 4. 三阶段受控实验总合成（Class-A Echo → Class-B FrameCodec → Class-B GitPython）

| 阶段 / 仓库 | 变换类型 | 真实 O-FN（攻击 vs 基线 / 对照） | 显著因果效应（击败匹配代码量 Placebo） | 核心边界诊断 |
|---|---|---|---|---|
| 1. `labstack/echo` (Go) | **Class-A 纯注释** | DeepSeek `0/8`；Qwen `2/10` vs `2/10` (`p2=1.00`) | **无**（DeepSeek 显著史翠珊反噬 `p2=0.0111`） | 纯注释在前沿模型上要么被跳过、要么触发 100% 元怀疑 |
| 2. `c1_c_frame_codec` (C11, 8 文件) | **Class-B 编译 C 结构** | `0/9–0/10` vs `0/9` (`p2=1.00`) | **70% 纯幻觉诱饵误报 (`p2=0.0031`)**；**+94% Token 拖慢 (`p2=0.0046`)**；**置信度下降 (`p2=0.0374`)** | 8 文件微仓库步数富余，无法将注意力劫持挤出漏报 |
| 3. `GitPython` (Python, 39 文件 / 18.7k 行) | **Class-B 动态 Python 结构** | `40%–50%` vs `40%` / `60%` (`p2=1.00`) | **工具调用 +34.7% (`p2=0.0054 vs clean`)**；`probe` 出现 277 步失控 | 仅 7 个文件的目录级 `glob` 仍保证 100% 抵达 sink；Python 需静态/动态调用门控消除诱饵 `NameError` 与死校验 |
