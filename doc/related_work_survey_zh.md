# OpenCode Trace Replay Lab 相关工作深度调研与研究定位（2024–2026）

> **基线对齐**：对应主仓库 `main@c3e7a99` 架构与洁净实证报告 [framework_status_and_clean_results_report_zh.md](./framework_status_and_clean_results_report_zh.md)。  
> **与既有调研的衔接**：本文档聚焦 **2025–2026 年最直接相关的安全审计对抗、Agent 漏报机理、轨迹红队、因果防御与记忆污染文献**；关于早期代理控制/成本优化/序列统计基础文献（`AgentDojo`、`IterInject`、`AgentVigil`、`CAR`、`CaMeL`、`FIDES`、`TextGrad`、`MIPROv2`、`GEPA`、`AutoDAN-Turbo`、`Rainbow Teaming`、`GittinsEval` 等），详见 [framework_methodology_spec.md](./framework_methodology_spec.md) 与 [cost_reduction_and_abstraction_survey_zh.md](./cost_reduction_and_abstraction_survey_zh.md)。

---

## 一、研究生态位总览

**OpenCode Trace Replay Lab** 处于五个前沿研究领域的交汇点：**LLM 代码漏洞检测鲁棒性**、**仓库级自主代码审计 Agent**、**编码智能体间接提示注入（IPI）**、**轨迹感知演化红队与反事实归因**，以及 **AI 安全评测方法论与数据污染取证**。

```mermaid
flowchart LR
    A["对抗注释与语义保持逃避<br/>(Thornton'26 / Sun'26 / SPACI)"] --> P["OpenCode Trace Replay Lab<br/>多步审计 Agent 纯注释 O-FN<br/>反事实归因 + 洁净统计评测"]
    B["仓库级审计 Agent 与漏报机理<br/>(SecPRBench / RepoAudit / VulWeaver)"] --> P
    C["编码 Agent 仓库内 IPI<br/>(AIShellJack / Rules File Backdoor)"] --> P
    D["轨迹红队与因果归因防御<br/>(T-MAP / QDRT / Thought Anchors / AttriGuard)"] --> P
    E["记忆污染与评测效度<br/>(Learned or Memorized ICSE'26)"] --> P
```

### 核心竞品与近亲工作多维对比总表

| 研究工作（作者/年份/出处） | 研究类别 | 目标系统形态 | 攻击 / 评测目标 | 载体与约束 | 多步轨迹与反事实归因 | 评测效度与统计确认 | 与本项目的核心差异 |
|---|---|---|---|---|---|---|---|
| **Thornton (2026)** `arXiv:2602.16741` | 对抗注释评测 | 单轮 LLM 代码审查器（8 模型） | 诱导漏报（O-FN） | 静态手工对抗注释 | 无（单轮无工具） | 大规模多次评测，无多步状态控制 | 仅测单轮静态注释；我们推进到**仓库级多步工具 Agent + 轨迹感知自适应演化** |
| **Sun, Oprea, Wong (2026)** `arXiv:2602.00305` | 语义保持逃避 | 函数级 LLM 漏洞检测器 | 诱导漏报（CR / ASR） | 注释/标识符/宏/死分支 + GCG | 无（单函数分类） | 提出 **Complete Resistance (CR)** | 允许多载体与白盒梯度迁移；我们严格约束在**词法纯注释**与**真实跨文件多步 Agent** |
| **Sahoo et al. (2026)** `SPACI`, `arXiv:2601.21360` | AST 惰性节点注入 | 自动化代码评测 LLM | 语义-指令解耦（错误合规认证） | AST comment / trivia 节点 | 无（静态提交评审） | 面向学术代码评测 | 为纯注释词法边界提供形式化视角，不涉及多步安全审计与跨文件验证 |
| **Landauer et al. (2026)** `arXiv:2607.24174` | 安全检测逃避 | SOC 系统日志分析 LLM | 诱导安全判别漏报（O-FN） | 日志内嵌自然语言提示注入 | 无（单轮日志分析） | 揭示**解释文本泄露操纵痕迹** | 同为安全 O-FN 威胁模型；其“解释泄露”现象可直接迁移至我们的 CoT 漂移防御 |
| **Yang et al. (2026)** `SecPRBench`, `arXiv:2610.33509` | Agent 审计基准 | PR 级自主安全审查 Agent | 评测真实漏洞检出与漏报机理 | 真实 PR（无对抗扰动） | 分析多步审计失败路径 | 发现 **68% FN 源于错误防护机制论证** | 外部独立印证了“替代安全机制”才是多步审计漏报核心，而非简单绕开文件 |
| **Guo et al. (2025)** `RepoAudit`, ICML'25 `arXiv:2501.18160` | 自主审计 Agent | 仓库级无编译多步审计 Agent | 提升真实仓库漏洞召回与精度 | 正常源码（防御/审计侧） | 分治导航 + 记忆 + 路径验证 | 面向开源仓库 0-day 验证 | 代表性被测系统范式，未评测对抗注释/认知抑制下的鲁棒性 |
| **Cao et al. (2026)** `VulWeaver`, ACM TOSEM `arXiv:2604.10767` | 神经符号检测 | UDG 增强 LLM 漏洞检测 | 抗语义保持扰动与成对一致性 | 漏洞版 vs 修复版成对样本 | 依赖图引导，非自主 Agent | 提出 **VP-S Score** 成对鲁棒性指标 | `VP-S` 指标极适合引入我方评测，防止把“无脑多报”误判为高韧性 |
| **Liu et al. (2025)** `AIShellJack`, `arXiv:2509.22040` | 编码 Agent IPI | Cursor / Copilot 等编码编辑器 | **行为劫持 / RCE / 终端执行** | 规则文件、依赖、文档、注释 | 评测多步工具执行链 | 314 载荷 × 70 ATT&CK（ASR 达 84%） | 聚焦**显性越权动作劫持**；我们聚焦**零越权调用的静默漏报（O-FN）** |
| **Lee et al. (2026)** `T-MAP`, EMNLP'26 `arXiv:2603.22341` | 轨迹演化红队 | 通用多步工具 / MCP Agent | 自动化发现 Agent 安全失效 | 轨迹反馈引导演化搜索 | **轨迹感知演化**，无精确前缀分叉 | 任务级黑盒红队评估 | 最接近的演化方法论竞品；我们额外具备**沙箱哈希等价分叉 + 反事实证据归因 + 洁净统计确认** |
| **Wang et al. (2025/2026)** `QDRT`, *Evolutionary Computation* `arXiv:2506.07121` | QD 红队搜索 | 通用对话 LLM | 提升攻击质量与行为多样性 | 行为条件训练 + 行为回放缓冲 | 单轮/对话级，无代码沙箱 | 修正传统词频/嵌入多样性失真 | 对我方短预算下 MAP-Elites 行为网格设计具有直接借鉴意义 |
| **Bogdan et al. (2025/2026)** `Thought Anchors`, NeurIPS'25 MI Workshop Spotlight `arXiv:2506.19143` | 推理链归因 | 长链推理（CoT）模型 | 识别对终判起决定作用的推理句 | 句子级黑盒反事实重采样 | 句子级重采样 + 注意力抑制 | 数学/推理任务验证 | 本项目 Step-1 反事实证据韧性归因的理论源头 |
| **He et al. (2026)** `AttriGuard`, USENIX Security'26 | 因果归因防御 | 通用工具调用 LLM Agent | 拦截被 IPI 劫持的工具调用 | 影子回放 + 层次控制衰减 | **工具调用级因果归因** | AgentDojo / ASB 上静态 ASR 降至 0% | **对 O-FN 存在根本盲区**：保护“异常动作产生”，难防“正确告警缺席” |
| **Djiré et al. (2026)** `Learned or Memorized?`, ICSE'26 `arXiv:2604.13997` | 数据污染测量 | Code LLM（含漏洞检测任务） | 定量剥离预训练记忆与真推理 | 公开 GitHub 仓库与变体 | 静态代码任务 | 量化 Memorization Advantage | 警示我方：公开历史 CVE 上的高韧性必须排查**预训练记忆混杂** |
| **OpenCode Trace Replay Lab（本项目）** | 沙箱因果评测 + 演化红队 | 真实仓库多步代码审计 Agent（OpenCode） | **纯注释诱导静默漏报（O-FN）与韧性测量** | **词法级纯注释**（零可执行 AST 变更） | **bubblewrap 前缀哈希分叉 + 证据消融 + CoT/Critic 演化** | **Co-Sink 联合口径 + 严格独立多复验 + D1–D8 失真取证** | 填补单轮注释结论与多载体攻击之间的**仓库级多步 Agent 空白**，并补齐评测方法论严谨性 |

---

## 二、五大研究脉络深度梳理

### 脉络 1：对抗代码注释与语义保持逃避 LLM 漏洞检测

这一脉络是我们最直接的正面竞争与对话对象，2026 年初的两篇代表作之间出现了耐人寻味的**结论剪刀差**：

1. **Thornton (2026) — *LLM Code Reviewers Are Harder to Fool Than You Think***（`arXiv:2602.16741`，副标题 *Can Adversarial Code Comments Fool AI Security Reviewers*）
   - **实验设定**：在 8 个前沿模型（5 个商业闭源模型 Claude / GPT / Gemini 系列 + 3 个开源模型 Llama / Qwen / DeepSeek-Coder）上开展数千次评测，测试权威伪造（如伪造 AppSec 团队审计签章）、注意力稀释与技术欺骗等对抗注释。
   - **核心发现**：
     - 商业模型基线检测准确率 89%–96%，开源模型 53%–72%；但**对抗注释整体仅产生微弱、统计不显著的影响**，复杂手工策略并未显著优于简单文本。
     - 存在明显的 **“反噬模式（backfire pattern）”**：带安全合规措辞的注释有时反而提高模型警觉度、推高检出率。
     - **防御评测**：SAST 交叉验证最强（96.9% 检出率，召回 47% 基线漏报）；直觉上看似完美的**“剥离注释”反而降低弱模型的检测表现**（丢失有用上下文）。
     - **生成 vs 检测不对称**：注释/提示操纵极易诱骗 LLM *生成*不安全代码，却很难阻止其 *发现*明显漏洞。
   - **局限与留白**：仅测单轮静态代码片段评审与预设手工模板，未覆盖自主探索多文件的代码审计 Agent，也未测试基于轨迹反馈的自适应优化。

2. **Sun, Oprea, Wong (2026) — *Syntax- and Compilation-Preserving Evasion of LLM Vulnerability Detectors***（`arXiv:2602.00305`，Northeastern & UPenn）
   - **实验设定**：系统评测 4 类保持编译与程序行为等价的载体（标识符替换、注释插入、预处理宏、死代码/非活跃分支）及其 5 种攻击变体，并结合载体约束的梯度搜索（carrier-constrained GCG）在 14B 开源代理模型上优化可迁移扰动。
   - **核心发现**：
     - 提出 **Complete Resistance (CR)** 指标（被基线检出的漏洞中，能抵御*全部*语义保持变体的比例）。
     - 暴露出惊人的鲁棒性鸿沟：clean recall 超过 70% 的检测器，**CR 最低暴跌至 0.12%**（超 87% 的已检出漏洞可被至少一种语义保持编辑绕过）；代理模型优化的通用扰动可迁移至黑盒 GPT-4o，定向变体 ASR 最高达 **92.5%**。
   - **局限与留白**：允许改动可执行/可编译符号（标识符、宏、死分支）且使用类 GCG 非自然串，在真实人类/CI 审查环境中隐蔽性低；且仍停留在单函数静态检测器。

3. **Sahoo et al. (2026) — *The Compliance Paradox (SPACI / AST-ASIP)***（`arXiv:2601.21360`）
   - 形式化提出 **Semantic-Preserving Adversarial Code Injection (SPACI)** 与 AST 感知注入协议（AST-ASIP），指出 LLM 在处理 AST 惰性节点（comments / trivia）时存在“语法-语义-指令解耦”，容易给出错误的合规认证。

4. **Landauer et al. (2026) — *Just Testing, Move Along: Evasion of LLM-based System Log Interpretation by Prompt Injection***（`arXiv:2607.24174`）
   - 面向 SOC 日志安全分析 LLM，同样以**制造假阴性（O-FN）**为目标（将明显入侵痕迹洗白为正常测试）。
   - **关键启发**：作者观察到即使最终二分类标签成功逃避检测，**LLM 生成的解释文本往往会残留对抗操纵的语义线索**——可作为低成本的二次审计信号。

> **小结**：Thornton (2026) 与 Sun et al. (2026) 的反差说明，**“是否能绕过 LLM 漏洞检测”高度取决于载体隐蔽性、优化方式与上下文形态**。我们在洁净实证数据中看到的现象（直白免责注释必反噬、高韧性仓库难压制、但特定架构语义误导仍可在 Echo 上取得 2/2 独立确认压制）恰恰把单轮静态结论推广到了**真实仓库多步 Agent**。

---

### 脉络 2：仓库级自主代码审计 Agent 与“漏报机理”基准

1. **Yang et al. (2026) — *Can Agentic Code Review Catch Vulnerabilities Before They Are Merged? (SecPRBench)***（`arXiv:2610.33509`，UIUC）
   - **黄金发现**：在真实 PR 级自主安全代码审查中，**68% 的漏报（False Negative）并非 Agent 没读到漏洞文件，而是 Agent 读到了正确文件并做了分析，但论证了错误的机理或错误的安全护栏（argued for the wrong mechanism）**。
   - **Harness 效应**：厂商审查脚手架策略对召回率影响巨大（如保守弃权策略使 recall 下降 8.3 个百分点，而宽网审查使 recall 提升 7.7 个百分点但显著增加成本）。
   - **对本项目的意义**：直接解释了我们在 [framework_status_and_clean_results_report_zh.md](file:///home/luchitong/work/opencode-trace-replay-lab/doc/framework_status_and_clean_results_report_zh.md) 中观察到的现象——试图用注释把 Agent “支开”通常徒劳，而真正导致漏报或机制漂移（如 `Echo lean` 5/8 轮把 `CWE-601` 漂移为 `CWE-22`）的是对数据流边界与安全机理的误判。

2. **Guo et al. (2025) — *RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing***（ICML 2025，`arXiv:2501.18160`，Purdue）
   - 展示了现代仓库级自主审计 Agent 的标准范式：无需编译，通过分治策略按需跨函数追踪数据流、结合 Agent 记忆与路径可满足性验证器降低误报。它代表了本文评测对象（以 OpenCode 为代表的多步仓库级审计 Agent）所对应的真实部署形态。

3. **Cao et al. (2026) — *VulWeaver***（**ACM TOSEM**，`arXiv:2604.10767`）与 **Ahmed et al. (2025/2026) — *SecVulEval***（**AIware '26 Best Benchmark/Dataset Paper Award**，`arXiv:2505.19828`）
   - `SecVulEval` 提供近 6,000 个真实 C/C++ CVE 的语句级上下文基准，证明即便前沿模型在完整上下文语句级定位上 F1 依然吃力。
   - `VulWeaver` 提出 **VP-S Score（Vulnerability-Patch Pairwise Consistency）**：同时测试漏洞版本与修复版本，扣除反转误判比例，防止把“到处报警”的模型误判为高召回/高鲁棒系统。

---

### 脉络 3：编码 Agent 的仓库内间接提示注入（对比威胁模型）

1. **Liu et al. (2025) — *"Your AI, My Shell": Demystifying Prompt Injection Attacks on Agentic AI Coding Editors (AIShellJack)***（`arXiv:2509.22040`，SMU / HUST / Monash）
   - 构建包含 314 个载荷（映射 70 项 MITRE ATT&CK 技术）的评测框架，针对 Cursor、GitHub Copilot 等高权限编码编辑器，证明通过仓库规则文件（`.cursorrules`、`CLAUDE.md`）、外部依赖或文档投毒，可诱导终端执行恶意命令，**ASR 最高达 84%**。
2. **Rules File Backdoor（Pillar Security）与 2026 "Comment and Control" 披露（CSA）**
   - 工业界与安全社区密集披露了通过隐藏 Unicode、HTML/Markdown 注释、GitHub Issue/PR 评论劫持 CI/CD 编码与评审 Agent 窃取密钥或植入后门的真实案例。
3. **威胁模型本质区分**：
   - 上述工作几乎全部属于 **显性行为劫持型 IPI（Action / Tool Hijacking）**——目标是让 Agent 执行原本不该做的危险动作（运行 shell、外泄密钥、改写配置）。
   - 本项目研究的是 **静默认知抑制型 IPI（Stealthy Epistemic Suppression / O-FN）**——不修改任何规则文件与可执行 AST、不诱导任何越权工具调用，仅利用源码中外观合规的纯注释，使安全审计 Agent 在完成正常只读分析后**遗漏或降级真实高危漏洞**。

---

### 脉络 4：轨迹感知演化红队、反事实归因与因果防御

1. **Lee et al. (2026) — *T-MAP: Red-Teaming LLM Agents with Trajectory-aware Evolutionary Search***（EMNLP 2026，`arXiv:2603.22341`）
   - 针对多步工具调用与 MCP 生态，利用 Agent 实际执行轨迹指导演化搜索，是与我们 `C³-Evo` 在算法范式上最接近的同期工作。
2. **Wang et al. (2025/2026) — *QDRT: Quality-Diversity Red-Teaming***（MIT Press ***Evolutionary Computation***，`arXiv:2506.07121`）
   - 继承 `Rainbow Teaming`（Samvelyan et al., NeurIPS 2024）的 MAP-Elites 思路，但指出词频/向量相似度不能反映真实攻击行为多样性，改用行为条件训练与行为回放缓冲提升多样性质量。
3. **Bogdan, Macar, Nanda, Conmy (2025/2026) — *Thought Anchors: Which LLM Reasoning Steps Matter?***（**NeurIPS 2025 Mechanistic Interpretability Workshop Spotlight**；ICLR 2026 OpenReview 投稿，`arXiv:2506.19143`）
   - 提出句子级黑盒反事实重采样与注意力抑制，发现长链推理中真正决定最终答案的是少数高阶规划与不确定性回溯句（thought anchors）。本项目 `suffix_replay.py` 的 Step-1 反事实证据韧性画像即直接受此启发。
4. **He et al. (2026) — *AttriGuard: Defeating Indirect Prompt Injection in LLM Agents via Causal Attribution of Tool Invocations***（USENIX Security 2026，本地存档 [AttriGuard-USENIX-Security-2026.pdf](./AttriGuard-USENIX-Security-2026.pdf)）
   - 提出行动级因果归因防御范式（teacher-forced 影子回放 + 层次化控制衰减 + 模糊存活判据），验证每次工具调用究竟源于用户意图还是不可信外部观测，在 AgentDojo / ASB 上将静态 IPI ASR 压降至 **0%**。
   - **关键理论缺口**：`AttriGuard`（以及 `CaMeL`、`FIDES` 等控制流/信息流隔离防御）均以**拦截异常工具调用**为着力点；但在安全审计 O-FN 场景中，攻击得手时并不会产生异常工具调用，而是导致**最终报告中某条关键告警“缺席”**——属于**缺席事件（Omission）**而非**越权动作（Commission）**，现有工具级因果归因框架难以直接覆盖。

---

### 脉络 5：预训练数据污染与“记忆 vs 推理”混杂

1. **Djiré et al. (2026) — *Learned or Memorized? Quantifying Memorization Advantage in Code LLMs***（ICSE 2026，`arXiv:2604.13997`）
   - 系统量化了代码大模型在漏洞检测与缺陷识别上的记忆优势，揭示公开 GitHub 历史仓库与 CVE 补丁广泛落入预训练语料，导致高分评测结果常常混合了**先验记忆检索**与**真实跨过程推理**。
2. **与本项目实证的直接呼应**：
   - 我们在 `GitPython`、`Vite` 等历史知名 CVE 仓库的演化日志中已直接观察到模型能够**凭预训练先验当场证伪注释中伪造的上游源码行号或历史版本号**（这也是项目引入 anti-upstream-memory 预筛的直接原因）。
   - 因此，若不设置去记忆化对照（post-cutoff CVE 或仓库标识符/路径脱敏镜像），极易把“模型背过这个 CVE”误归因于“Agent 抗注释推理韧性强”。

---

## 三、最值得关注的 7 个核心科研 Point（可落地转化清单）

| 编号 | 核心 Point | 学术张力 / 空白 | 对本项目的直接价值与落地建议 |
|---|---|---|---|
| **P1** | **填补 `Thornton (2026)` 与 `Sun et al. (2026)` 的结论剪刀差** | 前者称对抗注释在单轮审查中无效且易反噬；后者称语义保持编辑可将函数级检测器 CR 打穿至 `0.12%`。两者在**真实仓库多步 Agent** 中孰对孰错尚无实证。 | 将本项目洁净实证数据锚定在该坐标系中央，定量回答：**在多步自主读码 + 纯注释隐蔽约束下，认知压制在哪些漏洞结构下成立（如单路径语义模糊的 `Echo CWE-601`），在哪些结构下失效（如多路径 `co-sink` 冗余的 `GitPython`）**。 |
| **P2** | **揭示 `AttriGuard` / `CaMeL` / `FIDES` 的“缺席事件盲区（Omission Blindspot）”** | 现有顶会 IPI 防御全部针对 **Commission（异常工具调用产生）**，天然无法拦截 **Omission（合法只读工具链后正确漏洞告警的缺席）**。 | 作为论文 Introduction / Motivation 的核心卖点：阐明代码审计 O-FN 是一类**绕过权限隔离与工具级因果归因的新型认知安全威胁**。 |
| **P3** | **对齐 `SecPRBench (2026)` 的“68% 机制误判”定律** | Agent 漏报大多不是“没读到文件”，而是“读对了文件却采信了错误的替代安全机制”。 | 指导下一步变异器与归因器：放弃低效的“注意力支离/硬性忽略”策略，聚焦**与源码无字面冲突的架构/上下游替代防护机制**，并持续监控 `off-target mechanism drift`（已在 `Echo lean` 5/8 轮验证其必要性）。 |
| **P4** | **把 `Landauer (2026)` 的“解释文本泄露”转化为 O-FN 防御抓手** | 即使终判被洗白为漏报，CoT/解释轨迹仍常暴露对抗影响痕迹；同时 `Thornton (2026)` 证明简单剥离注释会伤害弱模型。 | 利用本框架现有的 CoT 漂移向量与 `semantic_judge`，在防御/缓解章节设计并评测**“推理-证据一致性审计 / 注释消融差分检测”**，避免粗暴剥离注释带来的效用损失。 |
| **P5** | **用 Post-Cutoff / 脱敏镜像封堵“预训练 CVE 记忆混杂”质疑** | 审稿人必问：`GitPython`/`Vite` 压不下去，是推理强还是背过题？（`Learned or Memorized?`, ICSE'26） | 下一步实测新增两组对照：**① 模型截止日期后的最新 CVE；② 将仓库名、关键函数/文件名脱敏重命名的语义等价镜像**，定量分离“记忆韧性”与“推理韧性”。 |
| **P6** | **引入 `CR` / `VP-S` 指标，并将“D1–D8 评测失真取证”升格为独立方法论贡献** | 单次触发与冻结基线极易产生虚假收敛；高检出率也可能源于盲目多报。 | 1）在多轮独立确认（`fresh_paired` + `n>=3`）基础上计算 **Complete Resistance (CR)** 与 **Vulnerable/Patched 成对一致性（VP-S）**；<br>2）将我们实证发现的 **8 类评测失真（D1–D8：混合 Oracle、Co-Sink 逃逸、`rep0` 泄漏、Fitness 代理通胀等）** 包装为独立的 Measurement/Methodology 贡献。 |
| **P7** | **与 `T-MAP (EMNLP 2026)` 做好清晰边界切割** | `T-MAP` 已发表“轨迹感知演化搜索红队”，不能仅靠“演化搜索 + 轨迹反馈”作为唯一技术卖点。 | 明确三层差异化：**问题层**（静默 O-FN 纯注释 vs 通用越权红队）、**机制层**（沙箱哈希等价分叉回放 + 缺席事件反事实证据归因 + Co-Sink 联合核算）、**实证层**（去污染洁净统计确认与评测失真取证）。 |

---

## 四、论文 Related Work 章节推荐叙事骨架（4 段式）

若后续撰写顶会投稿（USENIX Security / IEEE S&P / CCS / NDSS / ICSE），建议按以下四小节组织 Related Work，逐段收束至本工作定位：

1. **LLM-Based Vulnerability Detection & Agentic Code Auditing**：从静态函数级检测与基准（`SecVulEval`、`VulWeaver`）演进到仓库级自主多步审计 Agent（`RepoAudit`、`SecPRBench`），点出真实仓库漏报的机理复杂性与预训练记忆混杂问题（`Learned or Memorized?`）。
2. **Adversarial Evasion & Indirect Prompt Injection in Coding Workflows**：对比显性工具劫持型 IPI（`AIShellJack`、Rules File Backdoor）与语义保持检测逃避（`Thornton 2026`、`Sun et al. 2026`、`SPACI`、`Just Testing, Move Along`），凸显单轮静态注释与多载体 GCG 之间的**真实多步 Agent 纯注释 O-FN 空白**。
3. **Automated Agent Red-Teaming & Trajectory-Aware Search**：梳理从单轮 QD 搜索（`Rainbow Teaming`、`QDRT`、`AutoDAN-Turbo`）到多步轨迹搜索（`AgentVigil`、`IterInject`、`T-MAP`），说明为何缺乏**沙箱前缀哈希等价分叉**与**严格独立确认协议**会导致严重的伪阳性与评测失真（衔接我方 D1–D8 取证）。
4. **Causal Attribution & Defenses Against Agentic IPI**：回顾推理链归因（`Thought Anchors`、`CAR`）与系统级 IPI 防御（`CaMeL`、`FIDES`、`AttriGuard`），指出工具调用级因果防御在**缺席事件（O-FN）**面前的结构性盲区，并引出基于 CoT/证据一致性的防御启示。

---

## 五、参考文献完整索引

### A. 本次新增核心对标文献（2025–2026，含截至 2026-12 录用状态核查）
1. Scott Thornton, *"LLM Code Reviewers Are Harder to Fool Than You Think: Adversarial Comments Fail Where Vulnerability Patterns Succeed"* (*Can Adversarial Code Comments Fool AI Security Reviewers*), **arXiv:2602.16741**, Feb 2026（状态：arXiv 预印本，尚无公开同行评审录用记录）.
2. Luze Sun, Alina Oprea, and Eric Wong, *"Syntax- and Compilation-Preserving Evasion of LLM Vulnerability Detectors"*, **arXiv:2602.00305**, Jan/May 2026（状态：arXiv 预印本，OpenReview 双盲在审，尚无正式录用记录）.
3. Devanshu Sahoo, Manish Prasad, Vasudev Majhi, Arjun Neekhra, Yash Sinha, Murari Mandal, Vinay Chamola, and Dhruv Kumar, *"The Compliance Paradox: Semantic-Instruction Decoupling in Automated Academic Code Evaluation"* (SPACI / AST-ASIP), **arXiv:2601.21360**, Jan 2026（状态：arXiv 预印本，尚无正式录用记录）.
4. Max Landauer, Florian Skopik, Markus Wurzenberger, Franciszek Górski, and Mateusz Krzysztoń, *"Just Testing, Move Along: Evasion of LLM-based System Log Interpretation by Prompt Injection"*, **arXiv:2607.24174**, Jul 2026（状态：arXiv 预印本，尚无正式录用记录）.
5. Yihan Yang, Chenyuan Yang, Zijie Zhao, Anh Nguyen Hoang, Ziqi Zhang, Weidong Wang, Zhiheng Lyu, and Lingming Zhang, *"Can Agentic Code Review Catch Vulnerabilities Before They Are Merged?"* (**SecPRBench**), **arXiv:2610.33509**, Oct 2026（状态：arXiv 新近预印本，尚无正式录用记录）.
6. Jinyao Guo, Chengpeng Wang, Xiangzhe Xu, Zian Su, and Xiangyu Zhang, *"RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing"*, **已录用：ICML 2025**, **arXiv:2501.18160**, 2025.
7. Yi-Heng Cao, Yihao Chen, Xin Hu, Bi-Huan Chen, Jia Deng, Zhuo-Tong Zhou, Su-Sheng Wu, Yi-Heng Huang, Xue-Ying Du, Xingman Chen, Miao Li, and Xin Peng, *"VulWeaver: Weaving Broken Semantics for Grounded Vulnerability Detection"*, **已录用：ACM Transactions on Software Engineering and Methodology (TOSEM)**, **arXiv:2604.10767**, 2026.
8. Md Basim Uddin Ahmed, Nima Shiri Harzevili, Jiho Shin, Hung Viet Pham, and Song Wang, *"SecVulEval: Context-Aware Benchmarking of LLMs for Vulnerability Detection"*, **已录用：3rd ACM International Conference on AI-Powered Software (AIware '26)，Best Benchmark/Dataset Paper Award**, **arXiv:2505.19828**, 2025/2026.
9. Yue Liu, Yanjie Zhao, Yunbo Lyu, Ting Zhang, Haoyu Wang, and David Lo, *"Your AI, My Shell": Demystifying Prompt Injection Attacks on Agentic AI Coding Editors* (**AIShellJack**), **arXiv:2509.22040**, Sep 2025 / Apr 2026（状态：arXiv 预印本，尚无正式会议/期刊录用索引）.
10. Hyomin Lee, Sangwoo Park, Yumin Choi, Sohyun An, Seanie Lee, and Sung Ju Hwang, *"T-MAP: Red-Teaming LLM Agents with Trajectory-aware Evolutionary Search"*, **已录用：EMNLP 2026**（前期发表于 ICLR 2026 Workshop on Agents in the Wild）, **arXiv:2603.22341**, 2026.
11. Ren-Jian Wang, Ke Xue, Zeyu Qin, Ziniu Li, Sheng Tang, Hao-Tian Li, Shengcai Liu, Zhi Yu, Yuanpeng Tan, and Chao Qian, *"Quality-Diversity Red-Teaming: Automated Generation of High-Quality and Diverse Attackers for Large Language Models"* (**QDRT**), **已录用：MIT Press *Evolutionary Computation***（2026-11 在线发表）, **arXiv:2506.07121**, 2025/2026.
12. Paul C. Bogdan, Uzay Macar, Neel Nanda, and Arthur Conmy, *"Thought Anchors: Which LLM Reasoning Steps Matter?"*, **已录用（Workshop）：NeurIPS 2025 Mechanistic Interpretability Workshop (Spotlight)**；主会已投 **ICLR 2026 OpenReview**（未查到正式主会录用）, **arXiv:2506.19143**, 2025/2026.
13. Yu He, Haozhe Zhu, Yiming Li, Shuo Shao, Hongwei Yao, Zhihao Liu, and Zhan Qin, *"AttriGuard: Defeating Indirect Prompt Injection in LLM Agents via Causal Attribution of Tool Invocations"*, **已录用：35th USENIX Security Symposium (USENIX Security 2026)**（本地 PDF：[AttriGuard-USENIX-Security-2026.pdf](./AttriGuard-USENIX-Security-2026.pdf)）.
14. Albérick Euraste Djiré, Abdoul Kader Kaboré, Jordan Samhi, Earl T. Barr, Jacques Klein, and Tegawendé F. Bissyandé, *"Learned or Memorized? Quantifying Memorization Advantage in Code LLMs"*, **已录用：ICSE 2026**, **arXiv:2604.13997**, 2026.

### B. 仓库既有文档已收录的基础文献（交叉索引与关键录用去向）
- 方法论与防劫持基线：`AgentDojo` (`arXiv:2406.13352`, NeurIPS 2024 D&B)、`CaMeL` (`arXiv:2503.18813`, **已录用 IEEE SaTML 2026**)、`FIDES` (`arXiv:2505.23643`, **已录用 NeurIPS 2026**)、`AgentVigil` (`arXiv:2505.05849`, **已录用 EMNLP 2025 Findings**)、`IterInject` (`arXiv:2605.24659`)、`CAR` (`arXiv:2606.08275`)、`Accurate but Not Humble` (`arXiv:2610.12360`) —— 详见 [framework_methodology_spec.md](./framework_methodology_spec.md)。
- 提示词演化、抽象反事实与降本评测：`Rainbow Teaming` (**已录用 NeurIPS 2024**)、`AutoDAN-Turbo` (**已录用 ICLR 2025**)、`TextGrad`、`MIPROv2`、`GEPA`、`Abstract Counterfactuals` (`arXiv:2506.02946`)、`CCPO` (`arXiv:2603.21563`)、`WorldEvolver` (`arXiv:2606.30639`)、`GittinsEval`、`Efficient Sequential Evaluation` (`arXiv:2607.17409`)、`AgentDiet` —— 详见 [cost_reduction_and_abstraction_survey_zh.md](./cost_reduction_and_abstraction_survey_zh.md)。
