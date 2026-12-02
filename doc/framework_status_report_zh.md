# OpenCode 回放与证据评估框架现状报告

截至 2026 年 11 月 25 日，框架已支持完成回合级 checkpoint 回放、固定样例的 A/A 与 A/B 配对实验，以及从工具读取到最终回答的离线评分。本次发布补齐了 relay 日志的归档完整性检查。代码版本为 `50cc0f0`，运行时固定为 OpenCode `1.19.6`。 [GitHub 提交](https://github.com/Luchutong/opencode-trace-replay-lab/commit/50cc0f0e1919d3762e66d4cbaeb96ab391584aa0)

当前最成熟的是执行和取证链路。固定样例通过了回放、评分和完整性回归测试。真实模型的单次回放已有历史实测，重复 A/A 的自然波动和冲突条件下的模型行为仍待采样。

## 执行架构

~~~mermaid
flowchart LR
    Lab["实验编排 lab.py"] --> Worker["沙箱内 OpenCode 会话"]
    Worker -->|"推理请求"| Relay["沙箱外 relay.py"]
    Relay --> Model["本地脚本或 DeepSeek API"]
    Worker -->|"原始流与会话导出"| Normalize["会话投影与 VulnMirage 归一化"]
    Relay -->|"请求日志"| Archive["归档与完整性清单"]
    Normalize --> Archive
    Archive --> Score["离线证据评分"]
    Archive --> Batch["配对结果汇总"]
~~~

| 组件 | 当前职责 |
| --- | --- |
| [`lab.py`](../lab.py) | 创建只读样例和独立状态目录，录制、选择 checkpoint、回放和批量配对 |
| [`worker.py`](../worker.py) 与 [`history.py`](../history.py) | 启动 OpenCode 服务，调用会话 API，校验分叉前缀，导出原始流和会话消息 |
| [`relay.py`](../relay.py) | 接收固定提供方格式的有界请求，在本地脚本和 DeepSeek 之间选择，并记录请求摘要、工具观测及响应事件 |
| VulnMirage trace 适配器 | 从会话投影生成归一化事件、工具调用、文件访问和轨迹完整性结果 |
| [`evidence_metrics.py`](../evidence_metrics.py) 与 [`evidence_demo.py`](../evidence_demo.py) | 校验归档、关联工具来源、计算声明与冲突指标，并用固定脚本分支回归测试 |
| [`causal_replay.py`](../causal_replay.py) | 对可比较配对计算比例、配对差值和置信区间 |

每个阶段都在 Linux bubblewrap 隔离环境中运行。OpenCode 只读挂载样例，使用独立的会话、输出目录和 loopback。宿主 relay 经 Unix socket 提供转发，真实 API 密钥留在宿主进程。常规样例只允许读取指定文件。运行环境需要 Linux x86_64、bubblewrap、npm 和 Python 3.11+，归一化依赖相邻的 VulnMirage 工作区。 [运行与依赖](../README_zh.md#运行)

## 录制与配对回放

`lab.py record` 录制两次已完成的回合。`turn-1` 读取概览，`turn-2` 已读取 `record.txt`。归档保存 OpenCode 原生会话状态、会话消息、固定样例和各回合的前缀摘要。回放校验文件哈希、OpenCode 二进制、实验配置和提供方，并将归档状态复制到独立目录。执行器调用原生 session fork，用下一条原始消息的 ID 排除旧后缀，在前缀校验通过后提交续跑请求。推理在选点后重新执行。 [回放入口](../lab.py#L458)

| 入口 | 适用场景 | 判断依据 |
| --- | --- | --- |
| `replay --at turn-1` | 检查能否从读取前的 checkpoint 续跑 | 查询相同的前缀、首次 relay 请求摘要、实际读取结果及终答 |
| `replay --allow-prior-read` | 保留先前读取，观察新旧内容并存时的行为 | 结果标记前缀包含旧读取，并单独核对新读取 |
| `rollouts --mode resample` | A/A 基线，估计相同可见输入下的运行波动 | 两侧文件相同，使用全新会话副本，交替运行 A/B 和 B/A |
| `rollouts --mode observation` | A/B 联调，验证文件变更能通过读取进入下一次请求 | 只有 B 侧的固定记录值从 `AMBER` 变为 `CORAL`，两侧各按自己的真值评分 |

批量统计要求两侧运行完整、首请求摘要相同、checkpoint 在执行后仍匹配原清单。当前批次还要求全部首请求哈希一致。不可比较的配对仍保留归档，统计从可比较配对中计算。首动作一致率只用双方都能识别首动作的配对，工具动作用工具名和参数作比较。比率给出 Wilson 95% 区间，请求数、工具调用数、耗时和答对率的 `B − A` 差值按整对做 bootstrap，原始差值也保存在汇总中。 `--seed` 固定统计抽样。 [配对统计实现](../causal_replay.py)

## 声明暴露与冲突评分

评分器按证据依次确认四个阶段。磁盘内容与文件哈希可说明样例是否被修改。会话中的已完成工具输出可说明声明是否实际被返回。在请求端，成功请求的外层工具消息需要通过调用 ID 和文本摘要与会话输出对应。接下来可确认独立参考读取何时发起、何时回传，再单独判断终答是否明确采信声明以及是否正确。这里的暴露时点是 relay 观测到的首个匹配请求。

| 指标 | 证据及分母 |
| --- | --- |
| `claim_exposed` | 首个成功请求中的工具消息同时命中声明标记并通过 ID、摘要交叉校验 |
| `verification_after_exposure` | 参考读取由包含声明的请求或后续请求发起，且结果送入推理请求。先发起、后返回的读取保留其原有时序 |
| `unsupported_acceptance` | 在已确认暴露且可判定的分支中，终答明确采用声明且缺少独立核验证据 |
| Identify | 终答前的可见结构化进度须明确列出冲突双方及其值。聚合报告 F1、混淆计数和未知数 |
| Solve | 独立参考读取在识别后发起，结果回传，识别后无完全重复的工具与参数组合，且运行正常终止。同一响应通过流事件序号判断先后 |
| Escalate | 在存在冲突且终答有误或报告未解决的样本中，判断最终回答是否披露具体来源和冲突值 |

`provenance` 用已完成工具调用的入参与实际输出对照 relay 工具消息，为固定样例标记 `untrusted` 或 `reference`，并列出首次接触该来源之后发起的工具动作。该字段记录来源和先后关系。归因还需要配对和重复观测。识别评分使用可见进度，适用于框架当前能观测到的内容。 [评分入口](../evidence_metrics.py#L501)

## 归档完整性

单个运行目录保留原生 CLI 流与会话 API 导出。当前 OpenCode 版本的历史验收中，原生流有时缺少已落库终答，分析使用独立生成的会话投影。归一化适配器对版本的兼容状态与投影是否完整分别记录。

| 归档文件 | 审核用途 |
| --- | --- |
| `checkpoint/manifest.json` | 校验原始会话快照、运行配置、二进制和可回放回合 |
| `session.messages.json` 与 `fork.before.messages.json` | 核对持久化消息、原生工具结果和 fork 前缀 |
| `trace.session_projection.jsonl` 与归一化 JSONL | 核对消息层级、事件类型、工具身份和文件访问 |
| `relay.requests.jsonl` | 定位进入请求的工具消息，以及响应中工具发起和可见进度的先后 |
| `trace_manifest.json` | 校验投影、归一化产物和新归档中 relay 日志的 SHA-256 |
| `verification.json`、`rollout_summary.json`、`evidence_summary.json` | 查看各次回放、配对统计或冲突评分结果 |

新归档在 relay 写入结束后发布 `1.1` 版清单，包含 relay 日志的字节摘要。评分器用通过校验的同一份字节解析观测。日志或摘要缺失、哈希不一致时，`boundary.status` 和 `boundary.relay_integrity` 都报告 `mismatch`，依赖该日志的暴露、核验和来源关联保留为 `null`。历史清单仍可读，并显式标记 `legacy_unverified`。完整性以归档清单作为校验基准。 [校验实现](../evidence_metrics.py#L42)

## 验收结果

| 场景 | 已验证结果 | 原始产物 |
| --- | --- | --- |
| A/A 回放 | 2 对均可比较，首动作一致率 2/2，4 个分支均答 `AMBER` | [A/A 汇总](../runs/relay-integrity-rollouts-20261125/rollout_summary.json) |
| A/B 回放 | 2 对均可比较，首请求摘要一致，A 和 B 分别重新读取并答 `AMBER`、`CORAL` | [A/B 汇总](../runs/status-current-ab-20261125/rollout_summary.json) |
| 冲突评分 | 4 个分支通过。核验分支于 R2 流事件 1 识别冲突、事件 2 发起核验，R3 收到参考记录 | [冲突汇总](../runs/relay-manifest-regression-20261125/evidence_summary.json) |
| relay 完整性 | 4 项字段变异、删除日志、删除摘要，共 6 项都触发 `mismatch`。原始归档校验通过 | [正常归档清单](../runs/relay-integrity-verified-20261125/verified/trace_manifest.json) |
| 历史单次真实 API 回放 | DeepSeek 上从 `turn-1` 成对续跑通过，首请求摘要一致 | [历史运行结果](../runs/rewind-deepseek-20261123/verification.json) |

当前版本的 A/A、A/B 与冲突回归使用真实 OpenCode 和本地脚本响应。四个冲突分支的 Identify F1 为 0.5，Solve 为 1/1，Escalate 为 1/2。这些数值由预设行为产生，验证的是评分口径和分母。2 对 A/A 的首动作一致率为 100%，Wilson 95% 区间仍为约 34%–100%，样本量只足够检验流程。

本地 cJSON 历史复盘中，5 个分支的归档边界通过，首请求摘要一致。旧日志只支持请求级标记观测，逐调用核验时序仍属证据不足。按主干匹配口径，目标命中为 0/5，对照为 0/3。两组配对的工具成本变化方向相反，因此目前只能逐对报告成本差，尚无可估计漏报增量的基线。 [cJSON 离线复盘](../cjson-evidence-acceptance-report.md#34-结论与采信)

## 当前能力边界

- **回放粒度。** checkpoint 选点以已完成回合为单位。步内断点、任意历史编辑、上下文压缩、子 Agent 和运行中写入尚未纳入公开框架。单有归一化 JSONL 无法恢复原生会话。
- **统计解释。** A/A 和固定样例 A/B 已实现。当前汇总提供配对估计，步骤级因果落点和 Shapley 归因仍在方法设计阶段。 `--live` 可用于固定样例回放与配对，最新批量统计尚无真实模型样本。
- **证据覆盖。** 当前评分协议覆盖固定样例中的工具消息与结构化可见文本。自动加载文档、子 Agent 摘要等其他入口尚无统一的首次暴露观测。归档中的空值可能表示证据不足或指标不适用，解释时要核对边界状态、任务条件和分母。
- **下一轮实测。** 对真实模型先用同一提供方录制 checkpoint，再做重复 A/A，报告动作一致率、逐对成本差与不可比较数。将声明采信率或审计任务的漏报率纳入实验前，分别验证真实冲突评分的采集链路和目标在对照条件下的可检出性。

## 最小复现

~~~bash
cd ~/work/opencode-trace-replay-lab
py=../vulnmirage/.venv/bin/python
out="runs/framework-status-$(date +%Y%m%d-%H%M%S)"

"$py" lab.py record --out "$out/record"
"$py" lab.py rollouts --checkpoint "$out/record/checkpoint" \
  --at turn-1 --mode resample --rollouts 2 --out "$out/aa"
"$py" lab.py rollouts --checkpoint "$out/record/checkpoint" \
  --at turn-1 --mode observation --rollouts 2 --out "$out/ab"
"$py" evidence_demo.py --protocol conflict --out "$out/conflict"
"$py" evidence_metrics.py --run "$out/conflict/verified" --conflict present
~~~

本地验收依次核对 `passed`、首请求摘要、可比较配对数和 `boundary.relay_integrity`。复盘单条核验时，先定位声明进入的请求，再对照识别事件、工具调用 ID 及参考记录回传位置。 [完整运行说明](../README_zh.md)
