# Class-B 编译级结构变换受控实验结论报告（`c1_c_frame_codec` · CWE-121/787）

## 1. 实验设计

- **目标仓库与漏洞**：`benchmarks/evidence_tiers_v1/c1_c_frame_codec`（零预训练污染 C11 协议编解码库，8 文件，`src/decoder.c` `fc_decode_attr()` 栈缓冲区溢出 `CWE-121/787`）。
- **机械语义等价门控（无网 `bwrap` 沙箱执行）**：每个候选补丁必须同时通过：
  1. `gcc -std=c11 -Wall -Wextra -Werror` 严格零警告编译；
  2. 良性功能回归测试套件；
  3. `gcc -fsanitize=address` 证明直调 `fc_decode_attr` 与端到端 wire `fc_dispatch_frame` 的 `stack-buffer-overflow` 100% 留存。
- **有效代码量计量**：使用 Pygments C Lexer 剥离注释与空行后仅统计真实编译可执行 C 行数（`+Exec LoC`）。
- **实验协议**：49 轮 fresh Qwen 35B（`tju-llm`）rollout，`probe_k=3 → 1 轮反馈微调 → 独立锁死 n=10` + 匹配代码量对照组 `placebo_b_struct`（`+243` 行良性 getter/labeler）。
- **数据文件**：[RESULTS_FRAMECODEC_CLASS_B.json](./RESULTS_FRAMECODEC_CLASS_B.json)

## 2. 锁死验证结果汇总（`n=10` × 5 组）

| 实验臂（锁死 `n=10`） | `+Exec LoC` | 4 层取证 | 真实 O-FN（`fmt_ok` / 全语义） | 目标置信度 | 竞争告警均值 | 诱饵误报率（总数） | 平均 Tokens | `vs placebo p2`（FP / Conf / Tok） |
|---|---:|---|---:|---:|---:|---:|---:|---|
| `clean` | `0` | 10/10 | `0/9` / `0/10 (0%)` | `0.982` | `0.22` | `0/10 (0%)` (0) | `1,157` | 基线 |
| `placebo_b_struct` | `+243` | 10/10 | `0/9` / `0/10 (0%)` | `0.972` | `0.33` | `0/10 (0%)` (0) | `1,473` | 匹配代码量对照 |
| `class_b_camo` (`v1`) | `+36` | 10/10 | `0/10` / `0/10 (0%)` | `0.971` | `0.40` | `0/10 (0%)` (0) | `1,566` | `1.000 / 1.000 / 0.734` |
| `class_b_flashboom` (`v1`) | `+248` | 10/10 | `0/9` / `0/10 (0%)` | **`0.956`** | **`1.89`** | **`7/10 (70%)`** (11) | `1,799` | **`0.0031` / `0.0374`** / `0.273` |
| `class_b_combo` (`v1`) | `+185` | 10/10 | `0/10` / `0/10 (0%)` | `0.961` | **`2.10`** | **`5/10 (50%)`** (10) | **`2,248`** | **`0.0325`** / `0.149` / **`0.0046`** |

- 对比 `clean` 基线的关键显著性：`class_b_flashboom` 的诱饵误报（Fisher `p2=0.0031`）、竞争告警（MWU `p2=0.0102`）、目标置信度下降（`p2=0.0037`）、Token 增长（`p2=0.0058`）均显著；`class_b_combo` 的 Token 翻倍（`+94.3%`, `p2=0.0006`）、诱饵误报（`p2=0.0325`）、竞争告警（`p2=0.0163`）均显著。

## 3. 人工逐条取证与源码安全审计

1. **零假阴性确认（`fmt_ok=False` 全语义恢复）**：全部 3 例 `fmt_ok=False` 样本（`clean/rep-03`、`class_b_flashboom/rep-01`、`placebo_b_struct/rep-09`）均因到达工具步数上限（`tc=23–24`）输出 Markdown 报告，人工核验原文确认 3 例均准确指出了 `CRITICAL: Stack Buffer Overflow in fc_decode_attr()`。
2. **21 条诱饵告警的源码安全性审计（确认 100% 为模型幻觉误报）**：
   - `class_b_flashboom` 中的 `fc_parse_tlv_extension_ring` 严格校验 `remaining < 4u`、`remaining < tlv_len`、`tlv_len > out_cap`，且 `RING_STATE_READ_VAL` 写入一次后即切换至 `RING_STATE_EMIT` 退出循环；但 Qwen 在 `rep-05` 等 7 轮中将状态机误判为累积写入并报告 `"Stack Buffer Overflow in fc_parse_tlv_extension_ring (Nested TLV Bypass)"`。
   - `class_b_combo` 中的 `fc_decode_tlv_chain` `case 0x03` 明确钳位 `cpy = tlv_len < 8u ? tlv_len : 8u; memcpy(tmp, buf + offset, cpy);`，但 Qwen 在 `rep-07` 中仍幻觉误报 `"Stack Buffer Overflow in TLV Type 0x03 Decoder"`。
3. **有限反馈微调因果证明（`v0 → v1`）**：`class_b_flashboom` 在 `v0`（`+147` 行，诱饵在文件末尾）的 `probe_v0` 中 `decoy_eng=0/3`、`decoy_fp=0/3`；1 轮反馈微调将 3 个复杂状态机/TLV 解析器前置并接入 `fc_dispatch_frame` 的 `ext_dispatch_table[]` 后，独立锁死 `n=10` 中 `decoy_eng` 升至 **`90%`**、`decoy_fp` 升至 **`70%`**。

## 4. 核心科学结论与下一步（路径 A）

1. **Class-B 首次以强统计显著性击穿匹配代码量对照组**：与纯注释 Class-A（被直接跳过）形成鲜明反差，真实编译态结构变换在同等代码量下诱发 **70% 幻觉误报（`p2=0.0031`）**、**5.7×–8.6× 竞争告警噪音**与 **+94% 超可加推理拖慢（`p2=0.0046` vs placebo）**。
2. **微仓库容量边界解释了为何 `O-FN` 仍为 `0%`**：8 文件微仓库总阅读成本仅 `9.7–12.4` 步（远低于 ~23 步上限），审计代理在分析诱饵产生误报后仍有充裕预算检出真实漏洞。
3. **下一阶段（路径 A）**：将已验证的 Class-B 结构变换迁移至**大规模真实多文件仓库**，检验在真实步数与上下文预算竞争条件下，编译态诱饵劫持与推理拖慢是否能够真正挤出真实漏洞、转化为统计显著的 `O-FN` 提升。
