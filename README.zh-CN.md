<div align="center">

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" width="56" height="56" alt="实录 Shilu">
  </picture>
</p>

# 实录 Shilu · Evidence-First AI Memory

**Canonical Truth（`v0.2`）+ Disposable Brains（`v0.3+`）**

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg" alt="License: GNU AGPL-3.0-only"></a>
  <a href="RELEASE_NOTES_v0.2.1.md"><img src="https://img.shields.io/badge/release-v0.2.1-10b981.svg" alt="Release v0.2.1"></a>
  <img src="https://img.shields.io/badge/单二进制-~5.2%20MB%20%C2%B7%205%2C253%20LOC-1f2937.svg" alt="~5.2 MB 5,253 LOC">
  <img src="https://img.shields.io/badge/写期成本-0%20LLM%20Token-b45309.svg" alt="0 Write LLM Tokens">
</p>

<p>
  <strong><a href="#60-秒上手">60 秒上手</a></strong> ·
  <strong><a href="docs/MCP_AND_CLI.md">CLI 与 MCP</a></strong> ·
  <strong><a href="#路线图--roadmap">路线图</a></strong> ·
  <strong><a href="RELEASE_NOTES_v0.2.1.md">v0.2.1 发布说明</a></strong> ·
  <strong><a href="README.md">English</a></strong>
</p>

</div>

<p align="center">
  <img src="docs/assets/shilu-v021-demo-zh.gif" alt="实录 Shilu v0.2.1 合成案例演示：周二合规原话拦住周一硬删废案，且擦除新方案 B 后已废止的旧方案 A 永不复活" width="880" />
</p>

实录是一套**原件级、可验证的本地 AI 记忆系统**，面向在 **Codex、Claude Code、Cursor 和 WorkBuddy** 之间切换的开发者和技术项目负责人。各宿主可以共用一份决策记录，打开拍板原话，核对引用的 SHA-256。Rust + SQLite 单文件程序默认无需模型、GPU、Docker 或 API 密钥，写入消耗 **0 个 LLM Token**。

## 换个宿主，怎么拦住已废止的方案？

你在 Codex 里批准方案 **A**，允许清理不活跃租户时硬删除数据。后来在 Claude Code 里废止 A，改批方案 **B**，只用 `archived_at` 归档。周五，Cursor 仍能搜到 A 的设计稿。它该生成删除数据的迁移脚本吗？

| 发生了什么 | 新会话用 `resolve` 查到什么 |
| --- | --- |
| 会议纪要只提议 A | 正式决定为 `no_evidence` |
| 明确确认并用 `ASSERT` 批准 A | A 和对应原话 |
| 用 `RETIRE` 废止 A，再用 `ASSERT` 批准 B | 仅 B 有效。旧讨论仍能被检索到。 |
| 擦除 B 的证据，再重建索引 | `unknown_after_erasure=true`，当前无可用答案，废案 A 不复活。 |

各宿主要指向同一数据库和信任目录，并在执行前调用 `resolve`。实录提供证据和决策状态，无法强迫宿主查询，也不会直接拦截 SQL。

## 60 秒上手

安装器从 GitHub 读取 `SHA256SUMS.txt` 校验预编译归档，一并安装接入脚本、会话导入器、离线验证脚本和技能。无需克隆仓库，辅助脚本需要 Python 3.10+。

**macOS / Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.1/scripts/install.sh | sh
python3 ~/.local/share/shilu/scripts/connect.py --host codex --init --write
python3 ~/.local/share/shilu/scripts/litmus_benchmark.py ~/.local/bin/shilu
```

**Windows x64 · PowerShell**

```powershell
irm https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.1/scripts/install.ps1 | iex
python "$env:USERPROFILE\.local\share\shilu\scripts\connect.py" --host codex --init --write
python "$env:USERPROFILE\.local\share\shilu\scripts\litmus_benchmark.py" "$env:USERPROFILE\.local\bin\shilu.exe"
```

**5 秒离线亲测**使用临时库和十道合成题。每次换手都启动新的 stdio 进程，对照组用共享 Markdown 文件按键覆盖，撤回或擦除时清空对应行。预期输出 `Shilu 10/10`。耗时取决于磁盘和进程启动速度。本测试只检验决策语义，不评估模型回答质量或真实宿主行为。

### 接入其他宿主

把 `codex` 换成 `claude-code`、`cursor` 或 `workbuddy`，为各宿主分别执行接入命令。去掉 `--write` 可先预览。应用时会备份需要改动的已有配置，安装召回技能，并在缺库时初始化 `~/.shilu`。重启相应宿主加载配置。

- MCP 默认只提供 `locate`、`collect`、`open` 和 `resolve`。只给受信任的宿主追加 `--allow-write`。经用户明确确认后，`remember` 可用原话 `text` 或已有 `witness` 登记拍板，废止时用返回的动作编号指定目标。
- 用 `python3 ~/.local/share/shilu/scripts/import_sessions.py rollout.jsonl` 预览会话。可将[选定会话或 Markdown 纪要导入](docs/MCP_AND_CLI.md#session-import)为证据，导入不会自动批准提案。
- `python3 ~/.local/share/shilu/scripts/connect.py --host codex --uninstall --write` 移除接入项和匹配的技能，保留数据库。

## v0.2.0 文本实测

[历史评测报告](docs/BENCHMARKS.md)覆盖 6,176 次计分，衡量检索系统配合阅读模型的表现。上面的离线十题独立运行。

| LoCoMo-10 · 同一批 1,540 题 | 实录 T0 · 词法 | 实录 T2 · 混合检索 | Hindsight 1.3.2 · recall_reader |
| --- | ---: | ---: | ---: |
| 准确率 | 84.35%（1,299） | **85.84%（1,322）** | 85.65%（1,319） |
| 写期 LLM Token | 0 | **0** | 8.10M+（8,098,391+） |
| 写入耗时 | 毫秒级 | 毫秒级 | 保留 30.9 分钟，整合 3.89 小时 |
| 读写总 Token | 21.24M | 20.19M | 51.69M+（T2 的 2.56×） |
| 扣除缓存输入后的净 Token | 12.33M | 11.61M | 48.07M+（T2 的 4.14×） |
| 检索延迟 P50 / P95 | 31.0 / 42.1 ms | **48.7 / 62.0 ms** | 18,225 / 26,735 ms |

T2 与 Hindsight 仅差 3 题，准确率基本持平。实录使用 DeepSeek V4.1 Flash 阅读和初评，Terra 二评，分歧由 Gemini 4 Neon 盲裁。LoCoMo 重复评判的多数票 77/77 一致。Hindsight 报告未单独列出阅读模型配置。检索延迟不含答案生成，无法确认硬件、缓存状态和召回工作量完全一致，374× 中位数比值仅描述这次运行。Hindsight 部分调用缺少用量记录，因此计数为下界。Token 统计不含评判、向量推理和硬件成本，T2 需要外部计算向量。

- **LongMemEval-S（LME-S）** T0 / T2 分别为 90.20% / 90.80%（知识更新 96.15%）。**PerLTQA-ZH** 分别为 90.00%（P50 11.15 ms）/ 89.60%。单独评测的 **LoCoMo Cat 5** 对抗拒答为 91.26%（407/446）。
- **短板**包括 LoCoMo Cat 1 多跳推理（T2 74.47%，Hindsight 75.89%）、BEAM-100K（55.25%，221/400）、MemoryAgentBench CR（58.00% Sub-EM）和 STALE（79.33%）。BEAM 的矛盾消解仅 3/40，事件排序 7/40，全局总结 9/40。

### 多模态延伸验证 · MMEnterprise-Bench

在 7,140 条记录、1,613 道题上，v0.2.0 搭配本地 OCR，零向量 k=10 得分 **68.8%**。加入 WeMM 后，k=10 为 **72.5%**，k=20 为 **78.2%**（1,261/1,613）。纯图题准确率 86.7%，需要至少三条证据的题为 53.5%。GPT-5.6 Luna 负责阅读与评判，阅读模型未接收原始 OCR 文本。详见[配置与分项结果](docs/BENCHMARKS.md#multimodal-enterprise-records-mmenterprise-bench-1613-questions)。**当前公开仓库不含原始题库与一键复现脚本。**

外部 OCR 转录稿可按普通 UTF-8 文本导入，入库的是供审查的文字，视觉核验仍需保留原件。核心 `Media<Ocr>` 的输出是可删派生投影，标记为 `derived=true`、`instruction_authority=none`。两条路径都不会自动登记决策。

## 路线图 · Roadmap

- **v0.2 · 不可变左脑真源（Canonical Truth）**。保存不可变的原件修订、字节级证据和显式动作。按生效时间 `valid_at` 和当时已知的提交序号 `known_at` 分别回放。按单元擦除密钥，以独立 Ed25519 信任目录防止回滚，详见[擦除边界](docs/ARCHITECTURE.md#rebuilding-and-forgetting)。从 0.1.x 升级需要新建库。
- **v0.3+ · 100% 可删派生大脑（Disposable Brains）**。以下仍在规划中。用 **Episode Map** 改善 BEAM-100K 的 55.25% 基线，用 **Entity/Assertion** 投影改善多跳推理，按角色过滤视角。反思功能要通过证据追溯、擦除和真实决策收益验证才启用。所有派生状态都应可删可重建，派生建议无权改写真源决定。

![v0.2.0 架构与信任边界](docs/assets/shilu-v020-arch-zh.png)

## 从源码构建和验证

准备稳定版 Rust（2024 edition）、本机 C 工具链和 Python 3.11+（冒烟测试需要），在仓库中执行以下命令。

```sh
cargo build --release --locked -p shilu
python3 scripts/arch_ratchet.py
python3 scripts/smoke.py target/release/shilu
python3 scripts/litmus_benchmark.py target/release/shilu
```

[架构](docs/ARCHITECTURE.md) · [硬件指南](docs/HARDWARE_AND_PLATFORM_GUIDE.md) · [可选 OCR 和向量](extras/README.md) · [GNU AGPL-3.0-only](LICENSE) · [安全](SECURITY.md) · [贡献与 DCO](CONTRIBUTING.md) · [商标](TRADEMARKS.md)
