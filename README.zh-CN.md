<div align="center">
<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" width="60" height="60" alt="实录 Shilu">
  </picture>
</p>

# 实录 Shilu

**别再让 LLM 改写你的记忆——让它直读原件。**

5.9 MB Rust + SQLite 单文件本地 AI 记忆：**同一内核 + 仅 3 行通用提示词（0 按榜特调 · 0 向量库 · 0 写期 Token · 密码学真遗忘）**——全 8 榜 **6 项登顶**，同模型 **7:0** 横扫写时摘要记忆，全口径总成本便宜 **~2.2×–27×**、查询反快 **1.7×–6.6×**，站稳**准确率 × 总成本 × 总速度帕累托前沿**。

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg?style=flat-square" alt="License: GNU AGPL-3.0-only"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.3.3-10b981.svg?style=flat-square" alt="Release v0.3.3"></a>
  <img src="https://img.shields.io/badge/单二进制-5.9%20MB%20%C2%B7%2011%2C284%20LOC-1f2937.svg?style=flat-square" alt="5.9 MB · 11,284 LOC">
  <img src="https://img.shields.io/badge/写期成本-0%20LLM%20Token-b45309.svg?style=flat-square" alt="0 Write LLM Tokens">
  <img src="https://img.shields.io/badge/纯文本向量-0%20依赖-0284c7.svg?style=flat-square" alt="0 Text Vectors">
</p>
</div>

## 安装并运行离线演示

`v0.3.3` 预编译发布包已同时内嵌经 SHA-256 校验的 `shilu` 内核与 `shilu-cli`（需要 Python 3.11+）。演示只用临时库，不改宿主配置。

**macOS / Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.sh | sh && export PATH="$HOME/.local/bin:$PATH" && shilu-cli demo
```

**Windows x64 · PowerShell**

```powershell
irm https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.ps1 | iex
$env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
shilu-cli demo
```

演示会查回原件、批 A、改 B、删 B 并重建索引。核对输出中的 `B decrypted 0 bytes` 和 `unknown_after_erasure`。A 仍可作为历史查阅，不再生效。亦可体验 5 行薄封装 [Python SDK](packages/shilu-sdk-py/README.md) 与 [TypeScript SDK](packages/shilu-sdk-ts/README.md)、交互式原件工作台（`shilu-cli ui`）、前提失效校验回执（`shilu-cli receipt`）、中立五轴黑盒[照妖镜协议](docs/LITMUS_PROTOCOL.md)（`shilu-cli litmus`）、公开社区 [RFC](docs/rfcs/RFC-001-long-range-understanding.md) 与[许可常见问题](LICENSING_FAQ.md)。

<p>
  <strong><a href="#60-秒零编译上手">连接宿主</a></strong> ·
  <strong><a href="#可审计跑分">可审计跑分</a></strong> ·
  <strong><a href="#硬件与配置推荐">硬件与配置</a></strong> ·
  <strong><a href="#为什么零向量零摘要反而更准">核心机制</a></strong> ·
  <strong><a href="docs/SETUP.md">接入指南</a></strong> ·
  <strong><a href="README.md">English</a></strong>
</p>

<p align="center">
  <img src="docs/assets/shilu-v032-story-zh.svg" alt="实录 Shilu v0.3.2 5 秒看懂：周一批 A、周二废 A 改批 B、周四硬擦除 B、周五新会话拦住 DELETE FROM tenants 且废案 A 永不复活" width="900" />
</p>

市面上大多数 AI 记忆系统，都会在你写入时狂烧几千万 Token，让大模型把你的原话压缩成二手摘要或知识图谱——写库动辄几十小时、改写丢细节、一遇到方案变更就幻觉串味，而且删完一条记录，旧内容还会从派生缓存或旧备份里悄悄复活。

**实录（Shilu）反其道而行之：原件直存，查询直读。** 写入时 **0 LLM 调用**，把你的原话与文档一字不改地存在本地 SQLite（`12` 张严格表）里；需要回忆时，不喂二手摘要，而是由本地 Rust 内核毫秒级定位经过 SHA-256 校验的原件字节片段（及多模态原页），让模型**直接读原件**。同时用显式状态机记录每一次拍板与废止（`ASSERT` / `RETIRE`），遗忘时直接销毁单元密钥——**哪怕恢复昨天旧备份，已擦除内容解密出的正文也是 `0` 字节**。通过标准 stdio MCP，原生通吃 **Claude Code、Codex、Cursor、Windsurf、Hermes、DeepSeek Harness、OpenClaw、OpenCode、Cherry Studio、Cline** 等任意客户端。

---

## 为什么不是又一个摘要库或 `CLAUDE.md`？

| 对比维度 | 摘要/图谱记忆库 *(Mem0 / Hindsight / Graphiti)* | 纯原文/Markdown *(CLAUDE.md / 普通 RAG)* | **实录 Shilu** |
| --- | --- | --- | --- |
| **写入成本** | 烧数千万 LLM Token · 整合动辄几十小时 | 手工维护或持续重算向量 | **0 LLM Token · 毫秒级入库** |
| **总成本与速度** | 写库+读时全口径贵 `~2.2×–27×` · 查询 P95 仍要 28–58 秒 | 靠人工翻找或向量漂移 | **全口径写+读总账便宜 `~2.2×–27×` · 查询反快 `1.7×–6.6×`** |
| **模型换代复利** | 旧记忆锁死在旧模型的有损摘要里，升级要重烧 | 仅存原文无结构 | **同一原件库零重入库，换更强模型免费涨分** |
| **废案与真遗忘** | 软删或应用层清理，旧缓存/备份恢复易复活 | 到处手动 grep 删文件 | **显式 `ASSERT/RETIRE` + 毁钥硬擦除（`0` 字节）** |
| **本地门槛** | Docker + Postgres/Neo4j + 向量库 + GPU/API 费 | 向量库或手工整理 | **5.9 MB 单文件 · 0 向量库 · 109 万条 `108–142 ms`** |

---

## 可审计跑分

AI 记忆赛道满屏都是“自报 95%”——背后常见套路是单裁判放水、只晒准确率却藏掉几十小时写库和几千万 Token 账单。**实录用审计记忆的同一套铁律来审计自己的跑分：**

- **同一内核 · 仅 3 行通用提示词 · 三家族严格盲裁**：锁定单一版本 **`shilu-v7@e702c12`** 共执行 **`5,406`** 次公开评测；全 8 榜共用同一个 5.9 MB Rust 内核与仅 3 行通用提示词（`STANDARD` + `SIEVE` + `REDUCE`，**0 条按榜特调分支**）；`J1 + J2` 凡分歧全交独立第三家族盲态 `J3`（`227/227` 闭环），主表严格保留原始得分不调分（28 条上游数据集原件硬错标仅单独披露）。
- **四组反直觉帕累托实测结果**：
  1. **零特调打出 `6 / 8` 榜登顶 + 正面 `7:0` 横扫**：全 8 榜拿下 **4 榜世界/赛道绝对第一**（`HaluMem 95.0%` 世界第一、`PerLTQA-ZH 91.0%` 中文第一、`PersonaMem-v2 72.0%` 开源第一、`MMLongBench-Doc 74.0%` 记忆系统第一）+ **2 榜开源可复现 SOTA**（`LongMemEval-S 95.2%`、`LoCoMo-10 89.94%`）；同模型 `gpt-6.2-sol (medium)` 1:1 对打 **Hindsight 1.4.0** 全 7 完赛榜 **`7:0`**（宏均 **`76.99%` vs `61.46%`**，`+15.54 pp`），第 8 榜 `LongMemEval-S`（500 题）对方单题写库 **58.4 分钟 / 441 万 Token**（外推 500 题 ≈ `22.04 亿` Token / `20.3 天`）直接撞墙，Shilu 写库 `0` Token 拿到 **`92.80%`**（换 `Astra` **`95.20%`**）。
  2. **总速度帕累托压制：写库 0 秒，查询反快 `1.7× – 6.6×`**：全部 7 个完赛榜，Shilu 写库 0 等待且查询 P95（`8.8s–25.9s`）比写时预计算的 Hindsight（`28.5s–58.3s` + `29.99h` 写库）全面更快。
  3. **全口径写 + 读总成本便宜 `~2.2× – 27×+`**：前 5 个完整榜（1,880 题），Hindsight 写库 `8,855 万`（`27.35h`）+ 读与评 `7,817 万` = **`1.67 亿` Token**（扣除约 `700 万` J1 裁判仍约 **`1.60 亿`**），而 Shilu 写库 `0` + 读时总计仅 **`7,140 万` Token**（全口径直接便宜 **`~2.2×`**）；第 8 榜 `LongMemEval-S`（500 题）Shilu 全跑完 **`8,136 万` Token** vs 对方仅写库外推 **`22.04 亿` Token**，便宜 **`27×` 以上（省 `96%+`）**。
  4. **同一原件库换模型免费涨分**：零重入库、零重跑预处理，只把 Reader 从 `Sol` 换成 `Astra`，全 8 榜题量加权立刻免费从 **`86.25% → 89.21%`**（`LongMemEval-S 95.20%`、`HaluMem 95.00%`、`MemoryAgentBench 90.00%`、`LoCoMo-10 89.94%`）。

<p align="center">
  <img src="docs/assets/shilu-v032-benchmarks-zh.svg" alt="实录 Shilu v0.3.2 8 榜行业坐标（6/8 登顶）、同一内核仅 3 行提示词、7:0 对打 Hindsight 1.4.0、全口径总成本便宜 ~2.2x-27x 与查询快 1.7x-6.6x 帕累托战报图" width="960" />
</p>

### 同模型 1:1 全 8 榜实测：`Shilu v0.3.2` vs `Hindsight 1.4.0`（均用 `gpt-6.2-sol medium`）

| 公开基准 | 范围 / 题数 | Hindsight `1.4.0` *(查询 P95)* | **`Shilu v0.3.2`** *(查询 P95)* | 准确率差值 & 速度对比 |
| --- | ---: | ---: | ---: | --- |
| **`LoCoMo-10`** | 全量 1,540 *(纯文本)* | 84.09% *(58.3s)* | **87.73%** *(8.8s)* | **+3.64 pp** · 快 **6.6×** |
| **`PerLTQA-ZH`** | 全量 100 *(中文)* | 59.00% *(36.3s)* | **91.00%** *(14.4s)* | **+32.00 pp** · 快 **2.5×** |
| **`HaluMem-Medium`** | 全量 90 *(严 `as_of`)* | 81.11% *(35.0s)* | **92.22%** *(20.0s)* | **+11.11 pp** · 快 **1.7×** *(串味 `1/90`)* |
| **`PersonaMem-v2`** | 全量 100 *(未开扩展画像)* | 44.00% *(50.3s)* | **48.00%** *(25.9s)* | **+4.00 pp** · 快 **1.9×** |
| **`MMLongBench-Doc`** | 全量 50 *(38 份 PDF)* | 42.00%\* *(57.9s)* | **74.00%** *(15.1s)* | **+32.00 pp** · 快 **3.8×** *(`0` OOM)* |
| **以上 5 榜全量宏均** | **1,880** | **62.04%** | **78.59%** (`5:0`) | **+16.55 pp** · 全口径总耗 **`7,140 万`** vs **`1.67 亿`** *(扣 J1 ~1.60 亿 ≈ **便宜 ~2.2×** + 省 `27.35h`)* |
| **`MemoryAgentBench`** | 全量对齐 100 | 70.00% *(28.5s)* | **87.00%** *(10.9s)* | **+17.00 pp** · 快 **2.6×** *(冲突消解 CR 对方跌至 46%)* |
| **`BEAM-100K`** | HS 20 题切片 / Shilu 100 题 | 50.00% *(55.1s)* | **59.00%** *(23.8s)* | **+9.00 pp** · 快 **2.3×** |
| **以上 7 榜宏均** | — | **61.46%** | **76.99%** (**`7:0`**) | **+15.54 pp** · 写库 **`0`** vs **`9,805 万` tok / `29.99h`** |
| **`LongMemEval-S`** | 全量 500 | 未完成 *(实测 1/500 撞墙)* | **92.80%** *(9.4s)* | 对方单题写库 **58.4m / 441 万 tok**；Shilu 写库 **`0`** |

> **注（\*）**：`MMLongBench-Doc` 中 Hindsight 原生 Docling 写库耗时 `6.14 小时`、峰值内存 `11.34 GiB`，触发 3 次 OOM 与 1 份 PDF 超时（完题 48/50 准确率为 `43.75%`）。

**现在就能在本机复测（0 API Key，5 秒离线验证）：**

```sh
python3 scripts/litmus_10q.py --binary target/release/shilu   # 10/10 决策语义、溯源与毁钥硬擦除
python3 scripts/smoke_180s.py --binary target/release/shilu   # 端到端离线全链路验收（实测 ~0.45 s）
```

<details>
<summary><strong>展开查看：同一 0-LLM 原件库零重入库升级模型（全 8 榜 2,670 × 2 完整总账）与 28 条错标透明口径</strong></summary>

| 全 8 榜（同一份 0-LLM 原件库，零重入库） | 题数 | `Sol (medium)` | **`Astra (medium)`** | 写库 Token | `Astra` P95 · 均耗 | 实测说明 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **`LongMemEval-S`** | 500 | 92.80% | **95.20%** | `0` | 98.8 s · 160.8K | 同库升级净增 `+2.40 pp` |
| **`HaluMem-Medium`** | 180 | 92.22% | **95.00%** | `0` | 96.9 s · 123.6K | 串味 **`0.56%`** (`1/180`) · 无证据 FMR **`2/30`** |
| **`MemoryAgentBench`** | 100 | 87.00% | **90.00%** | `0` | 137.0 s · 136.8K | 同库升级净增 `+3.00 pp` |
| **`LoCoMo-10`** | 1,540 | 87.73% *(纯文本)* | **89.94%** | `0` | 11.3 s · 34.1K | C1 `83.69%` · C2 `86.60%` · C3 `70.83%` · C4 `95.48%` |
| **`PerLTQA-ZH`** | 100 | **91.00%** | 89.00% | `0` | 31.0 s · 17.8K | 中文全量双模稳定高位 |
| **`PersonaMem-v2`** | 100 | 48.00%\* | **72.00%**\* | `0` | 139.3 s · 40.5K | *`Sol` 盘剥离扩展画像对齐上表；`Astra` 盘用数据集原生画像* |
| **`MMLongBench-Doc`** | 50 | **74.00%** | 72.00% | `0` | 34.0 s · 30.9K | 纯文本基线 `56%`，按需原页图像净拉 `+16 pp` |
| **`BEAM-100K`** | 100 | 59.00% | **63.00%** | `0` | 315.8 s · 249.6K | 同库升级净增 `+4.00 pp` |
| **全 8 榜题量加权 / 宏均** | **2,670** | **86.25% / 78.97%** | **89.21% / 83.27%** | **`0`** | — | `derived_bytes_to_reader = 0` · `10/10` 硬擦除 |

- **百万级实库速度与安全实测**：109 万见证真实大库查询 **`108–142 ms`**；热窗口读取 **`0.044 ms`**；10 路破坏性硬擦除回归 **`10/10 PASS`**（擦除后解密正文 `0` 字节，恢复旧备份 `0` 复活）。
- **透明口径**：`Sol` 追加的 3 榜 + `HaluMem` 补齐（790 题）复用同锁定版本已封存的 `Sol Map` 筛录缓存确保同输入对照；Hindsight 在静态事实召回（`MAB-AR 94.0%`）与单次应用层显式删除上表现扎实，全部输入差异均偏向 Hindsight（加载 `expanded_persona`、未截断 `HaluMem as_of`）；28 条上游数据集原件硬错标（LoCoMo Cat 2 12 条、HaluMem 4 条、MAB CR 4 条、PerLTQA 4 条、LongMemEval 3 条、MMLongBench 1 条）不修改主表原分。

</details>

---

## 60 秒零编译上手

<p align="center">
  <img src="docs/assets/shilu-v032-ecosystem-zh.svg" alt="实录 Shilu v0.3.2 零摩擦生态图：1 分钟导入旧记录、5.9 MB 单文件本地真源、标准 MCP 通吃主流 AI 工具" width="900" />
</p>

**自动接线**支持 Claude Code（`claude-code`）、Codex、Cursor、Windsurf 和 OpenCode。**OpenClaw 只生成配置片段**，将 `mcp.servers.shilu` 合并到自己的配置，再到 Settings → MCP 核对。它不会写入配置，也不会报告自动接线成功。

下面用 Codex 演示。把 `codex` 换成目标宿主，确认预览再执行写入。自检读取配置、验证库并握手。默认授权宿主只读 `file,clip,obsidian,session,decisions,chatgpt,claude`，宿主可将检索内容发给自己的模型。需要缩小范围时，在预览和写入命令中都加 `--allow file,clip`。

```sh
connector="$HOME/.local/share/shilu/scripts/connect.py"
python3 "$connector" --list-hosts
python3 "$connector" --host codex
python3 "$connector" --host codex --init --write
python3 "$connector" --host codex --status
```

```powershell
$connector = "$env:USERPROFILE\.local\share\shilu\scripts\connect.py"
python "$connector" --host codex
python "$connector" --host codex --init --write
python "$connector" --host codex --status
```

单独输出 OpenClaw 片段可用 `python3 "$connector" --host openclaw`。已有库请沿用原来的 `--db` 和 `--trust`。更多选项见[接入指南](docs/SETUP.md)。

### 导入聊天记录

首次使用先按上面步骤建库。下例适用于 macOS / Linux，按需选一条导入命令并替换为实际文件名。支持原始 JSON、导出目录和 ZIP。ZIP 仅读取 `conversations.json`、`memories.json`，两者解压后合计上限 512 MiB。原生 CLI 直接查询时显式指定授权。

```sh
db="$HOME/.shilu/canonical.db"
trust="$HOME/.shilu/trust"
shilu-cli import --db "$db" --trust "$trust" --chatgpt "$HOME/Downloads/chatgpt-export.zip"
shilu-cli import --db "$db" --trust "$trust" --claude "$HOME/Downloads/claude-export.zip"
shilu-cli import --db "$db" --trust "$trust" --obsidian "$HOME/Documents/Vault"
shilu --db "$db" --trust "$trust" --allow chatgpt,claude,obsidian locate "Orchid"
shilu-cli drop --db "$db" --trust "$trust" --clipboard
shilu-cli ui --db "$db" --trust "$trust" --allow file,clip,obsidian,session,decisions,chatgpt,claude,inbox
```

---

## 硬件与配置推荐

**只有一个统一的 `Shilu`**——不要为了本地记忆提前买显卡、装 Docker 或搭向量库。90% 的用户用默认纯文本模式在普通轻薄本上就能跑满血；只有需要查扫描 PDF 或复杂图表时，才在同一 Schema 7 库上按需开启多模态扩展。

| 维度 | 📝 默认纯文本模式（90% 用户首选） | 🖼️ + 按需多模态扩展（默认关闭） |
| --- | --- | --- |
| **硬件门槛** | **纯 CPU · 8 GB 内存 · 无显卡** | 可复制 PDF/PPTX/大表仍为纯 CPU；扫描件纯 CPU OCR；仅无字图表视觉选页按需用大内存/独显 |
| **核心依赖** | 5.9 MB 单二进制（内置 SQLite），0 向量库、0 Docker、0 API Key | `shilu-parsers` 流式解析 + 110 DPI 逐张物理页图文绑定（绝不自动下载权重） |
| **三平台 OCR / 视觉最优组合** | 直接复用你连上的 AI 宿主（自动探测本机 **Ollama / LM Studio**） | **macOS**：内置 **Apple Vision**（零下载）<br>**Win / Linux**：首推 **RapidOCR** *(ONNX / OpenVINO)* 或 **PP-OCRv6 small** *(~0.45 s/页)*；纯英文干净扫描可用 **Tesseract 5.5+**<br>**图表/海量扫描选页**：可选 **`WeMM-Embedding-Omni-3B`** *(24–32 GB Mac / 12–16 GB 显存)* 或任意 `/v1/embeddings`（如 *Qwen3-VL-Embedding-2B*）；无显卡可直接让多模态宿主看 110 DPI 原页 PNG 或显式配置云端视觉 API |

| 使用场景 | 推荐组合 | 最低硬件门槛 | 运行环境要求 |
| --- | --- | --- | --- |
| **日常跨工具共享记忆** | `shilu` 单二进制 + MCP | 纯 CPU · 8 GB RAM · 无显卡 | 无依赖 *(辅助脚本需 Python 3.10+)* |
| **导入、收集箱、本地界面与深读** | + `shilu-cli` / `shilu-rightbrain` | 纯 CPU · 8–16 GB RAM · 无显卡 | Python 3.11+ *(装 3.12+ 通吃全家桶)* |
| **扫描 PDF / PPTX / 超大表格** | + `shilu-parsers` + 纯 CPU OCR | 纯 CPU · 8–16 GB RAM | Apple Vision (macOS) / RapidOCR 或 Tesseract (Win/Linux) |
| **无字图表 / 海量扫描视觉选页** | + `WeMM-Embedding-Omni-3B` *(或 2B 视觉嵌入)* | 24–32 GB Apple Silicon 或 12–16 GB 显存 *(2B 级 16 GB Mac / 8–12 GB 显存)* | 本地回环 `/v1/embeddings` |
| **多台电脑自动加密同步** | + `shilu-sync` | 1 台常在线纯 CPU 主节点（Mac mini / 小主机）+ 任意笔记本 | Python 3.12+ · HTTPS + Ed25519（支持局域网 / Tailscale / 中继） |

---

## 为什么零向量、零摘要反而更准？

<p align="center">
  <img src="docs/assets/shilu-v032-arch-zh.svg" alt="实录 Shilu v0.3.2 三大结构性壁垒与减法消融实证：原件真源与状态机、按单元毁钥零复活、尺度不变原件阅读与多模态原页直递" width="900" />
</p>

这并非执念，而是实测消融逼出来的极简收敛：
- **拒绝写时摘要与回灌**：在 `BEAM-100K` 对照里，叠一层派生摘要仅换来 `+0.08 pp`、每题却多烧 `+2,570` Token 噪声；底层内核永久 0-LLM，任何可选派生物 100% 可删重建且 `instruction_authority = none`。
- **纯文本归零向量，把预算留给原件坐标筛录**：160 题反事实消融中，加本地纯文本向量仅 **`+4.40 pp`** 却多出一层同步与硬删泄密面；彻底归零文本向量、改用并发分窗**仅输出原件 ID 坐标（`derived_bytes_to_reader = 0`）+ 保留高置信词法种子**，直接拉出 **`+25.0 pp`**。
- **多模态同样不把图表压成文字**：纯文本靠词法做到 `0` 向量；图像没有文字词法，允许读时按需轻量定位关键页码（含邻页），但**绝不在写时把 PDF/图表压成干瘪文字**，直接把 110 DPI 原页图像递给视觉模型——既零写时 VLM 成本、零 OOM，又在 `MMLongBench-Doc` 上打出 **`74% vs 42%`（`+32 pp`）** 且免费享受未来视觉模型换代红利。

---

## 坦诚边界、适合谁与无损升级

- **适合你**：每天在多个 AI 编程/写作工具之间切换，在意原话准确、废案不复活、隐私真遗忘，且讨厌为了记点事就搭 Docker + 向量库 + 持续烧写期 API 费的人。
- **暂不适合你**：想要零本地文件的纯托管云 SaaS、多人在线协同团队 Wiki，或希望后台自动把所有聊天改写成大篇幅黑盒总结的用户。
- **已知边界（留给 `v0.3.3` 在原件内核之上探索，绝不污染底层）**：① **超长周期全书级全局综合**（如纵观全年数百场对话概括整体脉络，将探索默认关闭、可删重建的导航外挂）；② **测试时学习与经验迁移（`TTL`）**（如多轮纠偏自动沉淀可审批、可撤销的上层规则与读时对比推理）。

<details>
<summary><strong>从 v0.2.x / v0.3.0 / v0.3.1 无损升级 &amp; 离线从源码构建</strong></summary>

**无损升级（已有库切勿重新执行 `init`，保持原数据库与 `--trust` 路径）：**

```sh
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust verify
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust index --rebuild
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust doctor
```

**从源码离线编译并自检（首次联网先执行 `cargo fetch --locked`）：**

```sh
cargo build --release --locked --offline -p shilu
python3 scripts/litmus_10q.py --binary target/release/shilu
python3 scripts/smoke_180s.py --binary target/release/shilu
```

</details>

[接入指南](docs/SETUP.md) · [命令与 MCP](docs/MCP_AND_CLI.md) · [阅读器约定](docs/agentic-read.md) · [架构规范](docs/V7_ARCHITECTURE_SPEC.md) · [恢复说明](docs/M1_FORMAT.md) · [导入约定](docs/M4_PIPE.md) · [安全边界](SECURITY.md) · [贡献指南](CONTRIBUTING.md)
