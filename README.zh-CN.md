<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" width="56" height="56" alt="Shilu">
  </picture>

  <h1>Shilu 实录</h1>

  <p><strong>你的 AI 缺的不是“记忆摘要”，而是随时能翻出来的原话。</strong></p>

  <p>
    别再每天给 Claude Code、Codex、Cursor 重复交代背景，更别让它拿昨天作废的方案继续干活。<br>
    实录 60 秒接管你过去所有的聊天和笔记，打通 <strong>15 个 AI 工具</strong>共用同一份本地记忆——直接引原话、分清新旧拍板、删了就真忘掉，<strong>记住一切的成本是 $0</strong>。
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg?style=flat-square" alt="GNU AGPL-3.0-only"></a>
    <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.4.1-10b981.svg?style=flat-square" alt="v0.4.1"></a>
    <a href="#实测成绩单"><img src="https://img.shields.io/badge/LongMemEval--S-95.2%25-0284c7.svg?style=flat-square" alt="LongMemEval-S 95.2%"></a>
    <a href="#实测成绩单"><img src="https://img.shields.io/badge/写入成本-%240%20%C2%B7%200%20tokens-b45309.svg?style=flat-square" alt="$0 写入成本"></a>
  </p>

  <p>
    <a href="#用你自己的历史60-秒见效">60 秒上手</a> ·
    <a href="#装上之后最直观的-3-个变化">核心对比</a> ·
    <a href="#实测成绩单">实测成绩单</a> ·
    <a href="#配置要求按需选配与支持的工具">配置与选配</a> ·
    <a href="#隐私安全与开源协议">隐私与许可</a> ·
    <a href="README.md">English</a>
  </p>
</div>

<p align="center">
  <img src="docs/assets/shilu-v040-demo-zh.svg" width="900" alt="shilu onboard 一键导入已有 AI 历史聊天，让 Claude Code 和 Codex 直接引用带 SHA-256 校验的原话">
</p>

---

### v0.4.1 更新

`read.db` v8 可按协议标识精确追踪回复和会话，区分事件发生时间与观测时间。用 `changes_since` 可读取已提交的变化。G5 可同时核验正向依据和覆盖范围，七段交付回执标明读者实际收到的原件与缺失字节。[本地证据协议 v1 适配器](docs/LOCAL_EVIDENCE_PROTOCOL.md) 默认使用 `thin`。本版还加固了擦除恢复，加快了验库、建索引、重复读取和宿主同步。

**从 v0.4.0 升级**无需迁移 Schema 7。沿用原数据库和当前信任目录，用相同路径依次运行 `shilu verify`、`shilu index`、`shilu doctor`。大库请先等一次性索引重建完成，再切换 MCP 客户端。[发版说明](CHANGELOG.md)

## 用你自己的历史，60 秒见效

**不装 Docker，不装 Python，不配向量库，也不用填 API Key。** 单文件装完直接导入你过去几个月的聊天和笔记，第一天就不是空库。

**macOS / Linux** *(复制即跑，自动接通 PATH)*

```sh
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.sh | sh
export PATH="$HOME/.local/bin:$PATH" && shilu onboard
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.ps1 | iex
& "$env:USERPROFILE\.local\bin\shilu.exe" onboard
```

**Homebrew：** `brew install shilu-rs/tap/shilu` · 先看会改什么再动手：`shilu onboard --dry-run` · 随时可一键干净撤回：`shilu uninstall`。完整校验与手动配置见 [docs/SETUP.md](docs/SETUP.md)。

> **默认最小授权与离机提示：** 新接入宿主默认零可读命名空间（`--allow ""`），防止云端模型意外读取本地私密历史。请按宿主显式放行需要的来源，例如：
> `shilu connect --host codex --allow file,session` *（无法核验下游模型是否在本地运行时，已授权返回的原文可能离机）。*

> **懒得开终端？把这句话直接发给你的 Claude Code / Codex：**
> “帮我按 github.com/shilu-rs/shilu 装好 Shilu，先用 `shilu onboard --dry-run` 预览给我确认，再让我逐个勾选要放行给宿主的命名空间。”

> **显式放行并重启 AI 工具后，立刻复制这句测自己的真实历史：**
> “用 Shilu 查一下我上周关于【某个项目】的决定，把当时的原话引出来。”

---

## 装上之后，最直观的 3 个变化

1. **换工具不断片。** 昨天在 Cursor 讨论的方案，今天切到 Claude Code 或 Codex 直接接着写——不用复制上下文，也不用重新当复读机。
2. **改方案不漂移、删掉不复活。** 方案 B 取代方案 A 后若再删掉 B，库里返回 `unknown_after_erasure`，绝不把作废的 A 从旧摘要里默默复活。
3. **推代码前拦住过期前提。** 往 `git pre-push` 或发布脚本塞一行 `shilu verify --dependencies`，审批一旦被撤回或删除，推送当场叫停（[2 分钟配方](docs/recipes/G5_GATEHOOKS.md)）。

| 维度 | 摘要 / 图记忆 *(Mem0 · Hindsight · Graphiti)* | `CLAUDE.md` / 宿主自带记忆 | **Shilu 实录** |
| --- | --- | --- | --- |
| **记忆成本** | 烧几千万 LLM Token · 写入等几小时 | 手工维护，或黑盒自动记笔记 | **$0 · 毫秒级入库** *(换强模型免费提分)* |
| **保真度** | 大模型二次改写，细节易走样 | 截断片段，无原文出处 | **逐字节原话 + SHA-256 校验** |
| **跨工具复用** | 多绑单一框架或云端账号 | 锁死在单个编辑器里 | **15 个 AI 工具共用同一份本地库** |
| **防污染与遗忘** | 旧摘要常残留、删后易复活 | 散落多处手动清 | **竞品记忆冲突告警 + 单条毁钥** |
| **执行前把关** | 无 | 无 | **前提失效即拦停 push / 部署** |

---

## 实测成绩单

**写入花 $0、查询快几倍、答得还更准。** 同一份 0-LLM 本地库，换更强的大模型准确率直接免费涨上去，无需任何重导入。

| 公开榜单 | Shilu *(中等模型 · Sol)* | Shilu *(旗舰模型 · Astra)* | Hindsight 1.4 *(同中等模型 · Sol)* | 查询 P95 对比 *(同模型 · Sol)* |
| --- | ---: | ---: | ---: | ---: |
| **LongMemEval-S** *(500 题全量)* | 92.80% | **95.20%** | *(单题写入 58 分钟 · 未完赛)* | 9.4s |
| **HaluMem** *(180 题 / 对照 90 题)* | 92.22% | **95.00%** | 81.11% | **快 1.7×** |
| **LoCoMo-10** *(1,540 题全量)* | 87.73% | **89.94%** | 84.09% | **快 6.6×** |
| **PerLTQA-ZH** *(100 题全量)* | **91.00%** | 89.00% | 59.00% | **快 2.5×** |
| **MemoryAgentBench** *(100 题)* | 87.00% | **90.00%** | 70.00% | **快 2.6×** |
| **MMLongBench-Doc** *(50 份 PDF)* | **74.00%** | 72.00% | 42.00% | **快 3.8×** |

双方均跑完的 **5 套全量对齐**（**1,880 道完全相同的题**，同模型 `gpt-6.2-sol`）：
**78.59% vs 62.04%（+16.55 pp）** · 写期大模型消耗 **0 vs 8,855 万 Token**（省下 27.3 小时写入等待）。

<sub>问答榜单测于 `v0.3.2`（`e702c12`，5,406 次运行，三家族盲裁）；`v0.4.0` 已通过全 8 榜 160/160 成对零退步核验（交付原件与路由 100% 一致）。完整 8 榜账本（含 `PersonaMem-v2` / `BEAM-100K`）、Token 核算与 28 条上游错标披露见 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)。</sub>

### `v0.4.0` 本机原生速度（50,000 条规模 · macOS ARM64 实测）

| 指标（50,000 条本地库） | v0.4.0 | 对比上一版原生构建 |
| --- | ---: | ---: |
| **高拥挤词 MCP 检索** *(中位数)* | **0.61 ms** | **快 42.5×** *(26.00 ms → 0.61 ms)* |
| **打开并核验一条原话** *(中位数)* | **0.44 ms** | 亚毫秒原件直读 |
| **批量导入 50,000 条** *(300 篇笔记)* | **3.69 s** *(87 ms)* | **快 15.8×** *(58.17 s → 3.69 s)* |
| **索引重建期间并发查询卡顿** *(最大增量)* | **6.88 ms** | **卡顿降 73.2×** *(503.35 ms → 6.88 ms)* |

**5 分钟在你自己电脑上离线验证（无需 API Key）：**

```sh
# 三支柱严格试金石：双时钟 0/180 未来泄漏 · 500 槽毁钥与回滚拦截 · 1,100 批后精确失效
python3 -B benchmarks/litmus/run_litmus.py --binary ./target/release/shilu --rounds 2 --strict

# 在自己机器上复跑 50,000 条原生速度测试
python3 scripts/bench_v040.py --binary ./target/release/shilu --scale 50000
```

---

## 配置要求、按需选配与支持的工具

**普通 8 GB 轻薄本纯 CPU 就能跑满血**——绝不逼你买显卡、搭 Docker 或提前下载大模型，只有需要解析复杂 PDF 或无字图表时才按需加装扩展。

| 使用场景 | 你需要装什么 | 最低硬件 | 说明 |
| --- | --- | --- | --- |
| **日常跨工具记忆** *(90% 用户首选)* | **仅 `shilu` 单二进制** | 纯 CPU · 8 GB 内存 · 无显卡 | 零 Python；自带 15 宿主配置、9 会话源、Obsidian / Markdown / ZIP 同步与 G5 门禁 |
| **PDF / PPTX / DOCX 与扫描件文字** | + `shilu-parsers` *(隔离 `uv` 扩展)* | 纯 CPU · 8–16 GB 内存 | 无大模型解析表格与幻灯片；本地 OCR 支持 Apple Vision (macOS)、Tesseract 或自定义插件 |
| **无字图表 / 复杂扫描页视觉选页** | + `wemm-omni-embed` *(默认关闭)* | Apple Silicon ≥24 GB 或 ≥8 GB 显存 + 20 GB 磁盘 | `shilu status` 按本机硬件与文档量给建议，绝不自动下载权重 |
| **长程综合 / 代码集成** | + `shilu-rightbrain` 或 [Python](packages/shilu-sdk-py/README.md) / [TS SDK](packages/shilu-sdk-ts/README.md) | 纯 CPU · 无显卡 | 持久 stdio 进程复用；派生综合均须回核原件，不授予指令权 |

- **自动配置（11 个）：** Claude Code、Codex、Cursor、Windsurf、Antigravity、Claude Desktop、Gemini CLI、Copilot CLI、Pi、OpenCode、WorkBuddy
- **引导接入 / 通用 MCP（4 个）：** OpenClaw、Hermes、DeepSeek Harness、任意 stdio MCP 客户端
- **直接导入：** 9 种本地会话历史、Obsidian 笔记库、Markdown 文件夹、ChatGPT / Claude 导出 ZIP

---

## 社区共建与无损升级

- **缺你正在用的 AI 工具或笔记源？** 在 Issues 留个工具名，我们会优先补适配器。
- **已经在用其他 AI 记忆方案？** 欢迎拿它跑一遍我们开源的 5 分钟离线试金石，来 Discussions 贴对比结果。

<details>
<summary><strong>从 v0.2.x / v0.3.x 无损升级 &amp; 离线从源码编译</strong></summary>

老用户沿用原 `--db` 与 `--trust` 路径即可，**已有库切勿重新执行 `init`**：

```sh
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust verify
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust index --rebuild
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust doctor
```

离线从源码编译（首次联网先跑一次 `cargo fetch --locked`）：

```sh
cargo build --release --locked --offline -p shilu
```

</details>

---

## 隐私、安全与开源协议

所有数据保存在你本机的 SQLite 中。`forget` 会就地销毁当前库里对应条目的加密密钥，但它触及不到你之前另存出去的旧备份或宿主日志——请加密备份，并将最新 `trust/` 目录独立保管。完整威胁模型见 [SECURITY.md](SECURITY.md)。

本项目采用 [GNU AGPL-3.0-only](LICENSE) 许可 · [许可问答](LICENSING_FAQ.md) · [配置指南](docs/SETUP.md) · [架构说明](docs/V7_ARCHITECTURE_SPEC.md) · [更新日志](CHANGELOG.md) · [参与贡献](CONTRIBUTING.md)
