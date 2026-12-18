<div align="center">

# 实录 / Shilu

### 别让 WorkBuddy 或 Codex，把老板周三毙掉的 9.8 万废稿发给甲方。

**摘要型记忆存的是 AI 的二手复述；实录把能随时点开核对的原文字节留在本机。**  
单个 **5.17 MB** Rust + SQLite 可执行文件（仅 **5,145 行生产源码**、**写期 0 LLM Token**、**默认零向量 / 零显卡 / 零 Docker**），支持 WorkBuddy、Codex、Claude Code、Cursor——提供双时态决策回放、SHA-256 原文锚点、多模态 OCR/向量投影与独立销钥硬遗忘。

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg" alt="License: GNU AGPL-3.0-only"></a>
  <a href="RELEASE_NOTES_v0.2.0.md"><img src="https://img.shields.io/badge/release-v0.2.0-10b981.svg" alt="Release v0.2.0"></a>
  <img src="https://img.shields.io/badge/单二进制-5.17%20MB%20%C2%B7%205%2C145%20LOC-1f2937.svg" alt="5.17 MB 5,145 LOC">
  <img src="https://img.shields.io/badge/写期成本-0%20LLM%20Token-b45309.svg" alt="0 Write LLM Tokens">
  <img src="https://img.shields.io/badge/MMEnterprise--Bench-78.2%25%20(1%2C613题)-2563eb.svg" alt="MMEnterprise-Bench 78.2%">
</p>

<p>
  <strong><a href="#60-秒安装并接入-workbuddy--codex--claude-code--cursor">60 秒上手</a></strong> ·
  <strong><a href="#和主流-ai-记忆系统的本质区别">核心差异化对比</a></strong> ·
  <strong><a href="#8-大公开基准全量实测纯文本--多模态办公库">8 榜与多模态实测</a></strong> ·
  <strong><a href="docs/HARDWARE_AND_PLATFORM_GUIDE.md">Mac / Win 硬件指南</a></strong> ·
  <strong><a href="README.md">English</a></strong>
</p>

</div>

<p align="center">
  <img src="docs/assets/shilu-v020-hero-zh.png" alt="实录 Shilu v0.2.0 在 WorkBuddy 中拦住已废止的 9.8 万报价初稿并锚定周三 14.5 万老板拍板原话，以及 LoCoMo 全量 1,540 题对标 Hindsight 1.3.2 账单图" width="900" />
</p>

---

## 和主流 AI 记忆系统的本质区别

实录吸收了现有记忆系统已经验证有效的思路（双时态演化、混合召回、多模态入库），同时明确避开了它们的两个结构性死穴：**写时烧大模型做有损二手摘要**，以及**删不干净、恢复旧备份就复活的派生状态**。

| 维度 | 写时摘要 / 整合型 *（Mem0 · Hindsight · Letta）* | 时序知识图谱 *（Zep / Graphiti）* | 静态规则 / 普通 RAG *（`AGENTS.md` · 向量库）* | **实录 Shilu `v0.2.0`** |
| --- | --- | --- | --- | --- |
| **唯一真源** | 写时 LLM 改写的摘要与观察 | 写时 LLM 抽取的实体与边 | 手抄文档或无校验文本切片 | **不可变原文字节（`quote_sha256` 逐字节锚定）** |
| **写期大模型成本** | 高（每次写入/整合烧大量 Token 与数小时） | 高（每轮抽取实体关系） | 零 / 靠人手抄 | **零（写期 0 Token，毫秒级入库）** |
| **双时态拍板与改口** | 摘要容易把旧废稿和新拍板糊成一句 | 强（边的生效/失效区间） | 无（没人能把每次改口都抄进规则文件） | **显式 `AuthorityAction`（`ASSERT/RETIRE/CHALLENGE/REINSTATE`）+ `valid_at` / `known_at`** |
| **多模态（PPT / PDF / 图表）** | 仅纯文本或写时 VLM 写丢数字的配文 | 仅纯文本图节点 | 另搭一套视觉向量栈 | **可删 `Media<Ocr>` 投影（`derived=true, instruction_authority=none`）+ 可选 WeMM-3B 全模态向量（MMEnterprise-Bench `78.2%`、纯图 `86.7%`）** |
| **真删除与防旧备份复活** | 软删或清节点，拷回旧备份即复活 | 边失效，拷回旧备份即复活 | 手删文件，旧备份即复活 | **每单元独立 32B ChaCha20-Poly1305 密钥销毁 + 独立 Ed25519 签名防回滚日志** |
| **索引重建与部署体量** | 派生状态和主库耦合；需 Docker/数据库服务 | 图数据库 + LLM 管线 | 需全量重算向量 | **索引 100% 可删重建（`index --rebuild`），5.17 MB 单二进制、5,145 行源码、默认 0 显卡 / 0 Docker** |
| **模型换代红利** | 锁死在当年笨模型写的二手摘要里 | 锁死在旧本体抽取结构里 | 静态 | **原件原封不动，明年换更强模型直接重读第一手原话** |
| **对手依然更强的地方（坦白）** | **超长跨书全局总结与多跳叙事聚合** *（如 BEAM-100K、LoCoMo Cat 1）* | 托管云端实体图谱与可视化面板 | 零代码固定团队提示词 | **最适合看重原件保真、写期零成本、本机隐私与可审计的真实工作流** |

---

## 60 秒安装并接入 WorkBuddy / Codex / Claude Code / Cursor

### 1. 安装预编译单二进制（强制直连 GitHub 校验 `SHA256SUMS.txt`）

```sh
# macOS / Linux（macOS ARM64 仅 5.17 MB；国内网络可在末尾加 --cn 走镜像加速下载归档）
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.0/scripts/install.sh | sh -s -- v0.2.0
```

```powershell
# Windows x64（PowerShell）
irm https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.0/scripts/install.ps1 | iex
```

### 2. 两条命令接上 WorkBuddy 或 Codex（默认先预览，写入前自动 `.bak` 备份）

```sh
# 接入 WorkBuddy Desktop（同步支持：codex、claude-code、cursor）
python3 scripts/connect.py --host workbuddy --init
python3 scripts/connect.py --host workbuddy --init --write
```

> 默认只向 AI 开放 **4 个只读工具**（`locate`、`resolve`、`collect`、`open`），并自动安装 [shilu-memory Skill](skills/shilu-memory/SKILL.md) 约束检索纪律；仅在显式加 `--allow-write` 时才开放 `remember`。随时可用 `python3 scripts/connect.py --host workbuddy --uninstall --write` 干净回退。

<details>
<summary><strong>想自己手配 MCP？直接复制 JSON / TOML</strong></summary>

先初始化独立本地库（`umask 077 && shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust init`），再写入：

**WorkBuddy / Claude Code / Cursor（`mcp.json`）**
```json
{
  "mcpServers": {
    "shilu": {
      "command": "shilu",
      "args": ["--db", "/绝对路径/canonical.db", "--trust", "/绝对路径/trust", "serve", "--stdio"]
    }
  }
}
```

**Codex（`~/.codex/config.toml`）**
```toml
[mcp_servers.shilu]
command = "shilu"
args = ["--db", "/绝对路径/canonical.db", "--trust", "/绝对路径/trust", "serve", "--stdio"]
```

</details>

<details>
<summary><strong>30 秒本机亲测：复现「9.8 万废稿 vs 14.5 万红线」双时态回放与销钥硬遗忘</strong></summary>

```sh
umask 077
work=$(mktemp -d)
mem() { shilu --db "$work/canonical.db" --trust "$work/trust" "$@"; }

mem init
mem clip '周一报价初稿：年度总价 9.8 万（含免费二次开发）。' --source mon-draft
mem clip '周三复盘会老板拍板：9.8 万纯倒贴人工，红线底价 14.5 万，二开单独按人天报价，谁也不许松口。' --source wed-ruling

# 登记周一初稿，再用周三老板拍板显式废止并生效新红线
mem remember --json '{"scope":"sales","subject":"zhang-quote","key":"floor-price","witness":1,"valid_at":1000}'
mem remember --json '{"scope":"sales","subject":"zhang-quote","key":"floor-price","witness":2,"op":"RETIRE","target":1,"valid_at":2000}'
mem remember --json '{"scope":"sales","subject":"zhang-quote","key":"floor-price","witness":2,"valid_at":2000}'

# 查今天哪条算数（返回周三 14.5 万原话与 quote_sha256）
mem resolve zhang-quote --scope sales --key floor-price
# 回放周一当时怎么定（valid_at=1500, known_at=3）
mem resolve --json '{"subject":"zhang-quote","scope":"sales","key":"floor-price","valid_at":1500,"known_at":3}'
mem verify
```

想测销钥硬遗忘：取出 `clip` 输出里的 `logical=<TAG>`，先运行 `mem forget --logical <TAG>` 预览影响范围与计划哈希，再带上 `--expected <DIGEST>` 不可逆销毁密钥并复跑 `mem verify` 与 `mem index --rebuild`。

</details>

---

## 8 大公开基准全量实测（纯文本 + 多模态办公库）

<p align="center">
  <img src="docs/assets/shilu-v020-benchmarks-zh.png" alt="实录 Shilu v0.2.0 在 MMEnterprise-Bench 1,613 题多模态办公基准（78.2% 满血 / 68.8% 零向量）与 7 大纯文本基准（6,176 计分）的完整实测总览" width="900" />
</p>

### 1. 多模态演化办公库：`MMEnterprise-Bench`（全量 1,613 题 · 7,140 条记录）

市面上绝大多数 AI 记忆只测纯文本闲聊，但真实工作数据横跨 **Slack、邮件、Notion、PPT、PDF 页面与数据图表，且随时间不断改口冲突**。在 KAIST & 高丽大学发布的 [MMEnterprise-Bench](https://arxiv.org/abs/2610.27911) 全量 1,613 题（含 1,415 份视觉资产，经官方 `mmeb score` 与 `validate.py` 校验、`0 缺题`、全程零 OCR 文字透传给 Reader、同款 `GPT-5.6 Luna` 裁判）中：

| 配置（全量 1,613 题 · 官方 `mmeb score`） | 深度 `k` | Evidence Recall | 跨源冲突 (212) | 时序冲突 (212) | 纯图题 (563) | 不可答 (87) | **总准确率** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 官方 `GPT-5.6 Luna` + `2B` 检索器 | 10 | 41.3% | 35.4% | 33.5% | — | 63.2% | 51.3% |
| 官方 `GPT-5.6 Luna` + `8B` 检索器 | 10 | 43.0% | — | — | — | — | 52.2% |
| 官方 `GPT-5.6 Luna` + `8B` 检索器 | 100 | 67.3% | — | — | — | — | 71.2% |
| 官方全榜榜首：`GPT-5.6 Sol` + `8B` | 100 | 67.3% | — | — | — | — | 77.2% |
| **实录 Tier 0 · 零向量** *（5MB Rust + 本机 OCR）* | **10** | 62.7% | 58.0% | 54.2% | 79.8% | 67.8% | **68.8%**（`1,110`） |
| **实录满血** *（+ WeMM 全模态向量）* | **10** | 67.0% | 59.9% | 59.4% | 83.8% | 63.2% | **72.5%**（`1,170`） |
| **实录满血** *（+ WeMM 全模态向量）* | **20** | **76.9%** | **68.4%** | **67.0%** | **86.7%** | **73.6%** | **78.2%**（`1,261`） |

- **零向量 Tier 0（`68.8%` @ `k=10`）**：7,140 条记录入库仅 **2.73 秒**、索引 **0.01 秒**、全库仅 **10.48 MB**，在严格同深度 `k=10` 下反超官方 `8B` 基线（`52.2%`）足足 **`+16.6 pp`**。
- **满血实录（`78.2%` @ `k=20`）**：只用 **1/5 上下文**反超同模型 `GPT-5.6 Luna + 8B (k=100)`（`71.2%`）**`+7.0 pp`**，并超过官方全榜榜首 `GPT-5.6 Sol + 8B (k=100)`（`77.2%`）**`+1.0 pp`**，纯图题准确率达 **`86.7%`**。
- **为什么多模态不污染真源**：OCR 文本被严格锁在可删派生投影 `Media<Ocr>` 中（`derived=true, instruction_authority=none`），OCR 识别错字绝不会伪装成用户拍板指令；需要图像/PDF 跨模态召回时，通过开源 Apache-2.0 WeMM-3B 桥接（[extras/wemm-omni-embed/](extras/wemm-omni-embed/README.md)）直连原页。

### 2. 对标 Hindsight 1.3.2（LoCoMo 全量 1,540 题 1:1 账单）

Hindsight 1.3.2 是开源社区极具代表性的写时大模型整合记忆引擎（LoCoMo 全量 `85.65%`）。我们在**完全相同的 1,540 题与同一阅读模型（`DeepSeek V4.1 Flash`）**下做了 1:1 对照（三裁判多数票 + 独立盲裁，A/A 重复 `77/77` 零翻转）：

| 维度（LoCoMo-10 · 全量 1,540 题） | **实录 `v0.2.0` T0** *（零向量 · 纯 CPU）* | **实录 `v0.2.0` T2** *（+本地向量）* | Hindsight 1.3.2 *（`recall_reader`）* |
| --- | ---: | ---: | ---: |
| **同模型准确率（1,540 题）** | 84.35%（`1,299`） | **85.84%**（`1,322`） | 85.65%（`1,319`） |
| **写期大模型 Token** | **0** | **0** | 8,098,391+ *（Retain 251 万 + 整合 559 万）* |
| **写期整合耗时** | **毫秒级** | **毫秒级** | Retain 30.9m · **整合 3.89 小时** |
| **端到端总 Token（写 + 读）** | 2,124 万 | **2,019 万** | 5,169 万+ *（**2.56×**）* |
| **非缓存全价净 Token** | 1,233 万 | **1,161 万** | 4,807 万+ *（**4.14×**，下界）* |
| **检索延迟 P50 / P95** | **31.0 / 42.1 ms** | **48.7 / 62.0 ms** | 18,225 / 26,735 ms *（**374×**）* |

### 3. 全量纯文本成绩单与诚实短板（6,176 计分）

- **零向量 `T0` 开箱即主力**：**LongMemEval-S** `90.20%`（开 `T2` 达 `90.80%`，知识更新 `96.15%`）、**中文 PerLTQA-ZH** `90.00%`（检索中位仅 `11.15 ms`）、**LoCoMo Cat 5 对抗拒答** `91.26%`（`407/446`）。
- **主动公开短板（不藏拙）**：
  - **BEAM-100K（`T2`）**：`55.25%`（`221/400`）——超长跨书矛盾消解（`3/40`）、事件排序（`7/40`）与全局长摘要（`9/40`）仍是无写时反思架构的真实短板；
  - **MemoryAgentBench CR（`T0`）**：`58.00%`（`58/100`）；**STALE（`T0`）**：`79.33%`（`119/150`）；
  - **多模态 3+ 多证聚合**：`MMEnterprise-Bench` `k=20` 上为 `53.5%`（`151/282`），且 `full k=10` 在不可答题上曾轻微回落至 `63.2%`（到 `k=20` 补齐上下文后升至 `73.6%`）；
  - **LoCoMo Cat 1 多跳**：Hindsight（`75.89%`）略胜实录 T2（`74.47%`，差 4 题）；纯词法 T0 在 LoCoMo 全量上比 T2 低 `1.49pp`。

完整 8 榜拆表、模态/题型细分、Token 明细、裁判口径与边界披露见 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)。

---

## 为什么 `v0.2.0` 主动做了彻底重写？

`v0.2.0` 相对 `0.1.x`（~27 MB / 11 万+ 行）是一次彻底的底层减法——**仅保留 4 个 Rust crate、5,145 行生产源码、12 张 SQLite `STRICT` 表、12 条 CLI 命令**（由 [scripts/arch_ratchet.py](scripts/arch_ratchet.py) 强制锁死）：

<p align="center">
  <img src="docs/assets/shilu-v020-arch-zh.png" alt="实录 Shilu v0.2.0 架构总览：写期 0-LLM、canonical.db 唯一状态根与独立 Ed25519 防回滚信任根、100% 可删重建投影、末端持锁放行门" width="900" />
</p>

- **唯一状态根 + 索引 100% 可删重建**：删光 `canonical.db.read/` 后执行 `shilu index --rebuild` 即可无损恢复内置检索索引；
- **密码学防篡改与独立防回滚**：RFC 9162 默克尔承诺链 + 独立 Ed25519 信任目录 + 单元级 zstd + ChaCha20-Poly1305 加密；
- **存储格式不兼容声明**：`v0.2.0` **需要新建库**，不支持从 `0.1.x` 原地升级；同时刻意将 Web UI、自动扫描守护进程与写时 LLM 反思剥离出核心二进制，让底座足够小、足够快、可审计。

## 可选本地向量（`T2`）、多模态 OCR 与硬件指南

- **按电脑配置选型与 Mac ↔ Windows 迁移指南**：[docs/HARDWARE_AND_PLATFORM_GUIDE.md](docs/HARDWARE_AND_PLATFORM_GUIDE.md)
- **开源 Apache-2.0 WeMM-3B 全模态向量桥接（Mac MPS BF16 / Win CUDA FP8|BF16）与 OCR 指南**：[extras/README.md](extras/README.md)
- **架构原理、加密与信任边界**：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **完整 CLI、JSONL 离线入库与 MCP 协议手册**：[docs/MCP_AND_CLI.md](docs/MCP_AND_CLI.md)

---

## 从源码编译

需要稳定版 Rust（2024 edition）、本机 C 工具链与 Python 3.10+（用于门禁脚本）。

```sh
cargo build --release --locked -p shilu
./target/release/shilu --version   # shilu 0.2.0
python3 scripts/arch_ratchet.py
python3 scripts/smoke.py target/release/shilu
```

## 许可与安全

[GNU AGPL-3.0-only](LICENSE) · [安全与信任边界](SECURITY.md) · [贡献指南（DCO）](CONTRIBUTING.md) · [商标说明](TRADEMARKS.md) · [v0.2.0 发行说明](RELEASE_NOTES_v0.2.0.md)
