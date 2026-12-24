# 实录 Shilu · 能回查原件的本地记忆

[English](README.md) · [命令与 MCP](docs/MCP_AND_CLI.md) · [更新记录](CHANGELOG.md) · [GNU AGPL-3.0-only](LICENSE)

先批准 A，后来撤回 A 并改用 B。擦除 B 后，新会话应该回答“当前方案未知”。A 仍然处于撤回状态。仓库里的[十题离线测试](scripts/litmus_10q.py)会在临时库里走完这个过程，检查历史决策、原件和擦除结果。

## v0.3.0 的两种用法

| 版本 | 运行条件 | 适合的工作 |
| --- | --- | --- |
| Shilu Core | Rust 和 SQLite，纯文本检索，无需模型或向量 | 导入笔记、核对原话、按时间查询决策、擦除记录 |
| Shilu Full | Core 加可选 Python 阅读器，模型接口由宿主提供 | 先读已核验的原件，按需追加最多两步调查，在同一会话里作答 |

两版共用 Schema 7 和四个公开读操作 `locate`、`resolve`、`collect`、`open`。宿主决定访问范围。派生笔记没有指令权限。Full 会按配置把选中的证据发给模型，接入前请阅读[阅读器约定](docs/agentic-read.md)和[安全边界](SECURITY.md)。

## 离线试用 Core

在仓库根目录使用 POSIX shell。需提前安装稳定版 Rust、C 编译器并缓存锁定的依赖。首次联网准备依赖可运行 `cargo fetch --locked`。

```sh
cargo build --release --locked --offline -p shilu
umask 077
work=$(mktemp -d)
memory() { target/release/shilu --db "$work/canonical.db" --trust "$work/trust" "$@"; }
memory init
memory clip 'Orchid ships on Friday.' --source schedule
memory locate Orchid
memory open 1
memory verify
memory doctor
python3 scripts/litmus_10q.py --binary target/release/shilu
```

信任目录应独立保管。从 0.2.x 升级时沿用原数据库和信任目录，依次执行 `verify`、`index --rebuild`、`doctor`，重建可丢弃的 v2 读索引。已有库切勿重新初始化。执行 `forget` 前请核对擦除计划。[恢复说明](docs/M1_FORMAT.md)

## 接入 MCP

已发布版本可以用 [Shell](scripts/install.sh) 或 [PowerShell](scripts/install.ps1) 安装，安装器会验证归档摘要。源码用户也可以直接使用本地构建，建议使用 Python 3.11 或以上。第一条命令只预览，第二条写入配置并初始化独立的默认库。

```sh
python3 scripts/connect.py --host codex --shilu "$PWD/target/release/shilu"
python3 scripts/connect.py --host codex --shilu "$PWD/target/release/shilu" --init --write
python3 scripts/connect.py --host codex --status
```

还支持 `claude-code`、`claude-desktop`、`cursor`、`workbuddy` 和 `windsurf`。MCP 默认只读，`--uninstall --write` 移除连接配置并保留数据。[会话导入工具](docs/MCP_AND_CLI.md#session-import)可按角色、内容和条数过滤，抽样预览会在本机显示正文。

## 233 题存档结果的适用范围

Full 使用中等推理强度阅读器，纯文本、零向量，按题目指定的截止时间过滤，单步搜索窗 16 KiB。**74.81%** 是 **204 道公开题**按八套试题等权计算的宏平均，其余 29 题另计。HaluMem **86%**，LoCoMo **85%**，MAB **70%**。主测 **233/233** 份终答可追溯原件（I1），明示安全违规 **0**。可追溯仍可能答错，部分完整性检查未达标。24 题隐藏重复测试的平均绝对分差为 4.21 个百分点，超过 2.5 个百分点的容差。

| 公开宏平均 | 共享写库耗时 | 写库 token | 读取 P95 与总 token | HaluMem 污染与误答 | 硬擦除 |
| --- | --- | --- | --- | --- | --- |
| 74.81% | 复用 283.16 秒 | 未记录 | 22.3 秒 · 3,010,670 | 有证据污染 1/42 · 不可答误答 2/8 | 独立离线回归通过 |

公开题读取共 **3.01M token**，比早期调查方案已有记录的 7,813,081 输入 token **少 61.5%**。旧方案只记录输入，基数为下界。写库准备由多轮共用。这些数据来自发布修复前的存档，候选构建未重跑评分。

计划在同一锁定的 Shilu 提交上进行 5,224 题八套全量评测，Core 与 Full 并列，匹配阅读器的公平比较和旗舰阅读器上限分开报告。Hindsight 1.4.0 将按同协议、硬超时预算对照，披露写库成本和超时情况。上述结果均待测。

[架构](docs/V7_ARCHITECTURE_SPEC.md) · [导入约定](docs/M4_PIPE.md) · [贡献指南](CONTRIBUTING.md)
