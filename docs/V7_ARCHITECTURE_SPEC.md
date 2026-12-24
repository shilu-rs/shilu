# Shilu v7（Core 2.0）最小底层架构蓝图

> **状态**：路线二已冻结。M1 的磁盘编码与验收边界见 [M1 实现说明](M1_FORMAT.md)。文中的历史估算仅供复核，实测以签名迁移证明为准。
> **开源协议**：GNU AGPL-3.0-only（锁定不变）

---

## 一、最硬反例、实库新增发现与不可消除代价

### 1. 本轮实库深挖出的更深事实（`ledger.seq = 199310`）

| 指标 | 实测值 | 对 v7 设计的强制约束 |
|---|---:|---|
| 加密原始正文总量 | **233.28 MiB** | `< 3×` 持久内核上限 = **699.85 MiB**（不含 1.67 GiB 可重建向量矩阵） |
| 同 revision 内与其他记录共存的 occurrence | **248,630（80.91%）** | 禁止按 revision 共享 DEK；单 revision 最多打包 2,209 条 |
| 按 `(namespace, record_id, quote_sha256)` 重复打包的逻辑组 | **53,939 组 / 190,856 条（62.11%）** | **单条逻辑记录最多被重复打包 19 次**；遗忘必须按 `logical_record` 跨 revision 传播，按物理 `unit` 销毁 |
| 携带独立 `context_meta` 的 occurrence | **220,884 条** | 单条记录的正文与元数据可能不连续，单 `Unit` 必须支持同 revision 内多段非连续区间归属 |
| 无文本 occurrence 的 revision | **15,692 条（全为媒体清单）** | 不能一刀切要求“必须有文本 occurrence”；媒体生成资产 Witness，普通文件生成文本 Witness，禁止无 Witness 的空提交 |

### 2. v7 自身最危险的 4 个反例与结构硬锁

| 失败模式 | 最硬反例 | 结构硬锁（CI 机器强制） |
|---|---|---|
| **五原语退化成万能 JSON 表** | 把旧 `MemoryItem`/`Decision`/`OwnerSlot` 塞进通用 `payload_json`，半年后又长出 10 套状态机 | `canonical.db` **禁止通用业务 JSON 列**；`AuthorityAction` 仅允许 4 种封闭操作，状态由唯一纯函数计算 |
| **加密机制过度复杂反噬可用性** | 引入 256 槽 AES Key Wrap + 外部 KEK 轮转页，但在无 HSM 的单机 Mac/Linux 上，备份回滚仍会同时带回本地 KEK，甚至丢 Keychain 直接砖掉全量备份 | **核心表默认简化为每 Unit 独立 32B DEK（`unit_key`）+ 外部 Ed25519 撤销日志**；OS Keychain/KMS 包装作为可选插件，不绑死基础文件格式 |
| **全字段盲标记导致内核不可排障** | 把 `namespace`/`scope`/`key` 也全部 HMAC 化，导致连路由和日常排障都变成黑盒 | 仅对 **PII 敏感标识**（`source`、`logical_record`、`subject`、`actor`）做域内定长 HMAC 盲标记；结构化路由字段（`namespace`、`scope`、`key`）明文保留，兼顾擦除隐私与可观测性 |
| **性能投影再次长成第二状态根** | 为压 `resolve <100ms` 往索引里写人工规则或消费游标，删索引后行为改变 | 投影禁止任何人工写入、禁止 `ATTACH prior`；每项投影必须过 `gate-01-rebuild` 整库删光重建等价门 |

### 3. 四项不可消除代价（明示边界，不虚假承诺）
1. 硬遗忘后只能重放结构承诺、依赖与撤销证明，**永远无法再重放已销毁正文**。
2. 单机备份（如 7 天冷快照/Time Machine）若物理保留旧库，单靠外部撤销日志只能保证**受控恢复拒读与防回滚**，不能宣称物理销毁了未轮换的离线快照。
3. 最终披露与撤销发布在 `write + flush` 边界必须存在最后一次互斥，已发往外部进程的字节无法撤回。
4. `< 3×` 放大红线严格定义为**持久内核 `canonical.db`（含 WAL 与外部信任文件）相对当前原始正文的物理占用**；约 1.67 GiB 的 f32 向量投影、备份与迁移峰值独立核算披露。

---

## 二、唯一持久内核 `canonical.db`（5 原语 · 硬上限 ≤ 12 张表）

### 1. 五个最小领域原语

| 原语 | 唯一职责 | 严禁承担的职责 |
|---|---|---|
| **`SourceRevision`** | 来源实例、版本链、原始字节布局与内容承诺 | 不表达当前有效决策 |
| **`Witness`** | 不可变原件出现记录（坐标、摘要、时间、来源）——**一等公民** | 不自动成为有效事实 |
| **`AuthorityAction`** | 经明确授权对 `(scope, subject, key)` 的有界变更（仅 `ASSERT`/`RETIRE`/`CHALLENGE`/`REINSTATE`） | 禁止相似度/LLM 自动触发 |
| **`Dependency`** | 载荷所有权、证据依据与擦除传播边（`owns`/`depends_on`/`basis_of`/`shared_by`） | 不混语义相关边 |
| **`Revocation`** | 不可逆禁止、确定性 `ErasurePlan` 与物理清理义务回执 | 不承担检索与摘要 |

> **v6 概念映射**：`MemoryItem` 降格为有来源依据的 Witness/AuthorityAction 组合；`OwnerSlot` / `StandingPin` 即明确键上的 `AuthorityAction`；`Conflict` 为同一有效区间内多个未被合法 `RETIRE` 的动作集合；`CaseSkill` 的人工部分归入 Witness + AuthorityAction，机器编译部分归入可删投影；**彻底解体 `case_skills_v2.db` 第二状态根与 `cortex.db`**。

### 2. 精确最小 Schema（12 张表封顶，SQLite `STRICT`）

> 约定：`I` = `INTEGER`（64 位单调 ID，永不复用）；`H` = 32B `BLOB`（SHA-256）；`T` = 32B `BLOB`（域内 HMAC 盲标记，用于 PII 标识）；`K` = 短定长 `TEXT`（结构化路由/命名空间/键）；`B` = 有界版本化二进制；`s` 均引用 `batch.s`；有效区间统一 `[valid_from, valid_to)` UTC 微秒。

```sql
-- 01 库身份与版本锁定
store(
  singleton I PRIMARY KEY CHECK(singleton=1),
  store_id BLOB UNIQUE, domain_id BLOB, schema_version I,
  schema_hash H, ruleset_hash H, trust_id H,
  genesis H, migration_origin H
)

-- 02 提交承诺链（替代 785 MiB 重复 JSON transactions + 667 MiB 永久 outbox）
batch(
  s I PRIMARY KEY, recorded_us I, op I,
  idem BLOB UNIQUE, request_hash H,
  row_count I, delta_root H, chain_root H
)

-- 03 来源修订
revision(
  r I PRIMARY KEY, s I,
  namespace K, source T, version K,
  parent_r I, format I, access_label K,
  raw_len I, layout_root H, manifest_u I,
  UNIQUE(namespace, source, version)
)

-- 04 独立物理加密与擦除单元（内容哈希 ≠ 来源实例 ≠ 逻辑记录 ≠ 物理擦除单元）
unit(
  u I PRIMARY KEY, s I, r I,
  logical_record T, family T,
  kind I, byte_len I, piece_count I,
  cipher_root H, key_check H
)

-- 05 独立单元密钥槽（擦除时置 NULL + status=destroyed；可选外置 KEK 包装）
unit_key(
  u I PRIMARY KEY REFERENCES unit(u),
  algorithm I, status I,
  key_bytes BLOB,          -- 32B DEK（或经可选域 KEK 包装的 40B 槽），销毁后 NULL
  destroyed_s I
)

-- 06 分段认证密文（聊天 ≤4 KiB / 文件 16–64 KiB；负 pos 存放受认证私有元数据帧）
piece(
  u I, pos I, plain_len I, codec I, ciphertext B,
  PRIMARY KEY(u, pos)
) WITHOUT ROWID

-- 07 不可变原件见证（正文、quote_sha256、敏感元数据均在所属加密 unit 内）
witness(
  w I PRIMARY KEY, s I, r I, u I,
  kind I, start_byte I, end_byte I, meta_pos I,
  observed_us I, occurred_from I, occurred_to I,
  legacy_known_s I
)

-- 08 实体身份绑定（有依据、有时间边界）
binding(
  b I PRIMARY KEY, s I, w I,
  subject T, role I, grade I,
  span_w I, valid_from I, valid_to I
)

-- 09 显式权威动作（唯一状态改变入口）
authority_action(
  a I PRIMARY KEY, s I,
  scope K, subject T, key K,
  op I, actor T, authority I,
  policy_w I, basis_w I, value_w I,
  target_a I, valid_from I, valid_to I
)

-- 10 封闭依赖与所有权边
dependency(
  src_kind I, src_id I, dst_kind I, dst_id I, relation I, s I,
  PRIMARY KEY(src_kind, src_id, dst_kind, dst_id, relation)
) WITHOUT ROWID

-- 11 不可逆撤销承诺
revocation(
  v I PRIMARY KEY, s I UNIQUE,
  selector_kind I, selector BLOB,
  base_s I, base_root H,
  plan_hash H, journal_hash H, signer T
)

-- 12 声明式擦除计划与分阶段回执（仅追加，不覆写）
erasure_effect(
  v I, ordinal I, stage I, s I,
  target_kind I, target BLOB,
  operation I, destination K, proof_hash H,
  PRIMARY KEY(v, ordinal, stage)
) WITHOUT ROWID
```

### 3. 消灭永久 Outbox 的三合一机制（防篡改 + O(Δ) 同步 + 擦除可验）
- **规范业务行本身就是事实，不再重复写全量 JSON `transactions` 与 `projection_outbox`**：
  - 每次提交 `s` 对本次新增规范行按 `(table_tag, pk)` 稳定排序算 `delta_root[s]`（RFC 9162 Merkle），再链接入 `chain_root[s]`；
  - `unit.cipher_root` 独立承诺分段密文根，使擦除后销毁 `unit_key.key_bytes` 与 `piece.ciphertext` 时，历史提交链仍完整可验（缺载荷但无有效撤销证明 → 验库必败）；
  - 外部独立信任根保存单调递增的 **Ed25519 撤销日志 + 最新检查点签名**，防止旧库连同旧签名文件一起回滚；
  - **O(Δ) 增量索引同步**：所有可追加表均建 `(s, pk)` 索引，投影只保存自己的 `ProjectionManifest(store_id, input_seq, input_root, revocation_epoch, builder_version)`，按 `WHERE s > :last_s AND s <= :head_s` 增量拉取；内核**零游标、零回写、零 Outbox**。
- **存储放大预期**：在 233.28 MiB 真实正文下，未压缩预算约 **~650–684 MiB（2.8–2.93×）**；若 `piece.codec` 对纯文本启用默认 zstd（本地单用户无选择明文攻击预言机），可进一步压至 **~430–480 MiB（~1.9–2.1×）**，为 `< 3×` 硬门留出充足余量（以 M1 真实迁移实测物理文件 + WAL 为准）。

---

## 三、写入、独立擦除与读披露拓扑

### 1. 三条唯一写原语（彻底消灭 `import-dir` 对 `locate` 隐身）
```rust
commit_revision(source, revision, raw, ownership_map, witnesses, bindings, idempotency) -> CommitReceipt
append_authority(action, verified_basis, expected_head) -> CommitReceipt
revoke(selector, expected_plan_digest) -> RevocationReceipt
```
- **所有**摄入入口（`clip`/`import`/`import-dir`/聊天/媒体）统一走 `commit_revision`：
  - 普通无分段文本由内核按 UTF-8 安全边界自动切出稳定文本 Witness；媒体生成资产 Witness；禁止生成“无 Witness”的孤儿 revision。
  - 聊天/多记录源的 `ownership_map` 强制声明 revision 内全部字节归属（含 header、正文与 `context_meta` 的非连续区间），每条逻辑记录独占随机 256-bit DEK；同一逻辑记录跨 19 个 revision 重复打包时共享同一 `logical_record` 盲标记，**删 1 条精准清理 19 处副本，同 revision 其余 2,208 条完好可读**。
  - `CommitReceipt` 显式区分 `committed_s` 与 `searchable_s`；未追平尾部由查询层有界合并或诚实披露。

### 2. 一次规划的 `ErasurePlan` 与缩窄到末端的披露门控
- **声明式擦除**：`ErasurePlan` 只算 1 次，提交前按 `(base_root, revocation_head)` 做 CAS，状态机严格走 `PLANNED → DENIED（线性化点：外部签名撤销持久化） → KEYS_DESTROYED → PROJECTIONS_PURGED → BACKUPS_SANITIZED → VERIFIED`。不再 3 遍重算闭包，不再硬编码 7 个子系统文件名。
- **缩窄锁区（告别全响应周期死锁）**：
  - 检索、向量扫描、排序、分段解密、组装响应全部在无锁短期快照上执行；
  - 仅在**最末端输出闸门（`final_disclosure`）**短时持共享披露门：复核最新 `revocation_epoch` 与依赖有效性 → 有界 `write + flush` → 立即释放；
  - 撤销发布只需极短独占披露门持久化新禁止代际并递增 `revocation_epoch`。
  - *安全红线*：必须加在**最后一个向调用方吐字节的边界**（避免 Rust 释放后 Python 延迟吐出）。

---

## 四、100% 可删重建投影与统一查询执行器

### 1. 唯一纯状态函数 + 精确状态投影（把 `resolve` 从 12–16s 压回 `< 100ms`）
- 唯一纯函数 `resolve_state(actions, subject, key, valid_at, known_at, policy, deny_set)` 取代 v6 的 4 套状态机与 5 份 `EvolvesReplaces` 实现。
- 状态投影预切不重叠时间片 `state_slice(scope, subject, key, valid_from, valid_to, bundle_id)` + `state_member` + `subject_witness` + `alias_lookup`。
- 当前状态查询变成**单次 B-tree 定位**（`WHERE scope=? AND subject=? AND key=? AND valid_from<=? ORDER BY valid_from DESC LIMIT 1`）+ 按 ID 局部解密支持见证；彻底废除全量扫描 12,950 条加密 `memory_items` 与 56.4 万行 `occurrence_entities`。

### 2. 分段向量投影（新增 100 条不重载 1.67 GiB 基础矩阵）
- 向量投影拆成 `base/<segment_hash>.vec`（每段 ~4,096 行 ≈ 32 MiB）+ `delta/<segment_hash>.vec` + `visibility/<epoch>`：
  - 新增 100 条只写 ~800 KiB 小段，基础段哈希与内存缓存完全复用，全矩阵重载次数 = **0**；
  - 撤销通过 `visibility/<epoch>` 禁止集**立即逻辑生效（0 失效披露）**，后台异步重写受影响段并销毁旧段后才结清物理擦除回执；
  - 首版维持 f32，不提前引入 UDS / mmap / 量化（守住 P5/G6 解封门）。

### 3. 统一 `ReadPlan`（让宿主彻底退出内核 SQL）
- `ReadPlan` 显式携带 `(physical_domain, allowed_ownership_set, capability, valid_at, known_at, end_to_end_budget, external_coverage)`；
- **Scope 过滤前置到 TopK 之前**（彻底修复 `Filter(TopK(all)) ≠ TopK(Filter(all))`）；
- **单次端到端预算规划**（6,000B 真实 UTF-8 帧、3 份原件槽位、冲突原子组、水位必留），宿主只传策略和外部采集水位，**彻底删除宿主适配器里所有直连 SQLite/Outbox/`ATTACH` 内核代码**；
- 响应显式区分 4 类非命中原因：`no_evidence` / `weak_relevance` / `budget_truncated` / `blocked_by_policy_or_conflict`，不再全部揉进单一 `abstain=true`。

---

## 五、极简 Crate 拓扑、防膨胀硬门与 4 里程碑路线

### 1. 4 个生产 Crate + 1 个独立离线迁移 Crate（单向依赖，严禁反向回调）
```text
shilu-core   (≤ 2,500 LOC)  5 原语、纯状态函数、规范编解码、ErasurePlan/ReadPlan
     ↑
shilu-store  (≤ 6,500 LOC)  12 表 canonical.db、分段 AEAD、验库、3 写原语与撤销
     ↑
shilu-read   (≤ 6,000 LOC)  统一查询执行器、词法/精确状态/分段向量投影（实现统一 Projection trait）
     ↑
shilu        (≤ 3,000 LOC)  极简 CLI（≤12 命令）+ MCP（4 读 + 显式 remember）+ 末端披露闸门

shilu-migrate-v6 (≤ 5,000 LOC，独立工具，禁止被生产二进制依赖)
```
- **Commit #1 起强制 CI 架构棘轮**：生产 crate `≤ 4`、规范表 `≤ 12`、生产源码总计 **`≤ 20,000 LOC`**、顶层 CLI 命令 **`≤ 12`**（`init / import / clip / locate / resolve / collect / open / remember / forget / verify / index / serve`）、核心 crate 零 HTTP/LLM/私有路径依赖。

### 2. 四里程碑交付与 5 条可证伪红线门禁

| 里程碑 | 交付内容 | 强制验收门 |
|---|---|---|
| **M1 · 最小内核 + 全量真实影子迁移** | `shilu-core` + `shilu-store` + `shilu-migrate-v6` + 离线验库器，在隔离迁移区迁移全量真实存量语料 | 0 未解释字节/静默丢失；历史 `agent` 替代边单列不升权；`canonical.db` 物理占用 `< 3×` 原始正文；全库离线验库通过 |
| **M2 · 投影执行器 + 5 条破坏性架构红线** | `shilu-read` + `shilu` 极简 CLI/MCP + 5 条独立破坏性门禁 | ① `gate-01-rebuild` 删光投影 0 人工损失/0 复活；② `gate-02-erasure-extension` 新增合成投影不改内核 + 打包与重复单条精准擦除 0 连坐；③ `gate-03-resolve` 真实密文+10×扩容暖态 P95 `<100ms`；④ `gate-04-vector-delta` 基础段+100 条增量 0 全量重载；⑤ `gate-05-host-parity` `import-dir` 100% `locate` 可查 + 宿主 0 内核 SQL 直连 |
| **M3 · 同水位双跑 + 宿主接回 + Tier 0 验收** | v6 与 v7 隔离副本同水位对照（回归归零）；接回宿主适配器并整段删除其存储解释层；断网无模型 180 秒跑通公开 Tier 0 | 回归差异 = 0；宿主零内核 SQLite 直连；公开 Tier 0 180 秒黑盒全通 |
| **M4 · 一次性切唯一写者** | 冻结 v6 写入口 → 排空 → 补尾增量 → v7 验库演练 → 撤 v6 写权并读回 → 启用唯一 v7 写者 → 完整业务周期验证 | PID/SHA/schema/seq/撤销代际读回一致（切换后禁止直接回滚到 v6 主写） |

---
## 六、已冻结的工程边界

1. 在同仓保留维护分支 `v6-maintenance`。新内核从独立空历史分支 `v7-core` 构建，独立构建目录，不切换线上检出。
2. 运行时仅打开 v7。v6 由独立离线工具单向迁移，v1–v5 保持原冻结只读校验器，生产链不依赖旧引擎。
3. 文本分段默认先 zstd 压缩，再用 ChaCha20-Poly1305 认证加密。M1 不接管线上写入或宿主契约。
