# M1 磁盘格式与验收边界

## 数据与编码

唯一格式定义在 [schema.sql](../crates/shilu-store/src/schema.sql)。启动时校验 SQLite application_id、user_version、建表与索引定义、库身份、域和外部水位。普通库以回滚日志模式运行，启用 FULL 同步和 secure_delete。首次离线导入在独占事务中写入，插入 batch 后、提交前集中执行 foreign_key_check。普通写入保留逐语句外键检查。

Wire 的整数和长度均为 8 字节大端有符号数。变长字段带长度，负长度和越界一律拒绝。规范行以表序号开头，列按 schema 顺序，类型字节 0、1、2、3 分别表示 NULL、整数、UTF-8、二进制。批次叶子依次来自 revision、unit、witness、binding、authority_action、dependency、revocation、erasure_effect，各表按完整主键顺序排列。RFC 9162 叶子前缀 0，内部节点前缀 1，空树取空串的 SHA-256。批次承诺覆盖前根、序号、时刻、操作、幂等摘要、请求摘要、叶子数和根。

每个物理 Unit 使用独立的系统随机 32 字节 DEK。算法 1 使用 ChaCha20-Poly1305，codec 1 使用 zstd 级别 4。每个 DEK 只写一次，nonce 由 4 个零字节和 8 字节有符号分段位置组成。认证附加数据包含版本、库身份、单元号、位置、明文长度和 codec。正文从 0 开始，普通文本每段 4096 字节，其他载荷和元数据每段最多 65536 字节。负位置由小到大拼接元数据，内含帧版本、原始区间、按见证序排列的引文 SHA-256 以及私有来源记录。密文根覆盖每段的位置、长度、codec 和认证密文。DEK 校验和与密文根留在不可变行中。NULL 密钥与已删除的分段必须同时匹配签名撤销、完整计划和六阶段回执。

source、logical_record、family、subject、actor 使用独立标签的 HMAC-SHA-256。迁移的逻辑身份由命名空间、record_id 和 quote_sha256 共同决定。每段引文和 context_meta 均校验原摘要，按原始位置排序。区间前的分隔与头部随该段归属，最后一段接收尾部。不同记录的显式区间重叠、未覆盖的字节、缺失见证、无法归属的锚点或绑定都会中止。锚点作为独立见证与原始出现共用本记录的 DEK。旧源、修订、收据和载荷承诺保存在首次关联单元的私有帧中。销毁该单元也会销毁这份私有来源说明，其他单元仍保有独立引文和坐标。

迁移保留每笔已支持 v6 记录的原序号、行序号、类型和字段。私有帧使用 [专用二进制字典](../crates/shilu-migrate-v6/src/pack.rs)，编码时逐行解码比对。每个源修订保留父链，媒体清单生成资产见证。实体、别名、记忆条目、边和观察记录作为单独来源保留。实体绑定的 span_w 指向原锚点，记忆条目的 subject_key 增加角色 3 的绑定。依赖按物理单元去重，原始证据边仍在私有帧。agent 替代边仅保留历史见证。仅显式 owner slot 产生权威动作，反馈记录保留为见证。非空治理覆盖见 [合成测试](../crates/shilu-migrate-v6/tests/fixtures/governance_cases.rs)。

## 离线迁移与核验

输入目录必须是稳定的只读快照，包含 ledger.db、ledger.db.authority.pub、ledger.db.revocations.json、case_skills_v2.db 和 asset_path_cache.db。禁止直接用 immutable 标志打开正在变化的源库。快照需要在 WAL 为空且无写入时复制，或由上游提供一致性备份。迁移器拒绝含 WAL 或回滚日志的快照，校验指定的 v6 身份、检查点、交易根、签名撤销水位以及所有存活载荷。v6 保留旧版交易摘要里的 schema_version 5。未知表、无法解释的引用和不能安全重放的外部撤销条目会导致失败。产物在全部验库和签名证明成功前应保持隔离。

```sh
target/release/shilu-migrate-v6 --input "$snapshot" --output "$shadow" \
  --store-id "$store_id" --seq "$tx_seq" --root "$tx_root" \
  --managed "$managed" --asset-root "$allowed_root"
target/release/shilu --db "$shadow/canonical.db" --trust "$shadow/trust" \
  verify --proof "$shadow/MIGRATION_PROOF.json"
python3 scripts/shadow_erasure.py "$shadow"
```

输出目录需预先创建且仅限当前用户访问。可重复指定授权的 asset-root。媒体可访问性统计只检查受管路径或授权缓存路径的文件能否打开且长度相符，媒体清单本身经过完整载荷和摘要核验。没有读取完整外部媒体做逐文件复哈希。脚本只对新建的 pack 与 repeat 副本执行破坏性检查，保留原影子库。分别验证打包同组其他记录仍可读、跨修订同逻辑记录均已撤销。

签名证明用独立影子公钥核验。验签消息由 ASCII 前缀 proof/v7、v7 链根、按键排序紧凑 JSON 的 proof 字段 SHA-256 组成。报告同时披露数据库、WAL、信任文件长度和文件系统已分配块，容量比分母为本次解密输入字节数 `legacy_decrypted`，为零时比值和阈值结论为 null。投影、备份和峰值另计。基线库中按单元号计算的原文与私有帧摘要树在写前和验库解密后必须相同。

## 信任与恢复

trust 目录独立于数据库备份保存。public、checkpoint、waterline 和 journal 供验库，seed 与 blind 仅写入时需要。每次检查点发布都追加一个水位摘要。完整验库从创世根重算所有水位并验证 Ed25519 最新检查点、撤销链、计划成员、密钥状态和全部存活引文。仅恢复旧 DB 或同时恢复旧签名与旧日志都会被保留的最新水位拒绝。若有人能同时回滚整个外部信任根或取得签名私钥，本地文件无法独立证明最新性。上线前应把最新水位置于独立保护的持久介质。

撤销按逻辑记录扩展到所有副本，并沿所有权与证据依赖传播。签名禁止记录落盘为拒读生效点。M1 尚无受管投影或备份，回执显式标记空集合。外部快照、文件系统历史块及已发送的字节不受本地擦除控制。若在签名禁止落盘、SQLite 提交和检查点发布之间中断，水位不一致会拒绝打开。历史 M1 阶段未自动修复跨文件崩溃窗口。现行 CLI 的 `index --recover` 可完成已识别的签名擦除或追加转换，随后须验库。密钥槽默认以原始 DEK 形式驻留本地数据库，必须保护数据库文件及独立密钥目录。
