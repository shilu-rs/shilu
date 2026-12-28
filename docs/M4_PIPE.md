# M4-A1 离线 CLI 对接

所有命令都用同一对 `--db PATH --trust DIR`。全局 `--allow ns1,ns2` 放在子命令之前，默认 `file,clip`。宿主负责授权、分批、编码及输入文件的保管。Rust 进程不调用模型或网络。下面用合成数据演示一个新库中的一条记录。

```sh
umask 077
work=$(mktemp -d)
shilu() { target/release/shilu --db "$work/store.db" --trust "$work/trust" --allow notes "$@"; }
shilu init
shilu import --jsonl - <<'JSONL'
{"namespace":"notes","source":"room-8/msg-1","version":"1","logical":"msg-1","family":"room-8","access":"local","format":1,"kind":1,"text":"火星Rust航行","observed_us":12,"occurred_from":8,"occurred_to":10,"private_meta":{"origin":"demo"},"bindings":[{"subject":"甲","role":1,"grade":2,"valid_from":8,"valid_to":20},{"subject":"乙"}],"idempotency_key":"msg-1/v1"}
JSONL
shilu locate 火星Rust
shilu index --pending-vectors --vector-profile demo-v1
shilu open 1 --offset 0 --length 16
printf '%s\n' '{"witness_id":1,"vector":[0.25,-0.75]}' > "$work/vectors.jsonl"
shilu index --vectors "$work/vectors.jsonl" --vector-profile demo-v1
shilu index --pending-vectors --vector-profile demo-v1
shilu locate --json '{"vector":[0.25,-0.75]}'
shilu verify
```

## import --jsonl PATH

`-` 读取标准输入。每行一个 UTF-8 JSON 对象。与位置文件、`--dir`、`--source`、`--namespace` 互斥。空输入、空行、空正文、未知字段或写入冲突均拒绝。整份输入在内存中解析，适合按需分成小批。

* 每行一个修订。SDK 写入使用 `auto_parent=true`，未指定父修订时可关联同源前序。单条文本形式必填非空字符串 `namespace`、`source` 和 `text`。字符串 `version` 默认取原始正文 SHA-256 小写十六进制，`access` 默认 `local`，单条形式 `logical` 默认 `source`，`family` 默认 `logical`。整数 `format`、`kind` 默认为 1。
* 时间均为整数微秒。观察时间默认 0，发生区间和绑定有效期上下界可省略或为 null。绑定需非空 `subject`，整数 `role`、`grade` 默认 1。绑定与时间复制到每段 Witness。`private_meta` 为可选 JSON 值，仅放入加密私有帧。
* 也可以把单条正文字段替换成非空 `records` 数组。数组各项分别给出 `text`、`logical` 及可选的 `family`、`kind`、时间、绑定、私有元数据。修订的正文按数组顺序无分隔拼接。每项独享 Unit 和 32 字节 DEK。不同记录要用不同 logical，同一命名空间的同一 logical 会一起擦除。每条正文按不超过 4096 字节的 UTF-8 边界切分。
* 可选非空字符串 `idempotency_key` 在命名空间内唯一。缺省使用命名空间、来源与版本。不同键也须满足来源版本唯一。相同键与规范化请求重放返回原 Witness ID，换批、重排或同一批内重复都可去重。键相同但内容变化或旧回执涉及已擦除记录时拒绝。
* 每个新增修订占一个规范序号，整份输入共用一次事务提交和一次签名检查点。索引随后增量同步。若提交后同步或输出失败，重放原输入即可。只消费退出码为零的完整输出。

```json
{"committed_s":1,"searchable_s":1,"inserted":1,"skipped_idempotent":0,"witness_ids":[1],"logical_tags":["<64 hex>"]}
```

`inserted` 和 `skipped_idempotent` 按输入行计。两个数组按输入顺序展平，重放行保留原 ID。每个 Unit 一个 `logical_tags` 元素，可直接交给 `forget --logical TAG` 预览，核对计划后加 `--expected DIGEST` 执行。`committed_s` 是这批涉及的最大提交序号，`searchable_s` 是文本索引水位。

## index --pending-vectors 与 index --vectors PATH

1. `index --pending-vectors [--limit N] [--vector-profile NAME]` 只读，逐行输出未覆盖且当前可见的 Witness，空集输出零字节。每行示例如下。

   ```json
   {"witness_id":1,"kind":1,"start_byte":0,"end_byte":16,"offset":0,"length":16,"revocation_epoch":0}
   ```

   `[start_byte,end_byte)` 相对修订原文，`offset` 与 `length` 相对 Witness，单位为字节。按相同授权调用 `open ID --offset N --length L` 取证，长文本按返回的字节数分页，必要时缩小范围并拼接解码 `bytes_hex`。清单不输出正文。只允许 `local` 和已授权命名空间，每行输出前重验最新水位与撤销代际。若索引落后先运行普通 `index` 再重拉。
2. 宿主按 Witness 编码，写入 UTF-8 JSONL，每行形如 `{"witness_id":1,"vector":[0.25,-0.75]}`。用 `index --vectors PATH [--vector-profile NAME]` 追加，PATH 也接受 `-`。每批 ID 不得重复。维度为 1 至 65536，所有元素必须是有限 f32。首次创建时固定维度和 profile，名称按 UTF-8 做 SHA-256，省略时沿用现有 profile 或首次默认 `default`。建议两步显式传入同一个名称。已有 profile 或维度不匹配、跨域、未授权或已撤销的 Witness 均拒绝。
3. 输出单行 `{"inserted":1,"skipped_idempotent":0,"searchable_s":1}`。已有向量按 Witness ID 跳过，不替换。每次非空增量只新增一个 `vector/delta/<sha256>.vec`，原子发布清单。清单中的覆盖区间可包含缺口，继续拉取直到无待编码项。已建向量索引在纯撤销等操作后可提交空文件对齐水位。向量查询要求水位一致。
4. 新清单带覆盖区间，追加和清单查询无需载入基础向量。旧版无覆盖区间的清单需读取归属帧并跳过 f32 区，下一次成功追加会保存覆盖区间。正常向量检索仍在打开时校验完整段哈希。擦除由既有托管流程清除受影响段中的归属。并行使用 Rust 构建器时，外部追加后须重新打开旧的写入实例。
