# M4-A1 离线 CLI 对接

所有命令都用同一对 `--db PATH --trust DIR`。全局 `--allow ns1,ns2` 放在子命令之前，默认 `file,clip`。宿主负责授权、分批、编码及输入文件的保管。Rust 进程不调用模型或网络。下面用合成数据演示一个新库中的一条记录。

```sh
umask 077
work=$(mktemp -d)
shilu() { target/release/shilu --db "$work/store.db" --trust "$work/trust" --allow notes "$@"; }
shilu init
shilu import --jsonl - <<'JSONL'
{"namespace":"notes","source":"room-8/msg-1","version":"1","logical":"msg-1","family":"room-8","access":"local","format":1,"kind":1,"text":"火星Rust航行","observed_us":12,"occurred_from":8,"occurred_to":10,"private_meta":{"origin_channel":"chat","date_precision":"second","event_thread":"room-8"},"bindings":[{"subject":"甲","role":1,"grade":2,"valid_from":8,"valid_to":20},{"subject":"乙"}],"idempotency_key":"msg-1/v1"}
JSONL
shilu locate 火星Rust
shilu locate --json '{"anchor_kind":"event_thread","anchor_value":"room-8","valid_at":9}'
shilu open 1 --offset 0 --length 16
shilu verify
```

## import --jsonl PATH

`-` 读取标准输入。每行一个 UTF-8 JSON 对象。与位置文件、`--dir`、`--source`、`--namespace` 互斥。空输入、空行、空正文、未知字段或写入冲突均拒绝。整份输入在内存中解析，适合按需分成小批。

* 每行一个修订。SDK 写入使用 `auto_parent=true`，未指定父修订时可关联同源前序。单条文本形式必填非空字符串 `namespace`、`source` 和 `text`。字符串 `version` 默认取原始正文 SHA-256 小写十六进制，`access` 默认 `local`，单条形式 `logical` 默认 `source`，`family` 默认 `logical`。整数 `format`、`kind` 默认为 1。
* 时间均为整数微秒。观察时间默认 0，发生区间和绑定有效期上下界可省略或为 null。绑定需非空 `subject`，整数 `role`、`grade` 默认 1。绑定与时间复制到每段 Witness。`private_meta` 为可选 JSON 值，原件放入加密私有帧。白名单字段生成可重建的来源、时钟和[协议锚点索引](MCP_AND_CLI.md#exact-protocol-links-and-clocks)。
* 也可以把单条正文字段替换成非空 `records` 数组。数组各项分别给出 `text`、`logical` 及可选的 `family`、`kind`、时间、绑定、私有元数据。修订的正文按数组顺序无分隔拼接。每项独享 Unit 和 32 字节 DEK。不同记录要用不同 logical，同一命名空间的同一 logical 会一起擦除。每条正文按不超过 4096 字节的 UTF-8 边界切分。
* 可选非空字符串 `idempotency_key` 在命名空间内唯一。缺省使用命名空间、来源与版本。不同键也须满足来源版本唯一。相同键与规范化请求重放返回原 Witness ID，换批、重排或同一批内重复都可去重。键相同但内容变化或旧回执涉及已擦除记录时拒绝。
* 每个新增修订占一个规范序号，整份输入共用一次事务提交和一次签名检查点。索引随后增量同步。若提交后同步或输出失败，重放原输入即可。只消费退出码为零的完整输出。

```json
{"committed_s":1,"searchable_s":1,"inserted":1,"skipped_idempotent":0,"witness_ids":[1],"logical_tags":["<64 hex>"]}
```

`inserted` 和 `skipped_idempotent` 按输入行计。两个数组按输入顺序展平，重放行保留原 ID。每个 Unit 一个 `logical_tags` 元素，可直接交给 `forget --logical TAG` 预览，核对计划后加 `--expected DIGEST` 执行。`committed_s` 是这批涉及的最大提交序号，`searchable_s` 是文本索引水位。

## 单文档快照

PDF 和 PPTX 可用单行 `mode="document"`，不接受自定义 `parent_r` 或
`idempotency_key`。所有块的 `logical` 均等于 `source`。解析器读取文件时默认用
规范路径摘要，字节流没有路径，跨修订时调用者应传入稳定的 `source`。不要把
scope、页码、分块位置或内容摘要拼进这两个标识。

```json
{"mode":"document","namespace":"file","source":"manual.pdf","records":[{"logical":"manual.pdf","text":"ABC"},{"logical":"manual.pdf","text":"DEF"}]}
```

快照指纹包括有序分块及元数据，父修订取实际头。连续相同快照重放原回执，
重分页和 A → B → A 均生成子修订。普通 JSONL 仍按原幂等键校验。
