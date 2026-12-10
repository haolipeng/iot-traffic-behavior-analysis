---
anchors:
  paths:
    - plugins/mms/plugin/scripts/types.zeek
    - plugins/mms/plugin/scripts/events.zeek
    - plugins/mms/plugin/scripts/pairing.zeek
    - plugins/mms/scripts/pdu_log.zeek
    - plugins/mms/scripts/pdu_read_journal.zeek
    - plugins/mms/scripts/var_access.zeek
    - plugins/goose/scripts/main.zeek
    - plugins/goose/scripts/baseline.zeek
---
# 观测对象与字段

| 对象 | 事实粒度和主要用途 |
| --- | --- |
| [MMS 连接与 PDU](#mms) | 跨日志关联连接、消息、请求和业务结果 |
| [GOOSE 帧与发布源](#goose) | 从一帧保留观察字段以及可选历史成员事实 |

<a id="mms"></a>

### MMS 的连接、调用与业务对象

| 字段或表示 | 产生方与边界 |
| --- | --- |
| `uid`、`id`、`direction` | Zeek 连接身份、端点对和观察方向。源/目的分析需结合方向，缓存使用请求方向。 |
| `pdu_seq`、`invoke_id` | 前者为连接内分配的 PDU 序号。后者取自确认类消息，是一段调用的协议标识，会在不同方向或时点重用。 |
| `request_pdu_seq`、`call_status` | 存在可靠配对时，响应可携带请求序号。`matched`、`unmatched`、`ambiguous` 分别表示唯一匹配、无匹配、同号重叠。 |
| `ObjectName`、`object_path` | BER 中的对象名有 VMD、domain、AA 等作用域。业务明细从 `ObjectName` 投影对象路径和可拆分的 IEC 61850 组件。业务含义需结合现场资料。 |
| `Data`、`AccessResult` | 数据可含标量、数组和结构。读取结果还可携带访问错误。传统明细与可选 JSON 使用各自表示，启用 PDU 投影时数据与结果受保留限制。 |
| ReadJournal 字段 | 请求侧保留日志名、可选范围、变量与开始位置，响应侧写入条目和 `more_follows`。解析器及投影对成员和数据树有边界。 |

`PendingCall` 存在连接的内存状态中，包含请求服务、请求选择和序号，并跟踪同号调用的数量及可能服务；它服务日志关联，随连接清理。日志保留的是被动捕获上的协议事实。详情见 [配对状态](state_machine.md#mms-state)。

<a id="goose"></a>

### GOOSE 帧字段与发布键

| 字段族 | 解释 |
| --- | --- |
| 接收与报文时间 | `ts` 来自 Zeek 网络时间。`timestamp`、`timestamp_quality` 来自有效的报文时间值与质量字节，未取得时留空。 |
| 二层头部及身份 | `src_mac`、`dst_mac` 取自可见二层头部。`eth_type` 为 `0x88b8`。`appid` 为小写十六进制表示，例如 `0x1`。`length` 来自协议头。 |
| 控制块与数据集 | `gocb_ref` 标识发布控制块，`dataset` 标识报文声明的数据集，`go_id` 在值可用时记录。 |
| 状态与配置 | `st_num`、`sq_num` 记录本帧状态号与序列号。`time_allowed_to_live`、`conf_rev`、`num_dat_set_entries` 记录发布者声明的存活时间、配置版本与条目数。`simulation`、`nds_com` 保存对应报文标志。 |
| AllData | `all_data_hash` 对完整 TLV 的原字节求 SHA-256。`all_data_raw_hex` 需要显式启用。由此可比较报文内容，现场信号语义需要额外映射。 |
| 质量和基线事实 | `parse_status`、`parse_error` 先说明字段可用度。`src_mac_seen`、`goose_publisher_seen` 分别表达源地址和发布键是否命中显式配置的集合。 |

发布键使用 `src_mac|appid|gocb_ref`。GoID 与热点统计的时间窗口均不参与此键。保留字符串格式以便重放和人工集合匹配。判定顺序见 [解析与三态规则](rule.md#goose-rules)。
