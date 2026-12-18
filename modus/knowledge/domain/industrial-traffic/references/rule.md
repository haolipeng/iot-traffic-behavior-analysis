---
anchors:
  paths:
    - plugins/mms/plugin/scripts/pairing.zeek
    - plugins/mms/scripts/helper.zeek
    - plugins/mms/scripts/service_baseline.zeek
    - plugins/mms/scripts/service_anomaly.zeek
    - plugins/goose/scripts/parse-quality.zeek
    - plugins/goose/scripts/baseline.zeek
    - plugins/acse/scripts/main.zeek
    - docs/AGENTS.md
    - docs/COMM_TRAFFIC_V1_DESIGN.md
    - docs/ILP_OFFLINE_LEARNING_DESIGN.md
    - docs/FIRST_DEMO_DETECTION_PRIORITY.md
---
# 规则与设计边界

| 要判断什么 | 入口 |
| --- | --- |
| GOOSE 字段是否可用 | [解析质量](#goose-rules) |
| GOOSE 基线字段为什么是 `T`、`F` 或 `-` | [基线比对](#goose-baseline) |
| MMS 怎样配对、标记高危操作，ACSE 何时发 Notice | [MMS 与 ACSE](#mms-rules) |
| 新服务与低频服务怎样判定 | [MMS 服务频率](#mms-frequency) |
| 哪些行为检测已经实现 | [首期行为分析](#design) |

<a id="goose-rules"></a>

### GOOSE 解析质量

Spicy 解码失败时直接记录 `failed`。错误文本符合截断特征时，原因记作 `truncated_packet`，其余记作 `malformed_asn1`。完整解码的帧按以下顺序判断，命中第一项即得到结果。

| 条件 | `parse_status` / `parse_error` |
| --- | --- |
| 缺少源或目的 MAC、APPID、GoCBRef、状态号或序列号 | `failed` / `missing_required_field` |
| 缺少 AllData | `partial` / `missing_all_data` |
| Spicy 报告可恢复警告 | `partial` / 警告类型 |
| 缺少 DataSet、配置版本或条目数 | `partial` / `missing_required_field` |
| 以上情况均未出现 | `ok` / `none` |

未携带时间戳或 GoID 只影响对应可选字段。

<a id="goose-baseline"></a>

### GOOSE 基线比对

`goose_baseline_loaded` 默认关闭。开启后，脚本对两列分别判断查询条件。

| 日志字段 | 何时查询 |
| --- | --- |
| `src_mac_seen` | 能取得源 MAC。即使解析失败，这列仍可查询。 |
| `goose_publisher_seen` | 解析未失败，且源 MAC、APPID 和 GoCBRef 均可用。 |

发布源键的格式为 `src_mac|appid|gocb_ref`。`T` 表示命中，`F` 表示已比较但未命中，`-` 表示未比较或缺少输入。加载空集合后，只要满足查询条件，结果就是 `F`。回放对照见[人工集合核对](modules/behavior-evidence.md#goose-baseline-replay)。

<a id="mms-rules"></a>

### MMS 配对、风险标记与 ACSE Notice

MMS 请求与响应按同一连接、相反方向和调用号关联。确认响应还要匹配服务类型，确认错误可用调用号回查请求。同方向复用未结束的调用号时，关联保持不确定，直到相关调用耗尽。读取响应时以 `call_status` 判断能否回查请求。

`is_high_risk_operation` 依据 `mms_high_risk_operations` 中的操作名计算，例如 `write` 或 `file_open`。

ACSE 对 AARE 和 ABRT 中的认证失败更新连接摘要。未命中忽略规则的事件按发起端 IP 计数。默认周期为 30 分钟，阈值为 30，触发阈值时发出 `acse::Password_Guessing` Notice。

<a id="mms-frequency"></a>

### MMS 服务频率

按 TCP 方向和服务名分组，分母为所有连接中两个方向的有效业务 PDU 总数。服务名为空、`-` 或 `unknown` 的记录不计入分子或分母。基线计数为零的组合触发 `mms::New_Service`，已有组合的占比小于或等于 `mms::service_frequency_threshold` 时触发 `mms::Rare_Service`，默认阈值为 0.005。检测模式下基线为空会报错退出。

告警按类型、源和目的 IP、方向、服务名抑制重复通知。`mms::service_frequency_suppress_for` 默认 30 秒，设为零可关闭抑制。见[离线学习与核对](modules/behavior-evidence.md#mms-frequency)。

<a id="design"></a>

### 首期行为分析的实现范围

| 状态 | 能力 |
| --- | --- |
| 已实现并有回放用例 | MMS 与 GOOSE 协议日志、GOOSE 人工基线查询与三态字段、MMS 服务频率离线学习与 Notice。 |
| 已实现 | MMS 高危操作标记和独立 ACSE Notice。ACSE 阈值仍缺本轮回放证据。 |
| 设计中 | 通用行为引擎的自动历史学习、`baseline.json` 加载、MMS 通信对比对。首批目标包括发现未知发布源、未知通信对和窗口内的新目标。 |
| 设计中 | `traffic_window.log`、`behavior_alert.log`、跨来源告警去重、Suricata 联调、统一告警中心和 ILP 离线学习。 |

首期以镜像流量和可选人工数据为输入。客户不提供 SCD/CID，配置映射、信号语义、RCB/BRCB/URCB 检测与 GOOSE VLAN 优先级异常属于后续范围。现场部署、误报率与外部系统交接仍需运行证据。
