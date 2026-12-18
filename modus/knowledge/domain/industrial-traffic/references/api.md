---
anchors:
  paths:
    - plugins/goose/analyzer/goose.evt
    - plugins/goose/scripts/main.zeek
    - plugins/mms/plugin/scripts/events.zeek
    - plugins/mms/scripts/main.zeek
    - plugins/mms/scripts/pdu_log.zeek
    - plugins/mms/scripts/service_anomaly.zeek
    - plugins/mms/scripts/parse_status.zeek
    - plugins/acse/scripts/main.zeek
---
# 输入、事件与日志契约

| 入口 | 输出 |
| --- | --- |
| [TCP 连接与 MMS 事件](#mms) | 会话摘要、操作明细、可选 PDU JSON 和服务频率告警 |
| [GOOSE 帧事件](#goose) | 正常或解码失败的帧记录 |
| [Zeek 运行入口](#run) | 离线回放和在线采集共用协议脚本 |

<a id="mms"></a>

### TCP/102 与 MMS 日志

Zeek 在 TCP/102 上接入 TPKT。MMS 插件收到并解码上层载荷后发出 `mms::mms_pdu`，包含连接、方向和 PDU。各日志的写入时点不同。

| 输出 | 写入时点 |
| --- | --- |
| `mms.log` | 有 MMS 摘要状态的连接被移除时。 |
| 名称、变量、变量列表、属性和文件明细 | 相应业务事件到达时，可能早于连接移除。 |
| `notice.log` | 加载[服务频率基线](modules/behavior-evidence.md#mms-frequency)后，由 `mms::mms_pdu` 独立判断新服务或低频服务，无需开启逐报文日志。 |
| `mms_pdu.log` | `mms::log_pdu=T` 时，`pdu_decoded` 追加 JSON 行，未配对的 PDU 也可记录。 |

`mms::log_pdu` 默认关闭。解析异常可先在 `weird.log` 定位。启用解析状态脚本后，MMS 分析器异常如能关联到已有会话摘要，会更新摘要。其他识别出的异常写入 `mms_parse_status.log`。如果有 PRES 日志却找不到 MMS 摘要或明细，从[上层载荷交接](downstream.md)继续排查。

<a id="goose"></a>

### 二层帧事件与 GOOSE 日志

Ethernet 或 VLAN 解复用器把 `0x88b8` 帧交给 Spicy。`goose_packet` 携带解码字段、二层元数据和可恢复警告，`goose_packet_error` 携带可读取的头信息与异常文本。两条路径都写入 `goose.log`。读取方可根据[解析质量规则](rule.md#goose-rules)判断哪些字段适合使用。

<a id="run"></a>

### Zeek 运行入口

离线回放和在线采集使用同一套协议输出。运行参数、容器站点策略和按次回放目录见[容器与站点策略](infrastructure.md#container)。
