# 通信关系与流量异常第一版设计

## 1. 目标

通信关系与流量异常第一版用于建立 MMS/GOOSE 行为告警所需的基线、日志、窗口统计事实，并输出首期通信关系和流量阈值类行为告警。

本文档不定义 MMS/GOOSE 协议解析细节。MMS 解析、操作枚举、错误码和 `mms.log` 基础字段契约以 `MMS_PLUGIN_V1_DESIGN.md` 为准；本文档只定义通信关系基线、基线比对事实字段和窗口统计如何消费这些协议事件。

第一版重点打通：

```text
baseline.json 结构定义
人工样例基线
Zeek 加载 baseline.json
mms.log / goose.log 输出基线比对事实字段
traffic_window.log 输出窗口统计事实
behavior_alert.log 输出通信关系和流量阈值类行为告警
```

第二版再从历史 `goose.log`、`mms.log`、`traffic_window.log` 自动生成 `baseline.json`，并扩展更细粒度的行为检测能力。

## 2. 范围边界

第一版实现：

- 定义 `baseline.json` 结构。
- 准备少量人工样例基线。
- Zeek 脚本加载 `baseline.json`。
- 在 `goose.log` 中输出 GOOSE 基线比对事实字段。
- 在 `mms.log` 中输出 MMS 基线比对事实字段。
- 输出 `traffic_window.log`，记录窗口统计事实。
- `traffic_window.log` 使用 `global`、`protocol`、`src` 三个统计粒度。
- 输出 `behavior_alert.log`，记录通信关系基线类和流量阈值类行为告警。

第一版不实现：

- 不做完整基线生成脚本。
- 不输出 `src_dst`、对象、APPID/GoCBRef 等更细窗口粒度。
- 不依赖 SCD/CID、设备资产清单、信号点表或人工业务语义映射。
- 不记录或检测 GOOSE VLAN ID / priority。
- 不做 MMS Select/Operate 时序异常。
- 不做 GOOSE stNum/sqNum 序列异常。
- 不做 GOOSE AllData 业务语义异常。
- 不做 GOOSE dataset/confRev 变化异常。
- 不做 simulation/ndsCom 历史分布异常；GOOSE V1 不采集 test 字段。
- 不输出 Zeek Notice。

## 3. 基线策略

第一版采用方案 A+：

```text
第一版先定义 baseline.json 结构。
同时准备少量人工样例基线。
不做完整基线生成脚本。
但在文档中明确第二版基线生成脚本的输入和输出。
```

第一版目标：

- 定 `baseline.json` 结构。
- Zeek 能加载 `baseline.json`。
- 日志里能输出基线比对所需字段。
- `traffic_window.log` 能输出窗口统计事实。
- `behavior_alert.log` 能输出首期通信关系和流量阈值类行为告警。

第二版目标：

- 从历史 `goose.log`、`mms.log`、`traffic_window.log` 自动生成 `baseline.json`。
- 扩展更细粒度的行为告警，例如时序异常、序列异常、配置变化异常和更细粒度窗口统计。

## 4. baseline.json 第一版内容

`baseline.json` 第一版包含 5 类内容：

```text
known_src_ips
known_src_macs
known_mms_pairs
known_goose_publishers
traffic_thresholds
```

不包含：

```text
设备角色
资产名称
IED 名称
间隔
SCD/CID 推导关系
GOOSE VLAN ID
GOOSE priority
AllData 业务语义映射
```

## 5. 地址集合

源 IP/MAC 按协议区分。

建议结构：

```json
{
  "known_src_ips": {
    "mms": [
      "10.0.0.10"
    ]
  },
  "known_src_macs": {
    "mms": [
      "00:11:22:33:44:55"
    ],
    "goose": [
      "aa:bb:cc:dd:ee:ff"
    ]
  }
}
```

说明：

- GOOSE 不放 `src_ip`，因为 GOOSE 是二层协议。
- MMS 同时支持 `src_ip` 和 `src_mac`。

## 6. MMS 通信关系基线

本节基于 `MMS_PLUGIN_V1_DESIGN.md` 输出的 `mms.log` 事件字段进行通信关系基线比对，不重新定义 MMS 协议解析逻辑。

`known_mms_pairs` 使用完整四元组：

```text
src_ip + dst_ip + src_mac + dst_mac
```

建议结构：

```json
{
  "known_mms_pairs": [
    {
      "src_ip": "10.0.0.10",
      "dst_ip": "10.0.0.21",
      "src_mac": "00:11:22:33:44:55",
      "dst_mac": "00:11:22:33:44:66"
    }
  ]
}
```

第一版日志事实字段保留两层判断口径：

```text
mms_ip_pair_seen
  src_ip + dst_ip 是否历史出现。

mms_full_pair_seen
  src_ip + dst_ip + src_mac + dst_mac 是否历史出现。
```

## 7. GOOSE 发布源基线

`known_goose_publishers` 的 key 固定为：

```text
src_mac + appid + gocb_ref
```

同时保存 `dataset` 和 `conf_rev`，但它们不作为 key。

第一版只检测发布源 key 是否历史见过，不检测同一发布源下的 `dataset` 或 `conf_rev` 变化。

建议结构：

```json
{
  "known_goose_publishers": [
    {
      "src_mac": "aa:bb:cc:dd:ee:ff",
      "appid": "0x1001",
      "gocb_ref": "LD0/LLN0$GO$gcb01",
      "dataset": "LD0/LLN0$ds1",
      "conf_rev": 1
    }
  ]
}
```

## 8. 流量阈值基线

`traffic_thresholds` 使用：

```text
default + per_src_ip + per_src_mac
```

第一版必须支持 `default`、`per_src_ip` 和 `per_src_mac` 加载，并基于阈值输出流量类行为告警。

阈值选择优先级：

```text
MMS：
  per_src_ip > per_src_mac > default

GOOSE：
  per_src_mac > default
```

建议结构：

```json
{
  "traffic_thresholds": {
    "window_seconds": 60,
    "default": {
      "mms_packets_per_window": 1000,
      "goose_packets_per_window": 5000,
      "total_packets_per_window": 8000,
      "total_bytes_per_window": 5242880,
      "mms_connections_per_src_per_window": 20,
      "high_risk_mms_ops_per_window": 5,
      "new_targets_per_src_per_window": 3,
      "unknown_src_packets_per_window": 200
    },
    "per_src_ip": {
      "10.0.0.10": {
        "mms_packets_per_window": 2000,
        "mms_connections_per_src_per_window": 40
      }
    },
    "per_src_mac": {
      "aa:bb:cc:dd:ee:ff": {
        "goose_packets_per_window": 10000
      }
    }
  }
}
```

## 9. baseline.json 示例

```json
{
  "known_src_ips": {
    "mms": [
      "10.0.0.10"
    ]
  },
  "known_src_macs": {
    "mms": [
      "00:11:22:33:44:55"
    ],
    "goose": [
      "aa:bb:cc:dd:ee:ff"
    ]
  },
  "known_mms_pairs": [
    {
      "src_ip": "10.0.0.10",
      "dst_ip": "10.0.0.21",
      "src_mac": "00:11:22:33:44:55",
      "dst_mac": "00:11:22:33:44:66"
    }
  ],
  "known_goose_publishers": [
    {
      "src_mac": "aa:bb:cc:dd:ee:ff",
      "appid": "0x1001",
      "gocb_ref": "LD0/LLN0$GO$gcb01",
      "dataset": "LD0/LLN0$ds1",
      "conf_rev": 1
    }
  ],
  "traffic_thresholds": {
    "window_seconds": 60,
    "default": {
      "mms_packets_per_window": 1000,
      "goose_packets_per_window": 5000,
      "total_packets_per_window": 8000,
      "total_bytes_per_window": 5242880,
      "mms_connections_per_src_per_window": 20,
      "high_risk_mms_ops_per_window": 5,
      "new_targets_per_src_per_window": 3,
      "unknown_src_packets_per_window": 200
    },
    "per_src_ip": {},
    "per_src_mac": {}
  }
}
```

## 10. 基线比对事实字段

基线比对事实字段表示当前事件是否已执行历史基线比对，以及比对后是否命中。

这些字段使用三态语义，只表示基线比对事实，不代表告警结论：

```text
T
  已执行基线比对，且命中历史基线。

F
  已执行基线比对，但未命中历史基线。

-
  未执行基线比对、不满足匹配前置条件，或当前基线未加载。
```

后续 unknown 类告警只消费 `F`，不能把 `-` 当作未知或未命中。

### 10.1 goose.log

以下字段不是 GOOSE 协议解析结果，而是通信关系/基线比对模块基于 GOOSE 解析字段补充的事实字段。

`goose.log` 第一版增加：

```text
src_mac_seen
goose_publisher_seen
```

含义：

```text
src_mac_seen
  当前 src_mac 是否存在于 baseline.known_src_macs.goose。未加载基线或缺少 src_mac 时为 `-`。

goose_publisher_seen
  当前 src_mac + appid + gocb_ref 是否存在于 baseline.known_goose_publishers。未加载基线或不满足发布源匹配前置条件时为 `-`。
```

### 10.2 mms.log

`mms.log` 第一版增加：

```text
src_ip_seen
src_mac_seen
mms_ip_pair_seen
mms_full_pair_seen
```

含义：

```text
src_ip_seen
  当前 MMS 源 IP 是否存在于 baseline.known_src_ips.mms。未加载基线或缺少 src_ip 时为 `-`。

src_mac_seen
  当前 MMS 源 MAC 是否存在于 baseline.known_src_macs.mms。未加载基线或缺少 src_mac 时为 `-`。

mms_ip_pair_seen
  当前 src_ip + dst_ip 是否在历史 MMS IP 通信对中出现。未加载基线或缺少 IP pair 必需字段时为 `-`。

mms_full_pair_seen
  当前 src_ip + dst_ip + src_mac + dst_mac 是否在历史 MMS 完整通信对中出现。未加载基线或缺少 full pair 必需字段时为 `-`。
```

### 10.3 traffic_window.log

`traffic_window.log` 第一版增加：

```text
src_seen
```

只在 `scope=src` 时有意义。

MMS 源行：

```text
只要 src_ip 或 src_mac 任一历史见过，则 src_seen=T。
```

GOOSE 源行：

```text
src_seen = src_mac 是否存在于 baseline.known_src_macs.goose。
```

## 11. traffic_window.log

`traffic_window.log` 第一版采用方案 B 简化版。

输出 3 个粒度：

```text
global
protocol
src
```

暂不输出：

```text
src_dst
object
appid/gocb_ref
```

建议字段：

```text
ts
window_start
window_end
window_seconds
scope
protocol
src_ip
src_mac
src_seen
packet_count
byte_count
conn_count
mms_packet_count
goose_packet_count
mms_operation_count
high_risk_mms_operation_count
new_target_count
parse_error_count
```

字段说明：

- `scope`：`global`、`protocol` 或 `src`。
- `protocol`：`mms`、`goose` 或空。
- `src_ip` / `src_mac`：仅在 `scope=src` 时按协议可用字段填充。
- `src_seen`：仅在 `scope=src` 时有意义。
- `conn_count`：MMS TCP/102 连接或会话数量，按 Zeek connection `uid` 去重；GOOSE 行固定为 0，表示不适用；`global` 行只汇总 MMS 连接数。
- `new_target_count`：MMS 下表示当前窗口内同一源访问的历史未见目标去重数量，历史目标集合从 `baseline.known_mms_pairs` 按源推导；GOOSE 行固定为 0。
- `parse_error_count`：当前窗口内 `parse_status != ok` 的事件数量。这里的 error 是宽口径窗口统计，包含 `partial`、`failed`，不等同于协议完全解析失败。

字段填充规则：

```text
global 行：
  protocol/src_ip/src_mac 为空，记录全局统计。

protocol 行：
  protocol=mms 或 goose，src_ip/src_mac 为空。

src 行：
  MMS 优先填写 src_ip + src_mac。
  GOOSE 只有 src_mac。
```

## 12. 高危 MMS 操作集合

第一版窗口统计需要识别高危 MMS 操作次数，并可基于 `high_risk_mms_ops_per_window` 输出流量阈值类告警。

高危 MMS 操作集合的权威定义在 `MMS_PLUGIN_V1_DESIGN.md`。本模块只消费 `mms.log.is_high_risk_operation`，用于统计 `high_risk_mms_operation_count`。

`high_risk_mms_operation_count` 只统计 `mms.log.is_high_risk_operation=true` 的事件，其覆盖范围受 MMS 插件当前 `operation` 映射能力限制。

## 13. behavior_alert.log

第一版新增统一行为告警日志 `behavior_alert.log`，用于输出通信关系基线类和流量阈值类告警。

第一版只写自定义日志，不使用 Zeek Notice。

建议日志流：

```text
IEC61850::BehaviorAlert::LOG
```

建议字段：

```text
ts
alert_id
alert_category
alert_type
severity
protocol
src_ip
dst_ip
src_mac
dst_mac
appid
gocb_ref
window_start
window_end
threshold_name
threshold_value
observed_value
baseline_key
description
```

字段说明：

- `alert_id`：窗口级告警实例唯一标识，建议使用 `hash(window_start + alert_type + protocol + baseline_key)`；实现初期也可使用可读拼接 `window_start|alert_type|protocol|baseline_key`。
- `alert_category`：`communication_baseline` 或 `traffic_threshold`。
- `alert_type`：具体告警类型。
- `severity`：第一版固定为 `medium`，不做动态风险评分。
- `threshold_name` / `threshold_value` / `observed_value`：仅阈值类告警填充；通信关系基线类告警可为空。
- `baseline_key`：用于表示触发告警的基线 key，也用于构造窗口内去重键。
- `description`：简短可读说明，不承担复杂研判结论。

## 14. 第一版告警范围

### 14.1 通信关系基线类告警

第一版输出以下通信关系基线类告警：

```text
unknown_mms_src_ip
unknown_mms_src_mac
unknown_goose_src_mac
unknown_mms_ip_pair
unknown_mms_full_pair
unknown_goose_publisher
```

判定口径：

- `unknown_mms_src_ip`：`src_ip_seen=F`。
- `unknown_mms_src_mac`：`src_mac_seen=F`。
- `unknown_goose_src_mac`：`src_mac_seen=F`。
- `unknown_mms_ip_pair`：`mms_ip_pair_seen=F`。
- `unknown_mms_full_pair`：`mms_full_pair_seen=F`。
- `unknown_goose_publisher`：满足 GOOSE 发布源基线匹配前置条件，且 `goose_publisher_seen=F`。

当对应事实字段为 `-` 时，表示未执行比对或不适用，不生成 unknown 类告警。

GOOSE 发布源基线匹配前置条件：

- `src_mac`、`appid`、`gocb_ref` 均非空。
- `parse_status` 不是 `failed`。
- 当前事件已具备构造发布源 key 的全部字段。

不满足以上条件时，不执行 `goose_publisher_seen` 匹配，不生成 `unknown_goose_publisher` 告警。解析质量问题通过 `goose.log.parse_status`、`goose.log.parse_error` 和窗口级 `parse_error_count` 体现。

### 14.2 流量阈值类告警

第一版输出以下流量阈值类告警：

```text
mms_packets_per_window_exceeded
goose_packets_per_window_exceeded
total_packets_per_window_exceeded
total_bytes_per_window_exceeded
mms_connections_per_src_per_window_exceeded
high_risk_mms_ops_per_window_exceeded
new_targets_per_src_per_window_exceeded
unknown_src_packets_per_window_exceeded
```

`unknown_src_packets_per_window` 口径：

```text
MMS：
  src_ip_seen=F 且 src_mac_seen=F 时，该 MMS 事件计入 unknown_src_packets。
  任一字段为 `-` 时，不按 unknown 源包计入。

GOOSE：
  src_mac_seen=F 时，该 GOOSE 事件计入 unknown_src_packets。
  字段为 `-` 时，不按 unknown 源包计入。
```

## 15. 告警去重

第一版采用窗口级去重。

```text
dedup_key = alert_type + protocol + baseline_key
alert_id = hash(window_start + alert_type + protocol + baseline_key)
```

同一个统计窗口内，同一个 `dedup_key` 只输出一次告警。进入下一个窗口后，如果异常仍然存在，可以再次输出。

`baseline_key` 建议：

```text
unknown_mms_src_ip：
  src_ip

unknown_mms_src_mac：
  src_mac

unknown_mms_ip_pair：
  src_ip + dst_ip

unknown_mms_full_pair：
  src_ip + dst_ip + src_mac + dst_mac

unknown_goose_src_mac：
  src_mac

unknown_goose_publisher：
  src_mac + appid + gocb_ref

阈值类告警：
  scope + protocol + src_ip/src_mac + threshold_name
```

## 16. 第二版基线生成脚本

第二版基线生成脚本输入：

```text
goose.log
mms.log
traffic_window.log
可选人工补充基线
```

第二版基线生成脚本输出：

```text
baseline.json
```

生成内容：

- `known_src_ips.mms`
- `known_src_macs.mms`
- `known_src_macs.goose`
- `known_mms_pairs`
- `known_goose_publishers`
- `traffic_thresholds.default`
- `traffic_thresholds.per_src_ip`
- `traffic_thresholds.per_src_mac`

第二版再基于自动生成的 `baseline.json` 增强：

- 历史基线自动学习和人工补充基线合并。
- 更细粒度窗口，例如 `src_dst`、对象、APPID/GoCBRef。
- GOOSE dataset/confRev 变化检测。
- GOOSE stNum/sqNum 序列异常。
- simulation/ndsCom 历史分布异常。
- MMS Select/Operate/Cancel 时序异常。
- 与统一告警中心侧的风险升级、关联展示和研判说明。
