# DINA GOOSE 日志字段解读

本文档用于解读 `DINA-community/icsnpp-iec61850-goose` 插件生成的 `goose.log` 字段，并对照本项目 `GOOSE_PLUGIN_V1_DESIGN.md` 中的字段契约。

## DINA goose.log 字段

DINA 插件当前生成的 `goose.log` 字段如下：

```text
ts
src
dst
vlan
appid
length
gocbRef
timeAllowedtoLive
dataSet
t
stNum
sqNum
simulation
confRev
ndsCom
numDatSetEntries
```

## 字段解读表

| DINA 字段 | 含义 | 常见用途 | 对应项目字段 | 与项目契约差异 | 初步补齐方式 |
|---|---|---|---|---|---|
| `ts` | Zeek 看到该报文的时间。 | 日志时间、事件排序。 | `ts` | 基本一致。 | 直接复用。 |
| `src` | 以太网源 MAC。GOOSE 是二层协议，因此这里是发布报文的设备 MAC。 | 发布源识别、通信关系基线、发布源基线。 | `src_mac` | 字段名不同。 | Zeek 脚本重命名。 |
| `dst` | 以太网目的 MAC。GOOSE 常见目的地址是组播 MAC。 | 通信关系基线、目的组播识别。 | `dst_mac` | 字段名不同。 | Zeek 脚本重命名。 |
| `vlan` | VLAN ID；无 VLAN tag 时为 unset 值 `-`。 | 参考实现额外输出。 | 无 | 项目 V1 要求支持 VLAN 识别，但不输出 VLAN 字段。 | M0 记录为额外字段；M1 不写入项目 `goose.log`。 |
| `appid` | GOOSE Application ID，用于区分 GOOSE 应用实例。 | 发布源 key、应用实例识别。 | `appid` | DINA 当前为整数；项目要求 `0x` 前缀十六进制字符串，例如 `0x1000`。 | Zeek 脚本格式转换。 |
| `length` | GOOSE PDU 长度字段。 | 基础解析字段、长度一致性检查。 | `length` | 基本一致，需确认类型和异常处理。 | 直接复用或轻量适配。 |
| `gocbRef` | GOOSE Control Block Reference，GOOSE 控制块引用。 | 发布源 key 核心字段。 | `gocb_ref` | 字段名不同。 | Zeek 脚本重命名。 |
| `timeAllowedtoLive` | GOOSE 报文允许存活时间。 | 判断发布是否超时的基础字段。 | `time_allowed_to_live` | 字段名不同。 | Zeek 脚本重命名。 |
| `dataSet` | GOOSE 引用的数据集名。 | 数据集识别、发布内容基线。 | `dataset` | 字段名不同。 | Zeek 脚本重命名。 |
| `t` | GOOSE 报文内部时间字段，即协议里的 `T`。 | 状态变化时间、事件时间分析。 | `timestamp` | DINA 当前将 `T` 的 seconds 部分转换成 Zeek `time`；未输出 fractionOfSecond 和 timeQuality。 | Zeek 脚本重命名；如需亚秒精度和 `timestamp_quality`，需从解析层传出。 |
| `stNum` | 状态号。状态变化时递增。 | 状态变化检测、序列行为分析。 | `st_num` | 字段名不同。 | Zeek 脚本重命名。 |
| `sqNum` | 序列号。同一状态下重复发送时通常递增。 | 重放、乱序、丢包、周期行为分析。 | `sq_num` | 字段名不同。 | Zeek 脚本重命名。 |
| `simulation` | 仿真标志。 | 标记仿真 GOOSE 报文。 | `simulation` | 基本一致。项目 V1 只记录，不做异常检测。 | 直接复用。 |
| `confRev` | 配置版本号。GOOSE 配置变化时会变化。 | 配置变更识别、基线字段。 | `conf_rev` | 字段名不同。 | Zeek 脚本重命名。 |
| `ndsCom` | Needs Commissioning 标志，表示设备或配置是否需要调试/投运。 | 配置状态识别。 | `nds_com` | 字段名不同。 | Zeek 脚本重命名。 |
| `numDatSetEntries` | AllData 中声明的数据项数量。 | 数据集规模识别、基础一致性判断。 | `num_dat_set_entries` | 字段名不同。 | Zeek 脚本重命名。 |

## 项目字段缺口表

以下字段是项目 `GOOSE_PLUGIN_V1_DESIGN.md` 需要，但 DINA 当前 `goose.log` 没有直接输出的字段。

| 项目字段 | 项目要求 | DINA 当前状态 | 初步补齐方式 | 说明 |
|---|---|---|---|---|
| `eth_type` | `0x` 前缀十六进制字符串，例如 `0x88b8`。 | 未输出。 | Zeek 脚本可固定为 `0x88b8`。 | 前提是该日志只由 GOOSE analyzer 输出。 |
| `go_id` | 字符串字段，可缺失。 | 当前日志未输出。 | 需确认 Spicy 是否解析；若已解析可改 .evt 和脚本。 | 项目中该字段缺失不降级。 |
| `timestamp_quality` | `0x` 前缀十六进制字符串，例如 `0xc0`。 | 未输出。 | Spicy 已能从 `T` 的最后 1 字节切出，需改 .evt 和脚本传出。 | 用于判断 GOOSE 内部时间质量。 |
| `all_data_hash` | `SHA-256(AllData 完整原始 TLV 字节)`，小写十六进制字符串。 | 未输出。 | 大概率需要改 Spicy/.evt。 | Zeek 脚本层若拿不到 AllData 完整原始 TLV bytes，就无法计算。 |
| `all_data_raw_hex` | AllData 完整原始 TLV 字节十六进制，默认填空，调试时填充。 | 未输出。 | 大概率需要改 Spicy/.evt。 | 需要解析层传出 AllData 完整原始 TLV bytes。 |
| `parse_status` | `ok`、`partial`、`failed`。 | 未输出。 | Zeek 脚本 + 解析层配合。 | V1 采用简单可落地三态。 |
| `parse_error` | 精简错误码字符串，无错误为 `none`。 | 未输出。 | Zeek 脚本 + 解析层配合。 | V1 使用 `missing_required_field`、`missing_all_data`、`truncated_packet`、`malformed_asn1`、`unsupported_tlv` 等少量稳定错误码。 |

`reserved1` / `reserved2` 已在 DINA Spicy 层解析，但不属于项目 GOOSE V1 必需字段；如需协议取证或调试，可作为后续增强或配置开启的额外字段。`test` 不纳入 GOOSE V1，项目只保留 `simulation` 和 `nds_com`。

`src_mac_seen` 和 `goose_publisher_seen` 不属于 GOOSE 协议解析字段，不作为 DINA/Spicy 解析字段缺口统计。项目最终 `goose.log` 可以由 Zeek 脚本 enrichment 层基于 `src_mac`、`appid`、`gocb_ref` 等解析字段和通信关系/基线模块补充这两个字段，具体三态语义见 `COMM_TRAFFIC_V1_DESIGN.md`。

## 关键字段解读

| 字段 | 解读要点 |
|---|---|
| `src` / `src_mac` | GOOSE 发布设备的二层源 MAC，是通信关系和发布源基线的核心字段。 |
| `dst` / `dst_mac` | GOOSE 目的 MAC，常见为组播地址。 |
| `appid` | GOOSE 应用实例 ID。项目中参与发布源 key，格式需要规范化为十六进制字符串。 |
| `gocbRef` / `gocb_ref` | GOOSE 控制块引用，是发布源 key 的核心字段。 |
| `dataSet` / `dataset` | GOOSE 携带的数据集引用。 |
| `stNum` / `st_num` | 状态号。状态变化时递增。 |
| `sqNum` / `sq_num` | 序列号。同一状态下周期重发时通常递增。 |
| `confRev` / `conf_rev` | 配置版本号。变化可能表示 GOOSE 配置发生变化。 |
| `numDatSetEntries` / `num_dat_set_entries` | AllData 中声明的数据项数量。 |
| `timestamp` | GOOSE 报文内部 `T` 字段解析后的时间，用于后续时间行为分析。 |
| `timestamp_quality` | GOOSE `T` 字段的 timeQuality，用于判断内部时间是否可信。 |
| `all_data_hash` | 项目 V1 需要的 AllData 完整原始 TLV 摘要，用于后续内容稳定性和行为分析。 |

## 示例解读

假设日志中有一行包含以下值：

```text
src=aa:bb:cc:dd:ee:ff
dst=01:0c:cd:01:00:01
appid=4096
gocbRef=IED1/LLN0$GO$gcb01
dataSet=IED1/LLN0$dataset01
stNum=5
sqNum=12
confRev=1
numDatSetEntries=8
```

可以解读为：

```text
源 MAC aa:bb:cc:dd:ee:ff 发布了一条 GOOSE 报文。
目标是 GOOSE 组播 MAC 01:0c:cd:01:00:01。
appid 是 4096，按项目格式应规范化为 0x1000。
控制块引用是 IED1/LLN0$GO$gcb01。
数据集是 IED1/LLN0$dataset01。
当前状态号 stNum=5。
这是该状态下的第 12 个序列报文。
配置版本 confRev=1。
AllData 中声明有 8 个数据项。
```

## 对当前 M0/M1 的判断

| 判断项 | 结论 |
|---|---|
| DINA 是否能提供 GOOSE 基础日志 | 能。 |
| 是否能直接满足项目 V1 字段契约 | 不能。 |
| 字段重命名是否需要改 Spicy | 通常不需要，Zeek 脚本可适配。 |
| `appid` 十六进制格式化是否需要改 Spicy | 通常不需要，Zeek 脚本可适配。 |
| `all_data_hash` 是否需要改解析层 | 大概率需要。 |
| `timestamp_quality` 是否需要改解析层事件 | 需要，Spicy 已切出 timeQuality，但当前未传到 Zeek 日志。 |
| 精简 `parse_error` 是否需要改解析层 | 截断和 BER 异常通常需要解析层配合。 |
| `src_mac_seen` / `goose_publisher_seen` 是否属于 DINA/Spicy 解析职责 | 不属于解析职责；可由 Zeek 脚本 enrichment 层写入项目最终 `goose.log`。 |
