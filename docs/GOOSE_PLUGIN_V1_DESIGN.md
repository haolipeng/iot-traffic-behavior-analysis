# GOOSE 插件第一版设计

## 1. 目标

第一版 GOOSE 插件用于打通 Zeek 对 IEC 61850 GOOSE 报文的基础解析链路，为后续通信关系、流量异常、发布源基线和序列检测提供事件输入。

第一版目标是样本驱动的最小可用解析，不追求完整 IEC 61850 业务语义。

本文档只定义 GOOSE 解析、规范化和 `goose.log` 字段契约。通信关系基线、窗口统计、基线加载、基线比对字段和行为告警输出，以 `COMM_TRAFFIC_V1_DESIGN.md` 为准。

## 2. 工程形态

- IEC 61850 解析能力纳入首期工作范围。
- 采用独立 Zeek 插件工程，不修改 Zeek 本体源码。
- 优先实现 GOOSE，再实现 MMS。
- GOOSE 第一版不再默认采用 C++ 手写 Zeek packet analyzer。
- 当前优先参考并验证 `DINA-community/icsnpp-iec61850-goose`。
- `icsnpp-iec61850-goose` 是 Spicy packet analyzer，方向上比从零 C++ 手写更适合作为 GOOSE 第一版起点。
- 解析层负责识别协议、解析字段并抛出 Zeek event。
- Zeek 脚本负责接收事件、注册日志流并写入 `goose.log`。

## 2.1 里程碑拆分

GOOSE 工作拆成两个里程碑，避免把“外部参考实现能跑通”误认为“项目字段契约已完成”。

### GOOSE-M0：外部依赖验证版

目标：

```text
验证 icsnpp-iec61850-goose 在 Zeek 8.0.8 和本项目 GOOSE PCAP 上是否可用。
```

范围：

```text
不修改 icsnpp-iec61850-goose
编译安装 icsnpp-iec61850-goose
回放 4 个 GOOSE 核心 PCAP
记录实际 goose.log 字段
评估本项目 goose.log 字段契约覆盖率
输出缺口清单
```

不承诺：

```text
完整项目 goose.log 字段契约
all_data_hash
parse_status / parse_error
src_mac_seen / goose_publisher_seen
项目日志 VLAN 字段适配
行为告警
```

验收：

```text
zeek -NN 能看到 ANALYZER_SPICY_GOOSE
正常样本能产生 goose.log
能解析 src/dst MAC、appid、gocbRef、dataSet、stNum、sqNum、confRev、ndsCom、numDatSetEntries
输出字段覆盖矩阵和缺口清单
```

### GOOSE-M1：GOOSE V1 完整日志版

目标：

```text
输出满足项目字段契约的 goose.log，为通信关系、窗口统计和后续 P1 告警提供稳定输入。
```

范围：

```text
goose.log 字段完整
appid / eth_type 十六进制字符串规范化
timestamp / timestamp_quality
all_data_hash
可选 all_data_raw_hex，默认关闭
parse_status / parse_error
src_mac_seen / goose_publisher_seen 落盘
4 个核心样本轻量自动化测试
```

允许通过以下方式实现：

```text
外部依赖 + 适配脚本
fork icsnpp-iec61850-goose 做最小二次开发
本项目插件层补充能力
```

验收：

```text
4 个 GOOSE PCAP 能生成项目契约 goose.log
核心字段满足契约
AllData 能生成 SHA-256 hash
截断样本不导致 Zeek 崩溃
缺失字段有 parse_status / parse_error
GOOSE 插件自身不生成告警，通信关系和流量异常告警由 `COMM_TRAFFIC_V1_DESIGN.md` 定义
```

## 3. 范围边界

第一版实现：

- 识别 GOOSE EtherType `0x88b8`。
- 支持 VLAN 封装下的 GOOSE 识别。
- 支持最多 2 层 VLAN tag，仅用于定位内层 EtherType。
- 解析首期检测需要的 GOOSE 字段。
- 计算 `AllData` 整体 SHA-256 摘要。
- 输出 `goose.log`。
- 通过轻量自动化测试验证插件加载、日志生成、关键字段存在和截断样本不崩溃。

第一版不实现：

- 不输出 VLAN ID。
- 不输出 VLAN priority。
- 不做 VLAN ID 或 802.1Q priority 异常检测。
- 不输出 `uid`。
- 不输出 `reserved1` / `reserved2`，这两个 GOOSE 外层头字段作为可选调试/取证字段或后续增强。
- 不输出 `test`，GOOSE V1 只保留 `simulation` 和 `nds_com`。
- 记录 `simulation` 和 `nds_com` 字段，但不做 simulation / ndsCom 异常检测。
- `all_data_raw_hex` 作为固定日志字段默认填空，仅在调试或取证配置开启时填充。
- 不输出 `all_data_items_raw`。
- 不解析 AllData 条目类型和值。
- 不递归解析 array 或 structure。
- 不做 Trip、Lockout、断路器位置、保护启动等业务语义映射。
- GOOSE 插件自身不生成行为告警。
- 不输出单独的解析统计日志。
- 不强制指定 JSON 日志格式。

## 4. 日志契约

GOOSE 第一版使用 Zeek 默认日志框架注册日志流。

- 日志 stream：`IEC61850::GOOSE::LOG`
- 默认日志文件：`goose.log`
- Zeek 脚本 namespace：`IEC61850::GOOSE`

后续 MMS 和公共基线建议使用：

- `IEC61850::MMS`
- `IEC61850::Baseline`

## 5. goose.log 字段

第一版 `goose.log` 字段定为：

```text
ts
src_mac
dst_mac
eth_type
appid
length
gocb_ref
time_allowed_to_live
dataset
go_id
timestamp
timestamp_quality
st_num
sq_num
simulation
conf_rev
nds_com
num_dat_set_entries
all_data_hash
all_data_raw_hex
parse_status
parse_error
src_mac_seen
goose_publisher_seen
```

首期检测依赖的核心字段：

```text
src_mac
dst_mac
appid
gocb_ref
dataset
conf_rev
st_num
sq_num
num_dat_set_entries
all_data_hash
parse_status
src_mac_seen
goose_publisher_seen
```

## 6. 字段格式

- `ts`：Zeek 观测到该报文的时间，即抓包/分析器时间。
- `src_mac` / `dst_mac`：小写冒号分隔，例如 `aa:bb:cc:dd:ee:ff`。
- `eth_type`：`0x` 前缀十六进制字符串，例如 `0x88b8`。
- `appid`：`0x` 前缀十六进制字符串，例如 `0x1001`。
- `timestamp`：GOOSE 报文内 `T` 字段解析后的时间，使用 Zeek `time` 类型，由 `T` 的 seconds 和 fractionOfSecond 派生，用于后续时间差、倒退、冻结和重放类行为分析。
- `timestamp_quality`：GOOSE `T` 字段最后 1 字节 timeQuality，使用 `0x` 前缀十六进制字符串，例如 `0xc0`。
- `all_data_hash`：`SHA-256(AllData 完整原始 TLV 字节)`，输出小写十六进制字符串。
- `all_data_raw_hex`：可选调试/取证字段，记录 AllData 完整原始 TLV 字节的十六进制字符串，默认不输出。
- `length`、`time_allowed_to_live`、`st_num`、`sq_num`、`conf_rev`、`num_dat_set_entries` 使用数值字段。
- `simulation`、`nds_com` 使用布尔字段；能解析则记录，解析不到不影响关键字段可用性。
- `src_mac_seen`、`goose_publisher_seen`：基线比对事实字段，字段含义和判定口径以 `COMM_TRAFFIC_V1_DESIGN.md` 为准。

`src_mac_seen` 和 `goose_publisher_seen` 只是基线比对事实字段，不代表告警结论。

## 7. AllData 处理

第一版只做 AllData 整体摘要：

- 定位 AllData 字段。
- 计算 AllData 完整原始 TLV 的 SHA-256 hash，hash 范围包含 AllData 的 tag、length 和 value。
- 默认不落盘 AllData 原始内容；需要调试或取证时，可通过配置开启 `all_data_raw_hex`。
- 记录 `num_dat_set_entries`。
- AllData 截断或 BER 异常时记录 `parse_status` 和 `parse_error`。

第一版不展开每个条目，不解析条目类型和值，不做业务语义映射。“AllData 原始值”在第一版中体现为完整原始 TLV 字节的摘要，必要时可配置输出十六进制原文。

`all_data_raw_hex` 属于固定 `goose.log` 字段契约。默认配置下该字段填空；开启调试或取证配置后，填充 AllData 完整原始 TLV 字节的十六进制字符串。

## 8. 解析状态

`parse_status` 取值：

```text
ok
partial
failed
```

含义：

- `ok`：关键字段解析成功，事件可用于日志、基线和后续检测。
- `partial`：识别为 GOOSE，并解析出部分字段，但重要字段缺失、截断或 AllData 无法完整处理。
- `failed`：无法完成关键字段解析，事件不能用于基线或检测。

字段分级：

缺失以下任一字段，`parse_status=failed`：

```text
src_mac
dst_mac
appid
gocb_ref
st_num
sq_num
```

缺失以下任一字段，`parse_status=partial`：

```text
dataset
conf_rev
num_dat_set_entries
all_data_hash
```

以下字段缺失不降级：

```text
go_id
timestamp
timestamp_quality
simulation
nds_com
time_allowed_to_live
```

## 9. 解析错误码

`parse_error` 使用精简错误码字符串，无错误时填 `none`。

第一版错误码建议：

```text
none
missing_required_field
missing_all_data
truncated_packet
malformed_asn1
unsupported_tlv
```

## 10. 发布源基线 Key

本节只说明 `goose.log` 字段参与通信关系基线的 key 形态，具体基线加载、命中判断和告警输出以 `COMM_TRAFFIC_V1_DESIGN.md` 为准。

GOOSE 发布源基线 key 第一版固定为：

```text
src_mac + appid + gocb_ref
```

GOOSE 发布源基线匹配前置条件：

- `src_mac`、`appid`、`gocb_ref` 均非空。
- `parse_status` 不是 `failed`。
- 当前事件已具备构造发布源 key 的全部字段。

不满足以上条件时：

- 仍然输出 `goose.log`。
- 不执行 `goose_publisher_seen` 匹配。
- 不生成 `unknown_goose_publisher` 告警。
- 解析质量问题通过 `goose.log.parse_status`、`goose.log.parse_error` 和窗口级 `parse_error_count` 体现。

第一版不使用 `src_mac + appid` 降级 key。

## 11. Zeek Event

GOOSE V1 完整日志版建议向 Zeek 脚本层提供等价于以下结构的解析事件。解析事件只包含从报文直接解析或派生的事实字段，不包含基线比对字段。Zeek 脚本层或通信关系模块接收解析事件后，补充 `src_mac_seen`、`goose_publisher_seen`，再写最终 `goose.log`。实现方式可以来自 fork 后的 `icsnpp-iec61850-goose`、本项目适配层，或后续自研 analyzer；不限定为 C++。

```zeek
event iec61850_goose_event(
    ts: time,
    src_mac: string,
    dst_mac: string,
    eth_type: string,
    appid: string,
    length: count,
    gocb_ref: string,
    time_allowed_to_live: count,
    dataset: string,
    go_id: string,
    timestamp: time,
    timestamp_quality: string,
    st_num: count,
    sq_num: count,
    simulation: bool,
    conf_rev: count,
    nds_com: bool,
    num_dat_set_entries: count,
    all_data_hash: string,
    parse_status: string,
    parse_error: string
);
```

## 12. 验收样本

GOOSE 第一版验收样本：

```text
/home/work/pcaps_dataset/iec61850-goose/GOOSE.pcap
/home/work/pcaps_dataset/iec61850-goose/GOOSE_DEMO.pcap
/home/work/pcaps_dataset/iec61850-goose/GOOSE_array_structure.pcap
/home/work/openSource/ics-security/icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap
```

验收规则：

- 正常样本能输出 `goose.log`，`parse_status=ok`。
- 结构型 AllData 能输出 `all_data_hash`，不展开结构。
- 截断样本不能导致 Zeek 崩溃，`parse_status=partial` 或 `failed`，并记录 `parse_error`。

说明：

- `/home/work/pcaps_dataset/iec61850-goose/GOOSE_array_truncated.pcap` 经复核不是当前 GOOSE V1 解析边界上的截断包；其外层 GOOSE length、goosePdu BER length 和 AllData TLV length 与捕获帧长度自洽。该样本可作为复杂/深层 AllData 样本保留，但不作为截断验收样本。
- 当前截断验收样本使用 `/home/work/openSource/ics-security/icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap`，该样本可稳定输出 `parse_status=failed`、`parse_error=truncated_packet`。

## 13. 自动化测试

GOOSE 第一版需要轻量自动化测试。

测试范围：

- 插件能加载，`zeek -N` 能看到 IEC61850/GOOSE 插件或 analyzer。
- 回放 `GOOSE.pcap` 和 `GOOSE_DEMO.pcap` 后生成 `goose.log`。
- `goose.log` 中至少存在 `src_mac`、`dst_mac`、`appid`、`gocb_ref`、`st_num`、`sq_num`、`parse_status`。
- 回放 `GOOSE_truncated.pcap` 不导致 Zeek 异常退出。
- 截断样本的 `parse_status` 为 `partial` 或 `failed`。

第一版暂不做严格金标测试，不要求每个字段值完全匹配基准文件。

## 14. 参考 icsnpp-iec61850-goose 可行性分析

### 14.1 可行性判断

`DINA-community/icsnpp-iec61850-goose` 适合作为 GOOSE V1 的优先参考实现：

```text
1. 它已经是 Zeek GOOSE packet analyzer。
2. 它使用 Spicy，符合 Zeek 8 生态。
3. 它已经注册 Ethernet/VLAN 上的 EtherType 0x88b8。
4. 它已经输出 goose.log。
5. 它已经解析 appid、length、gocbRef、dataSet、stNum、sqNum、confRev、ndsCom、numDatSetEntries。
6. 它能从 raw_pkt_hdr 中取得 src/dst MAC。
7. 它自带 btest 和 GOOSE 样本。
```

结论：

```text
复用/参考 icsnpp-iec61850-goose 是可行的。
它比从零 C++ 手写更适合作为 GOOSE V1 起点。
但单纯外部依赖、不修改它，不能完整满足本项目 goose.log 契约。
```

### 14.2 与本项目契约的主要差异

VLAN 处理分为解析能力、日志契约和外部依赖验证三层：

```text
解析层：
  第一版必须能识别 VLAN 封装下的 GOOSE。
  第一版最多支持 2 层 VLAN tag，用于定位内层 EtherType 0x88b8。
  解析层可以读取 VLAN tag 信息作为内部解析上下文。

日志契约层：
  项目契约 goose.log 第一版不输出 VLAN ID。
  项目契约 goose.log 第一版不输出 802.1Q priority。
  不生成 VLAN ID 或 priority 异常检测。

外部依赖验证阶段：
  GOOSE-M0 记录 icsnpp-iec61850-goose 的原始输出和字段覆盖情况。
  如果参考实现输出 vlan 字段，M0 照实记录为“参考实现额外字段”。
  该字段是否存在不作为 M0 成败标准，也不代表项目 V1 日志契约。
```

```text
appid
  本项目要求 0x 前缀十六进制字符串。
  参考实现当前为 int。

eth_type
  本项目要求输出 0x88b8。
  参考实现当前不输出 eth_type。

vlan
  本项目要求支持 VLAN 识别但不记录 VLAN 字段。
  参考实现当前记录 vlan。

simulation
  本项目第一版记录 simulation 字段，但不做 simulation 异常检测。
  参考实现当前记录 simulation。

timestamp / timestamp_quality
  本项目要求记录 GOOSE 报文内 T 字段解析后的时间，以及 T 字段最后 1 字节 timeQuality。
  参考实现当前只将 T 的 seconds 部分转成 Zeek time，没有输出 fractionOfSecond 和 timeQuality。

all_data_hash
  本项目要求 SHA-256(AllData 完整原始 TLV 字节)。
  参考实现当前没有输出 all_data_hash，只在 Spicy 中留了 allData 解码位置。

parse_status / parse_error
  本项目要求稳定日志字段。
  参考实现当前解析错误主要 print，不形成稳定日志字段。

基线事实字段
  本项目最终 goose.log 要求 src_mac_seen 和 goose_publisher_seen。
  这些字段不是 Spicy 解析事件字段，可由 Zeek 脚本 enrichment 层基于通信关系/基线模块补充到最终 goose.log。

字段命名
  本项目使用 src_mac/dst_mac/gocb_ref/dataset/st_num/sq_num。
  参考实现当前使用 src/dst/gocbRef/dataSet/stNum/sqNum。
```

### 14.3 推荐落地方式

第一步先做 GOOSE-M0 外部依赖验证版：

```text
不修改 icsnpp-iec61850-goose。
在 Zeek 8.0.8 上编译安装。
回放本项目 4 个 GOOSE 核心 PCAP。
输出字段覆盖矩阵和缺口清单。
```

验证后再决定：

```text
方案 A：保持外部依赖，只写本项目适配脚本。
方案 B：fork icsnpp-iec61850-goose，做最小二次开发。
```

当前倾向：

```text
先走外部依赖验证版。
验证通过后优先考虑方案 A 或方案 B。
不在验证前从零 C++ 手写 GOOSE analyzer。
```
