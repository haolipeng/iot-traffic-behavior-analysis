---
schemaVersion: 1
moduleId: industrial-traffic/goose-observation
parent: industrial-traffic
state: observed
realization: implemented
surfaces:
- plugin
- data
aliases:
- GOOSE
- goose.log
- AllData
anchors:
  paths:
  - plugins/goose/testing/Traces/GOOSE.pcap
  - plugins/goose/testing/tests/test-GOOSE.zeek
  - plugins/goose/testing/tests/test-GOOSE-truncated.zeek
  - plugins/goose/testing/tests/test-GOOSE-raw-hex.zeek
  - plugins/goose/testing/Baseline/tests.test-GOOSE/goose.log
  - plugins/goose/analyzer/goose.evt
  - plugins/goose/analyzer/goose.spicy
  - plugins/goose/scripts/main.zeek
  - plugins/goose/scripts/parse-quality.zeek
  - zeek/src/spicy/packet-analyzer.cc
  locations:
  - path: zeek/src/packet_analysis/protocol/ethernet/Ethernet.cc
    symbol: EthernetAnalyzer::AnalyzePacket
    startLine: 15
  - path: zeek/src/packet_analysis/protocol/vlan/VLAN.cc
    symbol: VLANAnalyzer::AnalyzePacket
    startLine: 13
---

# GOOSE 帧解析与日志

采集侧可在 `goose.log` 检索实际观察到的二层发布帧。Zeek 初始化时把 EtherType `0x88b8` 注册到 Ethernet 与 VLAN 的 GOOSE 分析入口。Spicy `Message` 读取头部和 ASN.1 字段，并把字段存在性与解析警告一起提交给 Zeek。日志端补充链路层地址、规范化 APPID，用 `parse_status` 描述可用程度，对原始 AllData TLV 计算摘要。

## 从正常帧追到日志

<!-- modus:visual:goose-frame -->
```mermaid
flowchart TD
    A["捕获 Ethernet 或 VLAN 帧"] --> B["按 EtherType 选择 GOOSE 分析器"]
    B --> C{"Spicy 是否完成 Message"}
    C -->|"完成"| D["携带字段和存在标志进入日志处理"]
    C -->|"错误"| E["归一化异常并保留可用的头部信息"]
    D --> F["计算质量、AllData 摘要和可用的基线事实"]
    E --> G["写入失败状态的 goose.log"]
    F --> H["写入该帧的 goose.log"]
```

**贯穿案例。** `tests.test-GOOSE` 用版本库内的 `GOOSE.pcap` 回放，校验注册输出和 `goose.log` 的基准。日志把捕获时间 `ts` 与协议 `timestamp` 分列。后者仅在报文带时间戳时写入，精度分量采用 24 位小数。状态、序列与配置版本跟随该帧，便于上下游按发布源汇总。`all_data_hash` 对 tag、length、value 三部分的字节计算 SHA-256，`all_data_raw_hex` 默认保持空字符串，可通过 `goose::log_all_data_raw_hex=T` 输出。原始值与摘要的契约见 [GOOSE 记录](../object.md#goose)。

## 处理缺失字段与解码失败

先查 `parse_status` 和 `parse_error`。如果为 `partial`，按[解析质量规则](../rule.md#goose-rules)确定本帧缺失的字段或警告。如果为 `failed`，结合可用的地址和头字段定位捕获样本，业务字段可能只剩空值或默认值。`tests.test-GOOSE-truncated` 核对错误分支的日志。如果连失败行也没有，先确认分析器注册，再检查捕获链路类型与 EtherType。

需要区分同一发布源的可见帧与历史已知成员时，按 [基线事实模块](behavior-evidence.md) 提供人工集合。要调整日志行为，先确认字段来自解码标志、链路元数据还是脚本派生，再分别运行正常、缺字段或截断用例。标准回放与构建方式见 [GOOSE 验证](../infrastructure.md#goose-tests)。
