---
schemaVersion: 1
moduleId: industrial-traffic/behavior-evidence
parent: industrial-traffic
state: observed
realization: implemented
surfaces:
- plugin
- data
aliases:
- 基线三态
- Password_Guessing
- behavior_alert.log
anchors:
  paths:
  - plugins/goose/testing/tests/test-GOOSE-baseline-fields.zeek
  - plugins/goose/testing/tests/test-GOOSE-baseline-empty.zeek
  - plugins/goose/testing/tests/test-GOOSE-baseline-hit.zeek
  - plugins/acse/testing/btest.cfg
  - docs/COMM_TRAFFIC_V1_DESIGN.md
  - docs/ZEEK_BEHAVIOR_ANALYSIS_SCOPE.md
  - docs/ILP_OFFLINE_LEARNING_DESIGN.md
  - docs/FIRST_DEMO_DETECTION_PRIORITY.md
  - tasks/comm_traffic_v1_task_list.md
  - plugins/goose/scripts/baseline.zeek
  - plugins/acse/scripts/main.zeek
  - plugins/mms/scripts/helper.zeek
  locations:
  - path: plugins/acse/plugin/src/Analyzer.cc
    symbol: Analyzer::DeliverPacket
    startLine: 20
---
# 基线事实与现有行为信号

<a id="goose-baseline-replay"></a>

## 用人工集合核对 GOOSE 发布源

回放时，用 `redef` 设置 `goose_baseline_loaded=T`。将已知源 MAC 加到 `goose_known_src_macs`，将对应发布键加到 `goose_known_publishers`。从 `goose.log` 读取 `src_mac_seen` 和 `goose_publisher_seen` 两列。

同一份 `GOOSE.pcap` 在三种配置下能得到以下结果。

<!-- modus:visual:baseline-decisions -->
```mermaid
flowchart LR
    P["回放 GOOSE.pcap"] --> A["未启用基线，两列为 -"]
    P --> B["启用空基线，两列为 F"]
    P --> C["启用基线且两项命中，两列为 T"]
```

对应 btest 是 `tests.test-GOOSE-baseline-fields`、`tests.test-GOOSE-baseline-empty` 和 `tests.test-GOOSE-baseline-hit`。现场回放只得到一列结果时，对照[两列的查询条件](../rule.md#goose-baseline)，核对解析质量和键格式。

## MMS 操作标记与 ACSE Notice

排查 MMS 变量或文件操作时，可在对应明细流中筛选 `is_high_risk_operation=T`。调查 ACSE 认证失败时，从 `acse.log` 的 `auth_failure` 与诊断字段找到相关连接，再按发起端 IP 查看 Notice 输出。阈值、忽略条件和标记规则见[MMS 与 ACSE 规则](../rule.md#mms-rules)。

## 设计中的行为引擎

如需判断哪些现有信号能接入下游，以及历史基线、窗口统计或统一告警能否使用，查阅[首期行为分析的实现范围](../rule.md#design)。
