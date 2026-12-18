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
- New_Service
- Rare_Service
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
  - plugins/mms/scripts/__load__.zeek
  - plugins/mms/scripts/service_baseline.zeek
  - plugins/mms/scripts/service_anomaly.zeek
  - plugins/mms/testing/tests/mms-service-frequency.btest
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

<a id="mms-frequency"></a>

## 用冻结的基线核对 MMS 服务频率

1. 在新目录中以单进程离线回放已审核的正常流量，设置 `mms::service_frequency_mode=learn`。退出时生成 `mms-service-baseline.zeek`。没有有效样本或目标路径已有文件时学习失败，检查样本或更换输出目录。
2. 在检测进程中加载可信的基线脚本。脚本选择 `detect` 并设置各方向的服务计数。检测只读这些计数，关闭逐报文日志也可使用。默认模式 `off` 不学习也不告警。
3. 通过 `notice.log` 的 `uid` 回查连接，按 `src` 和 `dst` 还原实际报文方向。`msg` 说明服务与方向，`sub` 给出基线计数、总数、占比和阈值。参见[判定规则](../rule.md#mms-frequency)。

例如，1,000 条有效业务报文中若有 5 条查询请求和 5 条查询响应，两个方向各占 0.5%。回放同类请求和响应各一次，应看到两条低频告警。若两个方向各有 6 条，则均不告警。判定是否越权还需核对授权和操作记录。

## MMS 操作标记与 ACSE Notice

排查 MMS 变量或文件操作时，可在对应明细流中筛选 `is_high_risk_operation=T`。调查 ACSE 认证失败时，从 `acse.log` 的 `auth_failure` 与诊断字段找到相关连接，再按发起端 IP 查看 Notice 输出。阈值、忽略条件和标记规则见[MMS 与 ACSE 规则](../rule.md#mms-rules)。

## 设计中的行为引擎

如需判断哪些现有信号能接入下游，以及历史基线、窗口统计或统一告警能否使用，查阅[首期行为分析的实现范围](../rule.md#design)。
