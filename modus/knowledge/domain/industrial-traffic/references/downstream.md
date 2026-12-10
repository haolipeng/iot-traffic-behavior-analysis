---
anchors:
  paths:
    - plugins/tpkt/analyzer/tpkt.spicy
    - plugins/cotp/analyzer/cotp.spicy
    - plugins/sess/analyzer/sess.spicy
    - plugins/pres/plugin/src/Analyzer.cc
    - plugins/acse/plugin/src/Analyzer.cc
    - plugins/goose/analyzer/goose.evt
    - docs/ARCHITECTURE.md
    - docs/ZEEK_BEHAVIOR_ANALYSIS_SCOPE.md
---
# 上下游交接与故障定位

协议日志落盘后，读取方可以复核采集到的事实。GOOSE 基线还有一个独立输入，由运维人员在 Zeek 站点策略或回放参数中提供成员集合。

<!-- modus:visual:log-handoffs -->
```mermaid
flowchart LR
    S["站点策略提供成员集合"] --> G["Zeek 写入 GOOSE 基线事实"]
    G --> L["goose.log"]
    L --> R["日志读取方"]
    M["Zeek 写入 MMS 与 ACSE 日志"] --> R
```

| 遇到什么现象 | 从哪里查 |
| --- | --- |
| 有 TCP 连接但没有 MMS 日志 | 沿 TPKT → COTP → SESS → PRES 逐层找最后一条日志。PRES 根据表示上下文分派上层载荷，ACSE 也可转交关联用户数据。 |
| 有 MMS 响应但无法定位请求 | 用 `uid` 和 `pdu_seq` 找响应。只有可靠配对才按 `request_pdu_seq` 回查请求，见[调用生命周期](state_machine.md#mms-state)。 |
| GOOSE 日志有帧但基线列为空 | 检查成员集合开关、二层源地址和解析质量，见[基线比对条件](rule.md#goose-baseline)。 |
| 想在统一告警中心查看关联事件 | 设计中由 Suricata 与 Zeek 并联接收镜像流量，再由告警中心关联展示。仓库内可核验的输出见[实现范围](rule.md#design)。 |

### 复核外部回放结果

比较 Zeek 与 Suricata EVE 字段时，应使用同一份 PCAP，并核对两侧的服务映射。部分 MMS 对照测试还要求外部样本、Suricata 构建或已整理的证据。本轮 MMS 代表回放使用仓库内样本和 Zeek。
