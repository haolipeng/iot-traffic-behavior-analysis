---
anchors:
  paths:
    - Dockerfile
    - entrypoint.sh
    - zeek/scripts/site/local.zeek
    - docs/ARCHITECTURE.md
    - docs/ZEEK_BEHAVIOR_ANALYSIS_SCOPE.md
    - docs/COMM_TRAFFIC_V1_DESIGN.md
---
# 工业流量行为分析项目架构

Zeek 从镜像流量或离线 PCAP 生成 MMS 会话与操作日志、GOOSE 帧日志和 ACSE 诊断。MMS 按连接和 PDU 追踪操作，GOOSE 按帧记录发布行为。

## 沿日志回查

| 你想查什么 | 入口 |
| --- | --- |
| 一次 MMS 请求、响应或错误如何对应 | [回放 ReadJournal](domain/industrial-traffic/references/modules/mms-observation.md#journal) |
| GOOSE 帧为何截断、缺字段或出现摘要变化 | [GOOSE 帧解析与日志](domain/industrial-traffic/references/modules/goose-observation.md) |
| 如何核对 MMS 低频服务、GOOSE 发布源或 ACSE 认证失败 | [基线事实与现有行为信号](domain/industrial-traffic/references/modules/behavior-evidence.md) |
| 历史通信对、窗口统计和统一告警做到哪一步 | [首期行为分析的实现范围](domain/industrial-traffic/references/rule.md#design) |
| 怎样启动、回放或排查日志缺失 | [构建、装配与本地验证](domain/industrial-traffic/references/infrastructure.md) |

[领域索引](domain/industrial-traffic/SKILL.md)提供按字段、规则和生命周期查询的专题。[团队规范](constraint/team-standard.md)说明首期数据约束与插件验证约定。

## 从启动到日志

容器启动一个 Zeek 进程，加载协议分析器和日志脚本。TCP/102 通过 ISO 协议栈分派到 MMS 和 ACSE，GOOSE 则由 Ethernet/VLAN 的 EtherType 分派。回放后从 Zeek 工作目录读取日志。

```mermaid
flowchart LR
    I["镜像接口或离线 PCAP"] --> Z["Zeek"]
    Z --> M["TCP 与 ISO 栈"]
    Z --> G["Ethernet/VLAN"]
    M --> A["MMS 会话与操作日志"]
    M --> C["ACSE 诊断与 Notice"]
    G --> B["GOOSE 帧日志"]
```

## 核对范围

MMS 服务频率检测已用离线样本核对首次出现、低频和阈值边界。原有观测说明依据 `master` 的 `3be5225f`。仓库样本抽测覆盖 MMS 三项（包括 ReadJournal），以及 GOOSE 四项（正常、截断和两种基线状态）。ACSE 阈值行为有源码依据，现场样本、完整镜像重建和外部系统联调缺本轮运行证据。
