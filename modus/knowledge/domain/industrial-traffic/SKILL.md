---
name: industrial-traffic
description: "定位工业流量观测的 MMS、GOOSE 解析与日志，查询基线事实、MMS 与 ACSE Notice 和行为分析设计边界。"
---

# 工业流量观测

本域服务于工业镜像流量分析与插件维护。输入为 Zeek 接收的捕获帧或离线 PCAP，输出为当前采集视角下的协议日志、有限行为事实以及 MMS 和 ACSE Notice。MMS 按连接与 PDU 记录，GOOSE 按二层帧记录。日志落盘是仓库可观测的完成点，索引、跨来源关联和告警研判由下游承担。开发者应区分未捕获、解码缺失、未配对、未执行基线比对与已确认未命中。

## 按任务选择模块

| 任务 | 入口 | 排障线索 |
| --- | --- | --- |
| 追踪 TCP/102 中一次调用的内容与结果 | [MMS 会话与操作观测](references/modules/mms-observation.md) | 依次核对 ISO 载荷分派、PDU 序号和请求配对，最后检查明细流。 |
| 查看二层发布帧和 AllData | [GOOSE 帧解析与日志](references/modules/goose-observation.md) | 从 Ethernet/VLAN 注册、解析质量到单帧日志。 |
| 检查 MMS 低频服务、发布源基线或 ACSE 失败信号 | [基线事实与现有行为信号](references/modules/behavior-evidence.md) | 对照冻结的服务频率基线、GOOSE 三态字段或 ACSE 诊断。 |

## 专题入口

| 问题 | 入口 |
| --- | --- |
| 包、流、事件与日志何时交接 | [输入、事件与日志契约](references/api.md) |
| 字段来自哪一层，跨日志如何关联 | [观测对象与字段](references/object.md) |
| 解析质量、风险和基线如何判定 | [规则与设计边界](references/rule.md) |
| 调用缓存如何推进，帧处理如何结束 | [调用生命周期与帧处理阶段](references/state_machine.md) |
| 载荷和日志分别由谁接手 | [上下游交接与故障定位](references/downstream.md) |
| 镜像、站点策略和 btest 如何装配 | [构建、装配与本地验证](references/infrastructure.md) |
| 团队如何沉淀术语、经验和场景 | [人工业务材料入口](references/business/index.md) |
