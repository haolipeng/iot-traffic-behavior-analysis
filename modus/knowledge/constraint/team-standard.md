# 团队规范

适用于 `3be5225f` 的项目协议插件、站点装配与首期行为分析。依据包括 [项目范围约束](../../../docs/AGENTS.md)、[GOOSE 插件开发说明](../../../plugins/goose/AGENTS.md)、[MMS 构建测试指南](../../../docs/MMS_PLUGIN_BUILD_TEST_QUICKSTART.md)与 [容器构建](../../../Dockerfile)。

## 项目明确约束

- 首期以镜像流量解析所得和少量可选人工信息为输入。客户没有提供 SCD/CID，首期检测不得要求导入文件或依赖它推导发布订阅关系。需求涉及 AllData 业务语义、设备资产或信号映射时，保留为后续能力，由明确材料补证。
- 在线行为分析的设计位置为 Zeek。Suricata 并行承担规则签名与协议畸形检测，Zeek 行为分析侧无需订阅规则告警。规格评审时，把上层告警关联与仓内协议事件、窗口和基线责任逐项对应到实际入口。
- GOOSE 原始 BER 字节保持二进制。Spicy 构造协议字节优先用 `pack(cast<uint8>(value), spicy::ByteOrder::Big)`，TLV 标签由协议规则解释。调整摘要或原始值输出时，用原始 TLV 字节与日志基准对照。

## 现有构建与回归约定

- GOOSE 日常变更优先通过 CMake build/install 让 Zeek 加载本次产物，再从 `testing` 运行 btest。交付包校验再用 zkg，保留已有 Git 工作区。验证变更时选择覆盖正常字段、缺失、截断或基线命中的对应场景。
- MMS 用当前 Zeek 安装与 ISO 依赖构建 C++ 插件及原生解析器。涉及服务投影时同时核对操作日志和可选 PDU JSON，读日志关联时优先复用 `uid`、`pdu_seq` 及已有配对信息。使用 [MMS 模块](../domain/industrial-traffic/references/modules/mms-observation.md) 的 ReadJournal 回放核对请求、错误响应和异常记录。
- 装配检查分两步。先核对分析器产物能被 Zeek 发现，随后确认 `local` 已加载输出脚本。需要比较重复回放时分别指定输出目录。验证步骤见 [构建与验证](../domain/industrial-traffic/references/infrastructure.md)。
