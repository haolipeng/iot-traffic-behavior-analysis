# IEC 61850 GOOSE/MMS 下一步工作图表

## GOOSE 下一步工作

| 阶段 | 工作内容 | 目标产出 | 优先级 |
| --- | --- | --- | --- |
| 真实样本验收 | 回放 `GOOSE.pcap`、`GOOSE_DEMO.pcap`、`GOOSE_array_structure.pcap` 和有效截断样本 `GOOSE_truncated.pcap` | 验收记录、字段覆盖结果、异常样本结果 | 高 |
| 字段覆盖矩阵 | 对照 V1 契约检查 `goose.log` 字段 | 标记已实现、已测试、缺失、由基线模块补齐 | 高 |
| 基线字段衔接 | 已将 `src_mac_seen`、`goose_publisher_seen` 接入 `goose.log`，并采用 optional bool 三态语义 | 未加载基线为 `-`，已比对未命中为 `F`，命中为 `T` | 已完成 |
| 截断/异常验证 | 验证截断、ASN.1 异常、缺字段样本不崩溃 | `parse_status/parse_error` 验收结果 | 中 |
| 自动化验收脚本 | 为文档指定 4 个 PCAP 增加轻量回放检查 | 可重复执行的验收测试 | 中 |
| 文档收口 | 更新 GOOSE V1 字段完成度和剩余边界 | 最终字段契约说明 | 中 |

## MMS 下一步工作

| 阶段 | 工作内容 | 目标产出 | 优先级 |
| --- | --- | --- | --- |
| 真实样本回放矩阵 | 回放设计文档附录和现有 MMS PCAP | 区分：进入 MMS analyzer、业务日志落盘、仅 ISO 栈、parse weird | 高 |
| 字段覆盖矩阵 | 对照 V1 契约检查各类 MMS 日志字段 | 标记已实现、已测试、基线模块负责、契约不一致、缺失 | 高 |
| 枚举契约决策 | 统一 `operation`、`error_code`、`parse_error` 命名 | 决定保持 snake_case 还是迁移到设计文档 PascalCase | 高 |
| L2/基线字段归属 | 明确 `src_mac/dst_mac`、`src_ip_seen`、`mms_ip_pair_seen`、`mms_full_pair_seen` 放在哪里补齐 | 协议日志与基线增强日志边界 | 高 |
| 文件服务验收 | 验证 FileOpen/FileRead/FileClose/FileDelete/FileDirectory/ObtainFile 真实流量落盘 | 文件服务覆盖结果 | 中 |
| 错误响应验收 | 验证 ConfirmedError、Reject、CancelError、ConcludeError、DataAccessError | 错误日志和错误码覆盖结果 | 中 |
| 回归测试补强 | 针对真实 PCAP 缺口补充 btest 或回放测试 | 稳定回归测试集 | 中 |
| 文档收口 | 更新 MMS V1 设计文档，使其匹配当前实现 | 最终 MMS V1 字段契约和差距说明 | 中 |
