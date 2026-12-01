# Implementation Plan: IEC 61850 GOOSE/MMS Plugin V1 Closure

## Overview
根据 `ics-Behavioral-Analysis/GOOSE_PLUGIN_V1_DESIGN.md` 和 `ics-Behavioral-Analysis/MMS_PLUGIN_V1_DESIGN.md` 对照当前实现，GOOSE 插件已经达到 V1 完整日志版的协议解析与日志契约主体要求，并已完成 `src_mac_seen` / `goose_publisher_seen` 的日志字段衔接；MMS 插件当前实现已经明显超过设计文档中“待二开”的状态，完成了多类业务日志、请求响应关联、错误日志、文件服务日志和 parse 状态映射。下一步重点不是重写解析器，而是补齐 MMS 真实 PCAP 验收、字段契约收口，以及把公共通信关系/窗口统计/告警模块落地。

## Current Completion Assessment
- GOOSE: 完成度约 90%-95%。关键字段解析、字段命名规范化、`appid`/`eth_type` 十六进制、`timestamp_quality`、`all_data_hash`、默认隐藏 `all_data_raw_hex`、`parse_status`/`parse_error`、VLAN/Ethernet 注册、基线事实字段三态输出和错误样本 btest 已具备。`btest -d` 当前 20/20 通过。真实样本验收已完成：`GOOSE.pcap`、`GOOSE_DEMO.pcap`、`GOOSE_array_structure.pcap` 通过；`GOOSE_array_truncated.pcap` 经复核应归类为复杂/深层 AllData 样本；有效截断验收样本改用插件内 `GOOSE_truncated.pcap`，输出 `failed / truncated_packet`。
- MMS: 完成度约 75%-85%。当前脚本层已补齐 `src_ip`/`dst_ip`、`src_port`/`dst_port`、`direction`、`invoke_id`、`object_path`、`ld/ln/do/da`、`result`、`error_code`、`is_high_risk_operation`、文件服务、ConfirmedError/Reject/Cancel/Conclude 错误、parse/weird 映射等，并有 33 个 btest 通过。缺口是 `src_mac`/`dst_mac` 与基线事实字段仍未进入业务日志，operation/error_code 枚举与设计文档存在大小写和命名差异，需要决定是改代码还是更新契约文档；真实 PCAP 覆盖仍需补齐。

## Architecture Decisions
- 保留插件多日志模型：MMS 不强行合并为单个 `mms.log`，按服务类型输出业务日志，但共享公共字段口径。
- Spicy 解析事件只输出可从流量直接得到或稳定派生的字段；GOOSE 的 `src_mac_seen`、`goose_publisher_seen` 以及 MMS 的 `src_ip_seen`、`src_mac_seen`、`mms_ip_pair_seen`、`mms_full_pair_seen` 属于通信关系/基线比对事实字段，可由 Zeek 脚本 enrichment 层写入最终协议日志，且统一采用 `T/F/-` 三态语义。
- GOOSE 不展开 AllData 条目，继续只输出完整 TLV 的 SHA-256 摘要；调试时才打开 raw hex。
- MMS 控制语义保持保守映射：不能仅靠流量可靠识别的 Select/Operate/Cancel/SetData* 不强行猜测。

## Task List

### Phase 1: Acceptance Evidence
- [x] Task 1: 建立 GOOSE 文档指定样本的回放验收记录，并把有效截断样本调整为 `icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap`。
- [ ] Task 2: 建立 MMS 代表性 PCAP 回放矩阵，区分进入 MMS analyzer、业务日志落盘、仅 ISO 栈日志、parse weird 四类结果。
- [x] Task 3: 将现有 btest 结果纳入验收说明：GOOSE 20/20 通过，MMS 33/33 通过。

### Phase 2: Contract Closure
- [x] Task 4: 明确 GOOSE 基线事实字段归属，并完成 `src_mac_seen` / `goose_publisher_seen` 写入 `goose.log`，三态语义为 `T/F/-`。
- [ ] Task 5: 对齐 MMS operation/error_code/parse_error 枚举：要么调整实现为设计文档 PascalCase/目标错误码，要么更新文档承认当前 snake_case 稳定口径。
- [ ] Task 6: 决定 MMS `src_mac`/`dst_mac` 字段策略：插件直接从连接上下文/L2 观测补齐，或在上层汇总日志补齐并保持业务日志不含 L2。

### Phase 3: Regression Hardening
- [ ] Task 7: 为真实 PCAP 中已知缺口补 btest 或回放测试，覆盖 request-only、ConfirmedError、文件上传下载、下层封装失败和 parse weird。
- [ ] Task 8: 为 GOOSE 验收样本增加轻量验收脚本，检查日志存在、关键字段非空、有效截断样本不崩溃。
- [ ] Task 9: 输出最终 V1 字段覆盖矩阵，标记已实现、由基线模块补齐、暂不实现。

## Risks and Mitigations
| Risk | Impact | Mitigation |
| --- | --- | --- |
| 设计文档落后于 MMS 当前实现 | Medium | 先做字段覆盖矩阵，再决定改代码还是更新文档 |
| 真实 PCAP 与 synthetic btest 行为不一致 | High | 把 PCAP 回放作为 V1 验收门槛 |
| 基线事实字段放在解析事件内会耦合解析和行为模块 | Medium | Spicy 解析事件保持纯解析事实；Zeek 脚本 enrichment 层负责最终日志字段补齐 |
| MMS 枚举大小写/命名不统一影响下游规则 | Medium | 在进入行为分析前统一一次枚举契约 |

## Open Questions
- MMS operation 是否必须严格采用设计文档中的 PascalCase，如 `Read`/`Write`/`FileOpen`，还是接受当前日志中的 snake_case，如 `read`/`write`/`file_open`？
- MMS 的 `src_ip_seen`、`src_mac_seen`、`mms_ip_pair_seen`、`mms_full_pair_seen` 是直接进入各类 MMS 业务日志，还是进入后续归一化/增强日志？
- 是否已有固定的 MMS 真实验收 PCAP 集合，还是沿用 `MMS_PLUGIN_V1_DESIGN.md` 附录中的样本集合？
