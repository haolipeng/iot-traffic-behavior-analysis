# TODO: IEC 61850 GOOSE/MMS 插件 V1 收口

## 本地已验证
- [x] GOOSE 的 btest 已通过：20/20。
- [x] MMS 的 btest 已通过：33/33。
- [x] 已对照 V1 设计检查 GOOSE 的关键字段和日志字段。
- [x] 已对照 V1 设计检查 MMS 的脚本和测试覆盖。

## 下一步
- [x] 回放 GOOSE V1 验收 PCAP，并记录字段覆盖情况：
  - `/home/work/pcaps_dataset/iec61850-goose/GOOSE.pcap`
  - `/home/work/pcaps_dataset/iec61850-goose/GOOSE_DEMO.pcap`
  - `/home/work/pcaps_dataset/iec61850-goose/GOOSE_array_structure.pcap`
  - `/home/work/openSource/ics-security/icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap`
- [ ] 根据设计附录和现有样本，整理 MMS 的 PCAP 回放矩阵。
- [x] 输出 GOOSE 字段矩阵：已实现、已测试、由基线模块负责、缺失。
- [x] 完成 GOOSE 的 `src_mac_seen` / `goose_publisher_seen` 字段衔接，未加载基线时输出 `-`，已比对未命中时输出 `F`。
- [x] 已确认 `/home/work/pcaps_dataset/iec61850-goose/GOOSE_array_truncated.pcap` 不是当前 V1 解析边界上的截断样本，应归类为复杂/深层 AllData 样本。
- [x] 已确认 `/home/work/openSource/ics-security/icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap` 是有效截断样本，可稳定输出 `failed / truncated_packet`。
- [ ] 输出 MMS 字段矩阵：已实现、已测试、由基线模块负责、契约不一致、缺失。
- [ ] 确定 MMS 枚举契约：保持当前 snake_case，还是切换为设计文档里的 PascalCase。
- [ ] 确定 MMS 的 `src_mac`/`dst_mac` 和基线事实字段放在哪里补齐。
- [ ] 针对回放中发现的真实 PCAP 缺口，补充或调整回归测试。
- [ ] 更新 V1 设计文档或实现，让文档契约和实际日志保持一致。
