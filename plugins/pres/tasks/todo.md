# 待办清单：PRES 兼容转发

## 阶段 1：复现与定位

- [ ] 任务 1：记录基线构建、btest 和 MMS PDU 数量。
- [ ] 任务 2：确认后续 DATA TRANSFER payload 是否进入 `PRES_Analyzer::DeliverPacket()`。

## 检查点：失败位置确认

- [ ] 决定修复点保留在 `icsnpp-pres`，还是下移到 `icsnpp-sess`。

## 阶段 2：实现最小 fallback

- [ ] 任务 3：无行为变化地重构转发 helper。
- [ ] 任务 4：为 CPC/PRESENTATION data 增加受保护 fallback。
- [ ] 任务 5：增加可选 fallback 诊断信息。

## 检查点：兼容行为确认

- [ ] 正常样本的 MMS PDU 数量和日志行数不变。
- [ ] 当 PRES 是丢弃点时，第一类失败样本能到达后续 MMS PDU。

## 阶段 3：回归测试

- [ ] 任务 6：增加聚焦的 PRES 级回归 fixture。
- [ ] 任务 7：增加 MMS 集成回放检查，或记录可复用验证命令。

## 检查点：测试覆盖确认

- [ ] `cd testing && btest -d` 通过。
- [ ] MMS 回放检查通过。

## 阶段 4：安装与文档

- [ ] 任务 8：重新构建并安装 patched PRES。
- [ ] 任务 9：更新 `MMS_PLUGIN_V1_DESIGN.md` 的最终结果。

## 最终验收

- [ ] `client-server-mms.pcap` 输出不变。
- [ ] `write_02_domain_boolean_success_response.pcap` 输出不变。
- [ ] 如果 PRES fallback 足够，`iec61850_get_name_list.pcap` 能到达后续 GetNameList MMS PDU。
- [ ] 如果 PRES fallback 足够，`iec61850_read.pcap` 能到达后续 Read MMS PDU。
- [ ] 如果 PRES fallback 足够，`iec61850_write.pcap` 能到达后续 Write MMS PDU。
- [ ] 剩余无日志样本均已明确分类并记录原因。
