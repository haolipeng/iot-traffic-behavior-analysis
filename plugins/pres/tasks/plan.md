# 实施计划：PRES 对畸形 IEC 61850 MMS 会话的兼容转发

## 概述

部分 IEC 61850 MMS 样本在后续报文中包含 Wireshark 可以解码为 MMS 的 Presentation user-data，但 Zeek 当前只产生初始 MMS Initiate PDU。当前判断是：Session/Presentation Accept 畸形或不完整，导致后续 DATA TRANSFER payload 没有进入 MMS analyzer。

本计划在 `icsnpp-pres` 中增加一个范围受控的兼容转发路径：在已有 Presentation context 表保护下，即使 Accept 报文畸形，只要后续 PDV 中存在合法的 `single_ASN1_type`，并且 context id 能映射到已知 OID，就把该 payload 转发给对应 analyzer。

## 目标

- 保持合法流量的严格解析行为不变。
- 在 Accept 解析异常但 context 映射已知时，为 DATA TRANSFER/CPC payload 增加最小 fallback。
- 确保正常样本不会重复产生 MMS PDU。
- 为已知失败的 MMS 样本增加回归覆盖。
- 将修复点放在 PRES，而不是 MMS，因为 PRES 负责 context id 到 OID 的解析和 PDV 转发。

## 非目标

- 不在 `icsnpp-mms` 中增加 TCP/102 原始 payload 扫描。
- 不推断 IEC 61850 业务语义。
- 不把畸形流量包装成完全合法流量；诊断信息仍应暴露解析异常。
- 不把 fallback 扩大到未知 context id 或未知 encoding。

## 架构决策

- **修复位置：** 在 `icsnpp-pres` 中实现，不在 `icsnpp-mms` 中实现。PRES 已经负责解析 `CP_type`、维护 `iso_pres_context_identifier`、解码 `CPC_type`，并按 OID 将 PDV payload 转发给子 analyzer。
- **fallback 触发条件：** 只有当 PDV 包含已知 `presentation_context_identifier`，且 `presentation_data_values.single_ASN1_type` 存在时才允许转发。这样兼容路径仍绑定在协商过的 context 上，而不是盲目切 payload。
- **避免重复转发：** 如果严格解析成功且 `forward()` 已经执行，同一报文不能再走 fallback。
- **诊断策略：** 保留畸形报文的 `pres_parse_error`；如有测试或排障需要，可以增加更明确的 weird，例如 `pres_fallback_forwarded` 或 `pres_fallback_failed`。

## 依赖关系

```text
PCAP 复现证据
    -> PRES fallback 设计
        -> Analyzer.cc helper 函数
            -> btest 回归样本
                -> 安装与 MMS 回放验证
                    -> 文档更新
```

## 任务列表

### 阶段 1：复现并定位失败点

#### 任务 1：记录本地复现命令和基线现象

**说明：** 在改代码前记录准确的复现命令和失败现象，作为后续对比基线。

**验收标准：**
- [ ] 现有 `icsnpp-pres` 可以从干净 `build/` 目录构建成功。
- [ ] 当前 btest 通过，或已记录已知失败项。
- [ ] 回放 `iec61850_get_name_list.pcap`、`iec61850_read.pcap`、`mms-readRequest.pcap`、`iec61850_write.pcap` 时，修复前仍然只看到 1 个 `mms::mms_pdu`。

**验证方式：**
- [ ] `./configure --with-bifcl=/usr/local/zeek/bin/bifcl`
- [ ] `cmake --build build -j"$(nproc)"`
- [ ] `cd testing && btest -d`
- [ ] 临时 Zeek 探针打印失败样本和成功样本的 `mms::mms_pdu` 数量。

**依赖：** 无

**可能涉及文件：** 无；如果需要记录过程，可写入 `tasks/` 下的说明文件。

**工作量估计：** XS

#### 任务 2：确认 PRES 是否收到后续 DATA TRANSFER payload

**说明：** 使用临时 Zeek/C++ 探针或现有日志，确认畸形 Accept 之后的失败样本是否到达 `PRES_Analyzer::DeliverPacket()`。

**验收标准：**
- [ ] 对每个失败样本，确认后续 DATA TRANSFER bytes 是否到达 PRES。
- [ ] 如果 PRES 收到了后续 bytes，确认 `parse<CPC_type_t>()` 是成功还是失败。
- [ ] 如果 PRES 没收到后续 bytes，则在实现 PRES fallback 前，将 `icsnpp-sess` 标记为必须跟进的修复层。

**验证方式：**
- [ ] 对比失败样本与 `write_02_domain_boolean_success_response.pcap` 的 `pres.log` 和临时打印结果。
- [ ] 使用 `tshark -O tpkt,cotp,ses,pres,mms` 将帧号与 Zeek 事件对应起来。

**依赖：** 任务 1

**可能涉及文件：** 初始阶段不改文件；只使用临时本地探针。

**工作量估计：** S

### 检查点：失败位置确认

- [ ] 已确认 PRES 是否收到后续 DATA TRANSFER payload。
- [ ] 如果 PRES 没收到 payload，暂停并将实施计划切换到 `icsnpp-sess`。
- [ ] 如果 PRES 收到 payload 但丢弃了 payload，继续实现 PRES fallback。

### 阶段 2：实现最小 PRES fallback

#### 任务 3：无行为变化地重构转发 helper

**说明：** 为小范围 fallback 做准备，将 context 查询、analyzer 查询和 PDV 转发相关逻辑抽成 helper。该任务不应改变现有行为。

**验收标准：**
- [ ] `forward()` 在正常样本上的行为保持等价。
- [ ] helper 命名清晰，fallback 路径足够小、可审计。
- [ ] 现有 btest 输出不变化。

**验证方式：**
- [ ] `cmake --build build -j"$(nproc)"`
- [ ] `cd testing && btest -d`
- [ ] 回放 `client-server-mms.pcap`，确认 MMS PDU 数量不变。

**依赖：** “失败位置确认”检查点

**可能涉及文件：**
- `plugin/src/Analyzer.cc`
- `plugin/src/Analyzer.h`

**工作量估计：** S

#### 任务 4：为 CPC/PRESENTATION data 增加受保护 fallback

**说明：** 当 DATA TRANSFER 类报文的正常解析失败时，尝试兼容解析路径，提取 `CPC_type` user data 并调用已有转发逻辑。context ID 未知或 encoding 不是 `single_ASN1_type` 时不能转发。

**验收标准：**
- [ ] fallback 只在正常解析失败，或正常路径没有产生 `user_data` 时运行。
- [ ] fallback 只转发 `iso_pres_context_identifier` 中已知 context ID 对应的 PDV。
- [ ] fallback 不吞掉已有 `pres_parse_error`。
- [ ] fallback 不会在正常样本上产生重复 child analyzer packet。

**验证方式：**
- [ ] 如果 PRES 是实际丢弃点，失败样本应产生超过初始 MMS Initiate PDU 的后续 MMS PDU。
- [ ] `write_02_domain_boolean_success_response.pcap` 的 MMS PDU 数量和 `mms_var_access.log` 保持不变。
- [ ] `client-server-mms.pcap` 的 `mms_name_list.log` 行数保持不变。

**依赖：** 任务 3

**可能涉及文件：**
- `plugin/src/Analyzer.cc`
- `plugin/src/Analyzer.h`

**工作量估计：** M

#### 任务 5：为 fallback 增加可选诊断信息

**说明：** 如有必要，增加窄范围 weird/log 信息，用来区分严格解析路径和兼容解析路径。

**验收标准：**
- [ ] 诊断信息能表明 fallback 被使用，但不会把畸形流量表现为干净流量。
- [ ] 诊断输出足够稳定，可以进入 btest baseline。
- [ ] 正常流量不会产生大量无关诊断。

**验证方式：**
- [ ] `weird.log` 或测试输出只在畸形样本中出现特定 fallback 信号。
- [ ] 正常 PRES btest 不出现无关 weird。

**依赖：** 任务 4

**可能涉及文件：**
- `plugin/src/Analyzer.cc`

**工作量估计：** S

### 检查点：兼容行为确认

- [ ] 正常样本输出保持不变。
- [ ] 至少一个第一类失败 MMS 样本能到达后续 `mms::mms_pdu` 事件。
- [ ] 剩余无日志样本已分类为 SESS 层问题或样本质量问题。

### 阶段 3：回归测试

#### 任务 6：增加聚焦的 PRES 级回归样本

**说明：** 如果可以在不过度拟合的前提下构造最小样本，则增加一个能复现“畸形 Accept + 后续合法 Presentation user-data”的 trace 或 DER fixture。

**验收标准：**
- [ ] 测试在 fallback 前失败，在 fallback 后通过。
- [ ] 测试验证转发效果或诊断输出。
- [ ] fixture 足够小，便于维护。

**验证方式：**
- [ ] `cd testing && btest -d tests.<new-test-name>`
- [ ] 完整 `btest -d` 通过。

**依赖：** 任务 4

**可能涉及文件：**
- `testing/tests/*`
- `testing/Traces/*`
- `testing/Baseline/*`

**工作量估计：** M

#### 任务 7：增加 MMS 集成回放检查

**说明：** 增加或记录一个集成检查，用完整 MMS 插件链路回放已知 MMS pcap。

**验收标准：**
- [ ] 命令能验证失败样本和成功样本的 `mms::mms_pdu` 数量。
- [ ] 命令能在预期场景验证 `mms_name_list.log` 或 `mms_var_access.log`。
- [ ] 输出能清楚区分 parser 兼容性和 MMS 业务日志行为。

**验证方式：**
- [ ] 如果 fallback 足够，`iec61850_get_name_list.pcap` 能到达 GetNameList PDU。
- [ ] 如果 fallback 足够，`iec61850_read.pcap` 能到达 Read PDU。
- [ ] 如果 fallback 足够，`iec61850_write.pcap` 能到达 Write PDU。

**依赖：** 任务 4

**可能涉及文件：**
- `testing/tests/*` 或 `docs/*`
- 可选：`tasks/verification-notes.md`

**工作量估计：** M

### 检查点：测试覆盖确认

- [ ] PRES 单元/btest 覆盖通过。
- [ ] 完整 MMS 回放检查显示预期改善。
- [ ] 成功 MMS 样本输出不变。

### 阶段 4：安装与文档更新

#### 任务 8：重新构建并安装 patched PRES

**说明：** 将修复后的 `icsnpp-pres` 安装到 `/usr/local/zeek`，并确认 Zeek 能看到更新后的插件。

**验收标准：**
- [ ] 构建成功。
- [ ] 安装成功。
- [ ] `zeek -NN` 仍能看到 `OSS::PRES`。
- [ ] TPKT/COTP/SESS/PRES/ACSE/MMS analyzer 注册没有回退。

**验证方式：**
- [ ] `cmake --build build --target install`
- [ ] `zeek -NN | rg -i 'PRES|ACSE|MMS|SESS|COTP|TPKT'`

**依赖：** “测试覆盖确认”检查点

**可能涉及文件：** 无

**工作量估计：** XS

#### 任务 9：更新项目 MMS 设计说明

**说明：** 在上层 MMS 设计文档中记录实际修复方式、限制和样本结果。

**验收标准：**
- [ ] `MMS_PLUGIN_V1_DESIGN.md` 区分严格解析、fallback 解析和仍不支持的样本。
- [ ] 文档说明 fallback 不依赖 SCD/CID/ICD。
- [ ] 文档说明 `icsnpp-sess` 是否仍需后续补丁。

**验证方式：**
- [ ] `git diff --check`
- [ ] 如果输出发生变化，重新生成 quickstart 样本表。

**依赖：** 任务 8

**可能涉及文件：**
- `/home/work/openSource/ics-security/ics-Behavioral-Analysis/MMS_PLUGIN_V1_DESIGN.md`

**工作量估计：** S

## 风险与缓解

| 风险 | 影响 | 缓解措施 |
| --- | --- | --- |
| fallback 将畸形 bytes 转发给 MMS | 高 | 要求 context ID 已知且 encoding 为 `single_ASN1_type`；保留解析 weird。 |
| 正常样本产生重复 MMS 事件 | 高 | 只在严格路径未转发时运行 fallback；对比已知正常样本 PDU 数量。 |
| 根因实际在 `icsnpp-sess` | 中 | 任务 2 作为显式门禁；如果 PRES 没收到 payload，切换修复层。 |
| btest fixture 难以构造 | 中 | 先记录集成回放验证；之后再补最小 fixture。 |
| 本地安装包被 zkg 旧版本覆盖 | 中 | 安装后验证 plugin path、构建输出和 `zeek -NN`。 |

## 待确认问题

- 第一类失败 pcap 的后续 DATA TRANSFER bytes 是否进入 `PRES_Analyzer::DeliverPacket()`？
- fallback 使用情况只通过 `weird.log` 暴露，还是也增加可选 PRES 日志字段？
- fallback 是对所有已知 OID 通用生效，还是首期仅限制在 MMS OID `1.0.9506.2.1` 以降低风险？

## 推荐实施顺序

1. 先完成任务 1 和任务 2，不急于改代码。
2. 如果确认 PRES 收到后续 bytes，再实施任务 3 和任务 4。
3. 在增加诊断前，先验证正常样本和失败样本的运行行为。
4. 运行行为确认后，再补测试。
5. 最后安装并更新上层 MMS 文档。
