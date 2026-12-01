# MMS 插件能力盘点与二开差距分析

## 1. 目标

本文档用于梳理 `icsnpp-mms` 的当前能力和协议日志输出字段，核实其与本项目 MMS 行为日志字段契约之间的差距，并据此确定 fork `icsnpp-mms` 后需要二次开发的功能清单。

本文档只回答三个问题：

```text
1. 现有 icsnpp-mms 能解析什么、当前会输出哪些 Zeek 日志字段。
2. 现有字段和项目需要字段相比，哪些能复用，哪些需要规范化或补齐。
3. fork icsnpp-mms 后，需要补哪些脚本逻辑、日志字段、请求响应关联和测试用例。
```

约束：

```text
首期 MMS 检测只依赖镜像流量中实际解析到的内容。
不依赖 SCD/CID/ICD、资产清单、信号点表或人工语义映射。
MMS 插件只负责协议解析、事件分发、日志输出和字段规范化，不生成行为告警。
通信关系基线、窗口统计和基线比对字段判定口径以 COMM_TRAFFIC_V1_DESIGN.md 为准。
```

## 2. 验证结论摘要

按 `/home/work/openSource/ics-security/icsnpp-mms/docs/MMS_PLUGIN_BUILD_TEST_QUICKSTART.md` 执行本地验证。测试日期：2026-07-17。验证环境中 MMS 插件已构建、安装成功，`tests.parser`、`tests.show-plugin` 均通过，Zeek 可见 TPKT/COTP/SESS/PRES/ACSE/MMS 等 analyzer。

本轮验证是在 `icsnpp-sess` 兼容修复后重新执行，结论按二开影响分为三类：

```text
1. 已进入 MMS analyzer，但业务日志覆盖不足：
   iec61850_get_name_list/read/write/mms-readRequest 等样本后续 Confirmed PDU 已进入 MMS analyzer，
   但 request-side、unmatched-side、ConfirmedError 等场景仍缺业务日志落盘。

2. 未进入 MMS analyzer，属于下层封装或建链问题：
   get_name_list_full_response 仍只生成 conn/tpkt/cotp，不应作为 MMS 服务级字段缺失的直接证据。

3. 已进入 MMS analyzer，但服务级日志缺失：
   file download/upload 样本已进入 MMS analyzer，但文件操作类服务级事件和日志仍未落盘。
```

因此，fork `icsnpp-mms` 后的二开重点不是重写底层 MMS BER 解码，而是补齐脚本层事件分发、请求/响应关联、错误响应、文件服务日志、字段规范化和 parse/weird 映射。详细样本回放和复核记录见附录 A。

## 3. icsnpp-mms 当前能力

可以把当前 `icsnpp-mms` 的能力分成三类：能直接复用、已有基础但还不完整、需要二开补齐。

### 3.1 能直接复用的能力

- 已注册 MMS analyzer，名称包括 `MMS` 和 `ISO:1.0.9506.2.1`。
- C++ 层已经能解析 MMS PDU，并把 `MMSpdu`、Confirmed Request、Confirmed Response、Confirmed Error 等结构转换成 Zeek 类型。
- 插件已经通过 BIF 抛出统一入口事件：`mms::mms_pdu(c, is_orig, apdu)`。
- 现有脚本已经能输出部分 MMS 日志，例如 `mms.log`、`mms_name_list.log`、`mms_var_access.log` 等。

### 3.2 已有基础但还不完整的能力

- `plugin/scripts/events.zeek` 已经分发 Read、Write、GetNameList、变量属性查询和 InformationReport 等事件，但覆盖范围还不完整。
- 现有脚本已经用 `invokeID` 做部分请求/响应关联，例如 Read、Write、GetNameList 和属性查询；但 `invokeID` 没有继续传到最终业务日志。
- InformationReport 已有变量上报分发逻辑，但相关字段仍需要统一成项目日志口径。
- 代码层已有部分服务分发逻辑，但本次实测只有部分样本真正产出 MMS 业务日志，不能把“代码中有分支”直接等同于“项目已可用”。

### 3.3 需要二开补齐的缺口

- 现有 `mms.log` 是连接/设备识别日志，不是完整的 MMS 行为日志；其他 MMS 类型由不同日志承载，需要统一字段口径。
- FileOpen、FileRead、FileClose、FileDelete、FileDirectory、ObtainFile 等文件服务还缺少脚本层事件分发、句柄关联和日志落盘。
- Cancel、Conclude、Reject 等服务级事件和通用错误响应日志仍需补齐或样本验证。
- 读写类 ConfirmedError 需要补充和请求上下文的配对逻辑。
- `src_mac/dst_mac`、`parse_status/parse_error`、基线比对事实字段不是 `icsnpp-mms` 原生输出，需要项目侧补齐或预留接口。
- Select、Operate、Cancel 等 IEC 61850 控制语义不能依赖 SCD/CID，只能基于流量中的对象路径、服务类型和值做保守映射。

## 4. 现有日志字段

本次实际观察到的 MMS 业务日志字段如下。

`mms.log`：

```text
ts
uid
id.orig_h
id.orig_p
id.resp_h
id.resp_p
deviceVendor
deviceModel
deviceRevision
protocolVersion
parameterCBB
servicesSupported
```

`mms_name_list.log`：

```text
ts
uid
id.orig_h
id.orig_p
id.resp_h
id.resp_p
class
scope
domain
value
success
diag
```

`mms_var_access.log`：

```text
ts
uid
id.orig_h
id.orig_p
id.resp_h
id.resp_p
operation
variable
value
success
diag
```

Write 样本中的 `mms_var_access.log` 示例：

```text
operation=write
variable=LD1::CSWI1$Oper
value={"type": "boolean", "value": "T"}
success=T
diag=-
```

源码中已默认定义并加载的其他 MMS 业务日志类型如下；本次样本是否产出对应记录仍需要继续验证：

```text
mms_varlist_access.log
mms_var_attributes.log
mms_varlist_attributes.log
```

当前源码未发现独立的文件操作类日志、通用错误响应日志或 parse 状态日志。

## 5. 项目需要的字段

项目 MMS 行为日志目标字段如下。字段可以分布在多个 MMS 日志文件中，不要求全部合并进单一 `mms.log`。

```text
ts
uid
src_ip
dst_ip
src_mac
dst_mac
src_port
dst_port
direction
operation
invoke_id
object_path
ld
ln
do
da
file_path
result
error_code
is_high_risk_operation
src_ip_seen
src_mac_seen
mms_ip_pair_seen
mms_full_pair_seen
parse_status
parse_error
```

字段说明：

- `src_ip_seen`、`src_mac_seen`、`mms_ip_pair_seen`、`mms_full_pair_seen` 是通信关系/基线比对模块补齐的事实字段，采用 `T/F/-` 三态语义，不代表告警结论：`T` 表示已执行比对且命中，`F` 表示已执行比对但未命中，`-` 表示未执行比对、基线未加载或不适用。unknown 类告警只消费 `F`，不能把 `-` 当作未知或未命中。
- `ld`、`ln`、`do`、`da` 从 `object_path` 尽力拆分；拆不出不影响 `parse_status`。
- `src_mac/dst_mac` 缺失不应直接导致 `failed`；MMS 是 TCP/IP 承载协议，二层地址缺失时仍可用于 IP 级审计和统计，此时应设置 `partial + missing_l2_addr`。

## 6. operation / result / parse 字段口径

`operation` 目标枚举：

```text
Associate
Initiate
Release
Abort
Read
Write
GetNameList
GetVariableAccessAttributes
GetNamedVariableListAttributes
SetDataValues
SetDataSetValues
Replace
Select
Operate
Cancel
FileOpen
FileRead
FileClose
FileDelete
FileDirectory
ObtainFile
FileWrite
Conclude
Unknown
```

P1 操作优先按 MMS service 直接映射：

```text
Read                         -> Read
Write                        -> Write
GetNameList                  -> GetNameList
GetVariableAccessAttributes  -> GetVariableAccessAttributes
GetNamedVariableListAttributes -> GetNamedVariableListAttributes
FileOpen                     -> FileOpen
FileRead                     -> FileRead
FileClose                    -> FileClose
FileDelete                   -> FileDelete
FileDirectory                -> FileDirectory
ObtainFile                   -> ObtainFile
Initiate Request/Response    -> Initiate
Conclude Request/Response    -> Conclude
Cancel Request/Response      -> Cancel
```

IEC 61850 控制和数据集语义按可观测对象路径做保守增强：

```text
Write 到可可靠识别的 Select/SBO/SBOw 对象路径 -> Select
Write 到可可靠识别的 Oper 对象路径           -> Operate
Write 到可可靠识别的 Cancel 对象路径         -> Cancel
Write 到可可靠识别的数据值对象路径           -> SetDataValues
Write 到可可靠识别的数据集相关对象路径       -> SetDataSetValues 或 Replace
无法可靠识别时                            -> Write
```

文件写入/下载类语义需要按实际 PDU 和流量方向保守归一：

```text
能可靠判断为向设备写入文件内容的文件服务序列 -> FileWrite
无法可靠判断写入方向或文件路径时              -> 保留原始 File* operation，并设置 partial 原因
```

`result` 目标枚举：

```text
success
failure
unknown
not_applicable
```

`error_code` 目标枚举：

```text
none
access_denied
object_non_existent
type_inconsistent
temporarily_unavailable
object_access_unsupported
hardware_fault
timeout
rejected
malformed_response
unknown_error
```

`error_code` 口径：

现有 `diag` 保留为原始错误信息；新增 `error_code` 作为统一错误枚举，供检索、统计和行为分析使用。成功时 `result=success,error_code=none`；失败或错误 PDU 时 `result=failure,error_code` 按规则归一；无法可靠映射时使用 `unknown_error`，原始错误仍保留在 `diag`。

`parse_status` 目标枚举：

```text
ok
partial
failed
```

`parse_error` 目标枚举：

```text
none
missing_l2_addr
tpkt_error
cotp_error
session_or_presentation_error
mms_truncated
ber_error
unsupported_mms
missing_required_field
request_response_unmatched
```

`invoke_id` 口径：

`invoke_id` 来自 MMS Confirmed Request/Response/Error PDU，用于匹配同一次请求和响应。当前 `icsnpp-mms` 的脚本事件层已经读取并使用 `invokeID` 做请求/响应缓存和配对，例如 Read、Write、GetNameList、变量属性查询等服务；但派生的变量级事件、配对级事件和最终日志 record 没有继续携带或输出该字段。

因此二开时不需要重新从 ASN.1 层解析 `invokeID`，重点是沿 `mms_pdu -> 服务级事件 -> 变量级/配对级事件 -> 日志` 链路继续传递，并在业务日志中统一落盘。

对于 `InformationReport` 等 Unconfirmed PDU，协议本身没有 `invokeID`，对应日志中的 `invoke_id` 应留空。

`file_path` 口径：

`file_path` 采用保守提取策略：FileOpen、FileDelete、FileDirectory、ObtainFile 等请求中能直接观察到文件名时直接填充；FileRead、FileClose 仅在能通过 FileOpen_Response 的 frsmID 关联回文件名时填充。关联失败时不猜测 `file_path`，可保留 file_handle 辅助上下文，并设置 `partial / request_response_unmatched`。

当前 `icsnpp-mms` 在 ASN.1/Zeek 类型层已经包含文件服务结构，但脚本层未实现文件服务事件分发、句柄关联和日志落盘。

## 7. 字段差距核实表

| 项目目标字段 | 现有 icsnpp-mms 输出情况 | fork 二开要求 |
| --- | --- | --- |
| `ts` | `mms.log`、`mms_name_list.log`、`mms_var_access.log`、`mms_varlist_access.log`、`mms_var_attributes.log`、`mms_varlist_attributes.log` 已有 | 直接复用 |
| `uid` | 已有 | 直接复用 |
| `src_ip` / `dst_ip` | 现有字段为 `id.orig_h` / `id.resp_h` | 统一重命名或适配输出 |
| `src_port` / `dst_port` | 现有字段为 `id.orig_p` / `id.resp_p` | 统一重命名或适配输出 |
| `src_mac` / `dst_mac` | 未在现有 MMS 业务日志中输出 | 对接 L2 观测或通信关系模块；缺失时 `partial` |
| `direction` | 未输出；`mms_pdu` 事件带 `is_orig`，但现有业务事件和日志未继续传递该方向信息 | 在 `mms_pdu` 分发链路中继续传递或缓存 `is_orig`，并结合 Zeek connection 语义补齐 |
| `operation` | `mms_var_access.log` 已有部分 `operation`，例如 `write` | 统一枚举大小写和语义，扩展到多日志类型 |
| `invoke_id` | 事件层已携带并用于请求/响应关联，但现有 MMS 业务日志未输出 | 在 Confirmed Request/Response/Error 分发链路中继续传递 `invokeID`，并在相关业务日志中落盘；Unconfirmed PDU 无 `invokeID` 时留空 |
| `object_path` | `mms_var_access.log.variable`、`mms_name_list.log.domain/value` 可作为输入 | 统一为 `object_path`，必要时保留原字段上下文 |
| `ld` / `ln` / `do` / `da` | 未输出 | 从 `object_path` 尽力拆分；失败不降级 |
| `file_path` | 类型层已有 FileOpen/FileRead/FileClose/FileDelete/FileDirectory/ObtainFile 等结构，但现有脚本未产出文件操作日志 | 采用保守提取策略：直接可见文件名时填充；FileRead/FileClose 通过 frsmID 句柄关联回填，关联失败时留空并标记 `partial / request_response_unmatched` |
| `result` | 现有字段为 `success` | 规范化为 `success/failure/unknown/not_applicable` |
| `error_code` | 现有部分业务日志已有 `diag`，但错误覆盖和枚举口径不统一 | 保留 `diag` 原始值，新增统一 `error_code`；成功为 `none`，无法映射为 `unknown_error` |
| `is_high_risk_operation` | 未输出 | 基于规范化 `operation` 静态集合计算 |
| `src_ip_seen` / `src_mac_seen` | 未输出 | 由通信关系/基线模块补齐，使用 `T/F/-` 三态语义；判定口径不在 MMS 解析层 |
| `mms_ip_pair_seen` / `mms_full_pair_seen` | 未输出 | 由通信关系/基线模块补齐，使用 `T/F/-` 三态语义；判定口径不在 MMS 解析层 |
| `parse_status` / `parse_error` | 未输出；解析异常散落在 `weird.log` | 在 MMS 业务日志中补齐，映射 ISO 栈和 MMS parse weird |

## 8. fork 二开功能清单

fork `icsnpp-mms` 后需要实现：

```text
1. 保留现有多日志模型，但在每类 MMS 业务日志中补齐统一字段口径。
2. 将 id.orig_h/id.resp_h/id.orig_p/id.resp_p 适配为项目字段 src_ip/dst_ip/src_port/dst_port。
3. 增加 direction、invoke_id、object_path、result、error_code、is_high_risk_operation、parse_status、parse_error 字段。
4. 完善现有 invokeID 关联链路：将已用于请求/响应配对的 invokeID 继续传递到变量级/配对级事件和业务日志，并补齐错误响应、文件服务等未覆盖场景。
5. 补齐 FileOpen/FileRead/FileClose/FileDelete/FileDirectory/ObtainFile 等文件服务事件分发、日志落盘和 file_path/file_handle 关联。
6. 补齐 ConfirmedError、Reject、CancelError、ConcludeError、DataAccessError 的可观测字段和错误码映射。
7. 将 success/diag 规范化为 result/error_code。
8. 将已观察到的 weird 映射到 parse_status/parse_error，避免解析失败只散落在 weird.log。
9. 为 src_mac/dst_mac 和基线事实字段预留补齐接口；字段判定口径由 COMM_TRAFFIC_V1_DESIGN.md 定义。
10. 对只到达 ISO 栈日志、未产出 MMS 业务日志的样本建立回归用例，确认是样本截断、下层分发、presentation context 还是 MMS 事件覆盖不足。
11. 继续坚持不依赖 SCD/CID/ICD、资产清单、信号点表或人工语义映射；无法仅靠流量可靠识别的业务含义进入后续增强清单。
```

## 附录 A. 验证样本与测试细节

环境摘要：

```text
Zeek 版本：8.0.8-debug
Zeek 前缀：/usr/local/zeek
MMS 插件：构建、安装成功
btest：tests.parser、tests.show-plugin 均通过
Analyzer 可见：TPKT/COTP/SESS/PRES/ACSE/MMS，以及 ISO_2_2_1_0_1、ISO_1_0_9506_2_1
```

输出目录：

```text
/tmp/icsnpp-mms-v1-design-rerun
/tmp/icsnpp-mms-v1-design-pdu-counts
```

核心样本回放结果：

| PCAP | exit | MMS 相关日志 | weird | 说明 |
| --- | ---: | --- | ---: | --- |
| `client-server-mms.pcap` | 0 | `mms.log` 1 行，`mms_name_list.log` 5 行 | 1 | 可解析 Identify/GetNameList 类输出。 |
| `client-server-mms-clean.pcap` | 0 | `mms.log` 1 行，`mms_name_list.log` 5 行 | 1 | 与基础样本一致。 |
| `iec61850_get_name_list.pcap` | 0 | `mms.log` 1 行 | 1 | SESS 兼容修复后已进入 MMS analyzer，但仍未产出 `mms_name_list.log`。 |
| `get_name_list_full_response.pcap` | 0 | 无 MMS 业务日志 | 0 | 仍只生成 `conn/tpkt/cotp` 日志。 |
| `iec61850_read.pcap` | 0 | `mms.log` 1 行 | 1 | SESS 兼容修复后已进入 MMS analyzer，但仍未产出读变量业务日志。 |
| `mms-readRequest.pcap` | 0 | `mms.log` 1 行 | 0 | SESS 兼容修复后已进入 MMS analyzer，但仍未产出读变量业务日志。 |
| `iec61850_write.pcap` | 0 | `mms.log` 1 行 | 1 | SESS 兼容修复后已进入 MMS analyzer，但仍未产出写变量业务日志。 |
| `mms_write/write_02_domain_boolean_success_response.pcap` | 0 | `mms_var_access.log` 1 行 | 0 | 可解析 Write 变量和值。 |
| `mms_file_transfer/iec61850_mms_file_download.pcap` | 0 | `mms.log` 1 行 | 2 | 只看到会话/能力日志，未看到文件操作日志。 |
| `mms_file_transfer/iec61850_mms_file_upload.pcap` | 0 | `mms.log` 1 行 | 1 | 只看到会话/能力日志，未看到文件操作日志。 |
| `initiate_error.pcap` | 0 | 无 MMS 业务日志 | 0 | 只生成 `conn/tpkt/cotp` 日志。 |
| `conclude_error.pcap` | 0 | 无 MMS 业务日志 | 0 | 只生成 `conn/tpkt/cotp` 日志。 |

回放期间 `zeek.stderr` 均为空。`weird.log` 中观察到：

```text
client-server-mms*.pcap                 pres_parse_error unable to parse packet
iec61850_get_name_list.pcap             mms_parse_error unable to parse packet
iec61850_read.pcap                      mms_parse_error unable to parse packet
iec61850_write.pcap                     mms_parse_error unable to parse packet
iec61850_mms_file_download.pcap         pres_parse_error unable to parse packet
iec61850_mms_file_download.pcap         mms_parse_error unable to parse packet
iec61850_mms_file_upload.pcap           mms_parse_error unable to parse packet
```

Zeek `mms::mms_pdu` 事件计数：

| PCAP | orig PDU | resp PDU | pres_accept | pres_data | 结论 |
| --- | ---: | ---: | ---: | ---: | --- |
| `client-server-mms.pcap` | 10 | 6 | 1 | 14 | 正常进入 MMS analyzer，并产生 `mms_name_list.log`。 |
| `iec61850_get_name_list.pcap` | 3 | 1 | 1 | 4 | 后续 Confirmed PDU 已进入 MMS analyzer；业务日志仍需补齐 request/error 场景。 |
| `iec61850_read.pcap` | 3 | 2 | 1 | 4 | 后续 Read PDU 已进入 MMS analyzer；业务日志仍需补齐 request/error 场景。 |
| `mms-readRequest.pcap` | 3 | 1 | 1 | 2 | 后续 Read PDU 已进入 MMS analyzer；业务日志仍需补齐 request-only 场景。 |
| `iec61850_write.pcap` | 3 | 1 | 1 | 4 | 后续 Write PDU 已进入 MMS analyzer；业务日志仍需补齐 request/error 场景。 |
| `mms_write/write_02_domain_boolean_success_response.pcap` | 3 | 2 | 0 | 4 | 正常进入 MMS analyzer，并产生 `mms_var_access.log`。 |
| `get_name_list_full_response.pcap` | 0 | 0 | 0 | 0 | 未进入 MMS analyzer。 |

`tshark` 与 Zeek 复核要点：

```text
iec61850_get_name_list/read/write/mms-readRequest 这一组样本：
  Wireshark 能在后续帧中显示 Confirmed Request/Response。
  服务端 Session Accept 帧仍被标记为 Malformed Packet，Session user data 长度为 0。
  SESS 兼容修复后，Zeek 已能继续向 PRES/MMS 交付后续 DATA TRANSFER。
  这组样本不再属于“MMS analyzer 没收到业务 PDU”，而属于“MMS 已收到 PDU，但业务日志分发/错误场景落盘仍不完整”。

get_name_list_full_response.pcap：
  COTP CR/CC 连接阶段本身不完整，TPKT 后只有简化的 COTP 字节，缺少正常 TSAP 参数。
  Zeek 只生成 conn/tpkt/cotp_conn，不生成 sess/pres/acse/mms。
  Wireshark 后续仍可用启发式方式显示部分 MMS，但 Zeek 的状态化协议栈不会把它作为已建立的 MMS 会话交付。
```

回归样本集需要同时保留：

```text
1. SESS/PRES 兼容性样本，用来保证后续 PDU 能进入 MMS analyzer。
2. MMS 服务级日志样本，用来验证 GetNameList/Read/Write/File/错误响应等业务日志是否落盘。
3. 下层封装失败样本，用来确认 parser/encapsulation failure 与 MMS 服务解析缺口能够被清晰区分。
```
