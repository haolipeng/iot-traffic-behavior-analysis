---
schemaVersion: 1
moduleId: industrial-traffic/mms-observation
parent: industrial-traffic
state: observed
realization: implemented
surfaces: [plugin, data]
aliases: [MMS, ReadJournal, mms_pdu.log]
anchors:
  paths:
    - plugins/tpkt/scripts/main.zeek
    - plugins/sess/analyzer/sess.evt
    - plugins/sess/analyzer/zeek_sess.spicy
    - plugins/mms/testing/tests/mms-session-recovery.btest
    - plugins/mms/testing/Traces/session-recovery.pcap
    - plugins/mms/plugin/scripts/events.zeek
    - plugins/mms/plugin/scripts/pairing.zeek
    - plugins/mms/scripts/pdu_log.zeek
    - plugins/mms/scripts/var_access.zeek
    - plugins/mms/scripts/data_tree.zeek
    - plugins/mms/testing/tests/mms-obtain-file-incomplete.btest
    - plugins/mms/testing/Traces/obtain-file-no-destination-203.pcap
    - plugins/mms/testing/Traces/obtain-file-no-destination-206.pcap
    - plugins/mms/testing/tests/mms-invoke-only-response.btest
    - plugins/mms/testing/Traces/invoke-only-response.pcap
    - plugins/mms/testing/tests/mms-data-partial.btest
    - plugins/mms/testing/tests/mms-read-journal.btest
    - plugins/mms/testing/tests/mms-read-journal-json-replay.zeek
    - plugins/mms/testing/Scripts/compare-mms.py
    - plugins/mms/testing/tests/mms-pdu-json-coverage.zeek
    - plugins/mms/testing/tests/mms-unconfirmed-var-access-no-invoke-id.zeek
    - plugins/mms/testing/tests/mms-pdu-json-read.zeek
    - plugins/mms/testing/tests/mms-read-var-access-invoke-id.zeek
    - plugins/mms/testing/Traces/read-journal-session.pcap
  locations:
    - path: plugins/pres/plugin/src/Analyzer.cc
      symbol: PRES_Analyzer::forward
      startLine: 222
    - path: plugins/pres/plugin/src/Analyzer.cc
      symbol: PRES_Analyzer::forward_mms_diagnostic
      startLine: 269
    - path: plugins/mms/plugin/src/Analyzer.cc
      symbol: Analyzer::DeliverPacket
      startLine: 449
    - path: plugins/mms/testing/Scripts/generate-read-journal-fixtures.py
      symbol: main
      startLine: 159
---

# MMS 会话与操作观测

分析员使用 MMS 日志还原连接内发生的读取、写入、文件交换等操作。TCP 连接、PDU 与业务明细有不同粒度。排查时用 `uid` 确定连接，用 `pdu_seq` 确定该连接中的报文，用请求的 `invoke_id` 和方向理解配对。

| 要查的问题 | 可观察结果 | 从哪里入手 |
| --- | --- | --- |
| 对端是否建立会话、是否交换设备标识 | `mms.log` 的连接摘要，按连接结束写入 | [会话与操作日志](../api.md#mms) |
| 具体访问哪个对象、结果怎样 | 名称、变量、变量列表、属性、文件及错误流分开输出 | [数据对象](../object.md#mms) |
| 某个确认请求、响应或服务错误能否关联 | 启用 `mms::log_pdu` 后在 `mms_pdu.log` 查两方向及配对状态 | [配对和重放](#journal) |

<a id="journal"></a>

## 回放 ReadJournal 并核对请求与服务错误

待查的是一次经 TCP/102 捕获的 ReadJournal 交换。每层把已识别出的上层载荷交给下一层。PRES 使用表示上下文与 OID 选择处理器，ACSE 建连用户数据也可以通过上下文转发到上层。MMS 处理器做 BER 解码和约束检查，产生结构化 `mms_pdu` 事件。配对层在当前连接按请求方向和调用号登记请求，为响应或错误收回登记项，再把该 PDU 的关联信息送给输出。ReadJournal 的可选时间范围、起始引用、变量筛选、条目和分页标记由服务投影生成。

<!-- modus:visual:mms-journal -->
```mermaid
sequenceDiagram
    participant T as TCP 与 ISO 栈
    participant M as MMS BER 解码器
    participant P as 请求响应配对
    participant L as PDU JSON 日志
    T->>M: 上层 MMS 载荷和方向
    M->>P: 解码事件
    P->>P: 记录或收回调用号及请求方向
    alt 开启 PDU 日志
        P->>L: PDU 与关联状态
        Note over L: 写入一条 JSON 行
    else 关闭 PDU 日志
        Note over P: 仍可生成常规业务事件
    end
```

**贯穿案例。** `tests.mms-read-journal` 从仓库内的会话样本生成回放输入，先用原生 `test-parser` 检查 BER，再以 `mms::log_pdu=T` 运行 Zeek。用例包含调用号 `7` 的请求和 `object-non-existent` 服务错误。两行的 `uid` 相同，错误行的 `call_status` 为 `matched`，其 `request_pdu_seq` 指回请求行。非法引用用例覆盖解码错误，测试还检查异常在 `weird.log` 有迹可循。以上为样本内的观察结果。

双端测试 `tests.mms-read-journal-json-replay` 使用另一份 TCP/1102 样本。调用 85 返回四条记录，调用 86 从第二条之后续读，返回的两条记录应与前页末两条同序。调用 87 的 `confirmed_error` 没有服务名，需单独核对 EVE 的 `flow_id`、两端地址和端口，以及 Zeek 的请求关联。EVE 的 `direction` 按连接方向解释，`request` 对应 `orig_to_resp`，`response` 对应 `resp_to_orig`。服务角色由 PDU 类型判断。

若只捕获到响应，可能看到 `unmatched`。同方向在回应前复用相同调用号时，可能看到 `ambiguous`。这两种状态都缺可靠请求上下文，不能从相似时间或相同调用号硬补对象路径。若连 PDU 都未解码，先查看 `weird.log` 和启用的解析状态输出，再核对插件加载和 ISO 栈日志。恢复取证依赖包含请求与响应的原始捕获，或从足够早的样本位置重新回放。

## 会话层异常后的下一次请求

COTP 把一条传输服务数据单元（TSDU）交给 SESS。会话层解码失败时，Zeek 报告 `sess_parse_error`，跳过当前单元的剩余内容，从下一条独立的 TSDU 继续处理。已产生的事件保留。仅凭解码异常或 TCP 缺口无法把未配对请求记为成功。

在 `tests.mms-session-recovery` 中，调用 2 的会话层长度字段不完整，调用 4 的响应缺失首段。后者可观察到 16 字节的 TCP 缺口。两次都只保留请求，随后调用 3、5 的响应在同一连接正常配对。

## 确认响应只有调用号时

在 `tests.mms-invoke-only-response` 中，第 14、18 帧都只有调用号 0，缺少服务字段。开启 `mms::log_pdu=T` 后，两帧分别写入一条 `confirmed_response`，保留方向和 `invoke_id`，标记 `service=unknown` 和 `call_status=unmatched`。`weird.log` 仍可见 `mms_parse_error`。不能据此推断前面的 GetNameList 请求已成功，也不能把缺少服务字段解释为空名称列表。

仅当常规解码失败、外层确认响应完整且内容恰好是一个合法的 32 位无符号调用号时，才补记这种响应。关闭 PDU 日志时，样本仍产生原来的 4 个通用事件并保留解析错误。开启后共 6 个事件，只有第 4 和第 6 个带有仅含调用号的标记。两种配置下都不生成名称列表业务记录。

对于只有调用号的响应，按当前连接、反向的请求方向和调用号查看待处理调用。若该键的同号请求发生重叠，记录 `call_status=ambiguous`，直至完整响应或确认错误将待处理计数清零。其他情况记录 `unmatched`。两种状态都省略 `request_pdu_seq` 和 `request_service`。补记本身不减少计数，也不触发服务投影。即使只有一笔服务同样为 `unknown` 的待处理请求，随后收到可匹配的确认错误时仍能关联原请求。

## ObtainFile 请求缺少目标文件时

在 `tests.mms-obtain-file-incomplete` 的两个样本中，第 12 帧分别使用调用号 203 和 206。两帧都包含源文件名，但没有目标文件名。打开 `mms::log_pdu` 后，若常规解码失败且请求边界完整，调用号和 ObtainFile 服务可确认，服务体仅有可选的源服务器字段和完整的源路径，`mms_pdu.log` 保留请求方向、调用号和 `service=obtain_file`。与这些样本的 EVE 一样，省略全部文件名和服务器字段。

该请求可以按调用号、方向和服务关联后续响应。第 14 帧的响应通过 `request_pdu_seq` 指向第 3 条 PDU。`matched` 仅表示请求与响应能够对应，不能据此判定发生了文件传输。`mms_parse_error` 仍然保留，不触发 `obtainFileRequest`，也不生成文件操作记录。关闭 PDU 日志时沿用原有的解码失败处理。

## Read 和 Write 只解出部分数据时

启用 `mms::log_pdu=T` 后，`weird.log` 中的 `pres_parse_error` 可以与同一报文的 MMS 记录同时出现。对于已确认的 MMS 上下文，表示层可以把外层边界完整的单条 Read 响应或 Write 请求交给 MMS 处理器复核。若数组或结构内的子项无法完整读取，处理器保留此前的完整子项，并从该容器结束处继续读取外层成员。重新解码和约束检查通过后，报文进入原有配对和日志流程。缺少完整顶层值时，这条路径不会补造结果。

检查 `mms_pdu.log` 时，沿 `results[].data` 或 `write_items[].data` 查看 `truncated`。受损容器及其祖先均标记为 `true`。Read 响应顶层的 `truncated` 单独表示结果列表是否截断。在 `tests.mms-data-partial` 的两份样本中，内层值 7 和外层值 42 都保留，调用号 100 的响应能关联到请求。关闭 PDU 日志时不启用此恢复路径。

## InformationReport 有读数却没有变量明细时

显式变量列表按原始下标与结果一一对应。某个结果没有对应的变量，或该变量没有名称时，跳过这一项的变量明细，后面的结果仍按原下标匹配。命名列表继续按列表名和结果下标记录。

在 `tests.mms-pdu-json-coverage` 的不支持访问方式样本中，启用逐 PDU 日志和报告明细后，`mms_pdu.log` 保留 `variable_access_unsupported_tag=2` 和布尔结果 `true`。该报告没有可定位的变量名或列表名，因此没有对应的变量明细。复查时同步检查 Zeek 运行日志，退出码为 0 时仍可能有脚本错误。

## 修改与验证

服务类型从解码事件流向业务事件与可选 PDU 输出。新增或调整操作投影时，检查原生解码的接受范围、请求关联的失败分支，以及 JSON 和传统字段的兼容。`tests.mms-pdu-json-read` 以脚本事件单独检查两个浮点数与传统流的共存，`tests.mms-read-var-access-invoke-id` 检查变量和变量列表记录中的调用号。对 ReadJournal 的端到端改动，使用上述回放用例重新验证解析、匹配、日志与异常四个环节。相关入口见 [运行和排障](../infrastructure.md#mms-tests)。
