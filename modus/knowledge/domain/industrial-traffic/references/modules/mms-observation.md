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
    - plugins/mms/plugin/scripts/events.zeek
    - plugins/mms/plugin/scripts/pairing.zeek
    - plugins/mms/scripts/pdu_log.zeek
    - plugins/mms/scripts/var_access.zeek
    - plugins/mms/testing/tests/mms-read-journal.btest
    - plugins/mms/testing/tests/mms-pdu-json-read.zeek
    - plugins/mms/testing/tests/mms-read-var-access-invoke-id.zeek
    - plugins/mms/testing/Traces/read-journal-session.pcap
  locations:
    - path: plugins/pres/plugin/src/Analyzer.cc
      symbol: PRES_Analyzer::forward
      startLine: 222
    - path: plugins/mms/plugin/src/Analyzer.cc
      symbol: Analyzer::DeliverPacket
      startLine: 270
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

若只捕获到响应，可能看到 `unmatched`。同方向在回应前复用相同调用号时，可能看到 `ambiguous`。这两种状态都缺可靠请求上下文，不能从相似时间或相同调用号硬补对象路径。若连 PDU 都未解码，先查看 `weird.log` 和启用的解析状态输出，再核对插件加载和 ISO 栈日志。恢复取证依赖包含请求与响应的原始捕获，或从足够早的样本位置重新回放。

## 修改与验证

服务类型从解码事件流向业务事件与可选 PDU 输出。新增或调整操作投影时，检查原生解码的接受范围、请求关联的失败分支，以及 JSON 和传统字段的兼容。`tests.mms-pdu-json-read` 以脚本事件单独检查两个浮点数与传统流的共存，`tests.mms-read-var-access-invoke-id` 检查变量和变量列表记录中的调用号。对 ReadJournal 的端到端改动，使用上述回放用例重新验证解析、匹配、日志与异常四个环节。相关入口见 [运行和排障](../infrastructure.md#mms-tests)。
