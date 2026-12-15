# MMS 解析与配对架构

```mermaid
flowchart LR
    TCP --> TPKT --> COTP --> SESS --> PRES
    PRES --> MMS["MMS analyzer"]
    PRES --> ACSE --> MMS
    MMS --> Decode["BER 解码与 Zeek record 转换"]
    Decode --> PDU["mms_pdu"]
    PDU --> Service["公开服务事件"]
    PDU --> Pairing["Confirmed 调用配对"]
    Service --> Summary["连接摘要与直接投影"]
    Pairing --> Detail["配对明细与逐 PDU 日志"]
```

PRES 根据表示层上下文交付 MMS 载荷。ACSE 也可转交会话建立时携带的应用数据。`Plugin.cc` 把 `MMS` 和从抽象语法 OID `1.0.9506.2.1` 生成的 `ISO_1_0_9506_2_1` 注册到同一个 analyzer 实现。[MMS 注册](../plugin/src/Plugin.cc) · [PRES 分发](../../pres/plugin/src/Analyzer.cc) · [ACSE 分发](../../acse/plugin/src/Analyzer.cc)

| 入口 | 职责 |
| --- | --- |
| [`Analyzer::DeliverPacket`](../plugin/src/Analyzer.cc) | 接收上游交付的载荷和实际发送方向。常规路径依次执行 `ber_decode`、ASN.1 约束检查、Zeek record 转换。部分兼容分支会归一化后重新解码，或从可识别的 Confirmed 响应恢复日志投影。只要生成了 Zeek PDU，就会投递 `mms_pdu`。 |
| [`asn1c/`](../plugin/src/asn1c/) · [`process.cc`](../plugin/src/process.cc) · [`types.zeek`](../plugin/scripts/types.zeek) | 分别定义 BER 解码所用的 C 结构、C 到 Zeek 值的转换和脚本层 record。改动字段时核对 `AssignField` 与 record 定义。 |
| [`events.zeek`](../plugin/scripts/events.zeek) · [`pairing.zeek`](../plugin/scripts/pairing.zeek) | 识别 PDU、分配连接内序号、同步匹配并保存调用结果，再投递公开事件和日志所需的上下文。原生事件签名见 [`events.bif`](../plugin/src/events.bif)。 |
| [`main.zeek`](../scripts/main.zeek) · [`scripts/`](../scripts/) | Identify 和 Initiate 事件填充连接摘要，连接结束时把已积累的摘要写到 `mms.log`。变量访问、文件服务、解析诊断和逐 PDU 记录各有独立日志。 |

## Confirmed 调用的状态

- 请求按**连接、请求方向、`invokeID`**登记。`orig_to_resp` 和 `resp_to_orig` 取自报文发送方，连接两端都可以发起请求。
- 响应查找反方向的同号请求，并校验服务。错服务响应保留待配对请求。独立 ConfirmedError 从可信请求取得服务。同向同号请求重叠时，服务相符的响应或独立错误各终结一次，关联状态保持 `ambiguous`，直到该组待完成调用耗尽。
- 匹配状态和可信请求上下文在终结前保存。Read 响应优先用自己的变量说明，缺少说明时用已匹配请求。Write 响应从匹配请求取得对象和值。连接结束后清理剩余调用。

## 文件句柄的归属与释放

[文件服务](../scripts/file_service.zeek)按 PDU 顺序处理配对层投递的 `project_confirmed_pdu`，直接加载[句柄管理模块](../scripts/file_handles.zeek)。每条连接用 `[请求方向, frsmID]` 保存文件路径。两端都获得句柄 42 时，各自的读取和关闭只访问本端的记录。

| 触发报文 | 请求方向 | 状态与业务日志 |
| --- | --- | --- |
| 配对成功的 FileOpen 响应 | 响应的反方向 | 将请求文件名与响应中的句柄关联，记录打开操作。 |
| FileRead 请求 | 当前方向 | 查询并记录路径，保留句柄。 |
| 配对成功的 FileClose 响应 | 响应的反方向 | 用请求中的句柄查询路径，写入关闭日志后释放命中的映射。 |

`mms_file_service.log` 的 `direction` 始终表示触发报文的方向。查询同时返回路径和命中状态。已登记的空路径仍算命中。查不到句柄时保留空路径，记录 `partial` 和 `file_handle_unmatched`，沿用 `result=success` 和 `success=T`。

未配对或有歧义的打开、关闭响应以及 ConfirmedError 都不改变映射。连接移除时，清理事件排在已投递的文件操作之后，一次清空两个方向。用[双向句柄回归测试](../testing/tests/mms-file-handles.zeek)对照开启和关闭 `mms::log_pdu` 时的结果。

日志字段、关联键和主动注入方式见 [MMS 日志与事件兼容契约](05-field-compatibility-migration.md)。
