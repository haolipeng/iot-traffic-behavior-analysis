# MMS 日志与事件兼容契约

V1 保留旧字段 `id`、`success`、`diag`。新消费者优先读取规范字段。

| 兼容字段 | 规范字段与语义 |
| --- | --- |
| `id` | `src_ip`、`dst_ip`、`src_port`、`dst_port` 分别取 `id.orig_h`、`id.resp_h`、`id.orig_p`、`id.resp_p`。报文发送方向单独看 `direction`。 |
| `success` | 由 `result` 派生。只有 `result=success` 时为 `T`。`failure`、`unknown` 和 `not_applicable` 均为 `F`。下游统计失败操作时使用 `result=failure`。 |
| `diag` | 原始诊断可选。`error_code` 提供规范错误码，成功使用 `none`，无法映射的失败可使用 `unknown_error`。 |

## 逐 PDU 与业务日志的关联

- `mms::log_pdu` 默认关闭。启用后插件写入 `mms_pdu.log`，业务明细可通过 `uid` 和连接内从 1 开始的 `pdu_seq` 关联。同一 PDU 拆出的多条明细共享序号，请求和响应组合的明细使用产生该行的响应或错误的序号。
- `replay-mms` 额外写出独立观察文件 `zeek/mms-pdus.jsonl`，其 `seq` 在整次回放中递增。`--log-pdu-json` 同时启用插件逐 PDU 日志。两份文件均为 JSON Lines。无调用号时省略 `invoke_id`，出现调用号 `0` 时照常记录。
- Confirmed 响应和独立错误使用 `call_status`。可信匹配记录 `matched`、`request_pdu_seq` 以及可识别的 `request_service`。`unmatched` 和 `ambiguous` 省略请求关联字段。独立错误省略线上 `service`，可信请求的服务写在 `request_service`。

| 服务 | JSON 投影边界 |
| --- | --- |
| Read | `results` 按线上顺序记录 AccessResult，`result_count` 最多为 256。超过上限时设置 `truncated`、`truncation_reason=access_result_limit`，并按 Suricata 的停止计数口径写 `original_count=256`。业务明细优先使用响应自带的变量说明，其次使用已匹配请求。值树最多保留 4096 个节点，树内截断独立记录。 |
| Write | `write_items` 和 `write_results` 分别按线上顺序保留最多 64 项。对象和值数量不符时设置 `write_item_count_mismatch`。孤立响应仍保留各项结果。无法规范化的单项保留类型并标记 `parse_status=unsupported`。命名列表对象在请求首项的 `variable`，明细项通过 `listindex` 定位。 |
| Write 的选择链与控制结构 | `alternate_access` 保存成员、下标、范围或全部元素，裁剪时设置 `alternate_access_truncated`，完整且可表示时还提供 `alternate_path`。识别出的控制结构写入 `control`，`action` 为 `select_with_value`、`operate` 或 `cancel`。保留 `ctlVal`、`T` 和可选 `operTm` 的 MMS 类型，以及 `origin`、`ctlNum`、`test` 和适用的 `check`。`origin` 包含 `orCat` 及 `orIdent`，无效 UTF-8 用 `orIdent_hex`。 |
| GetNameList | 请求记录 `object_class`、`object_scope`、`domain` 和适用的 `continue_after`。响应的 `identifiers` 按顺序保留最多 128 项及重复值。`identifier_count` 为保留数，`observed_identifier_count` 为遇到首个无效标识符前观察数。`identifiers=[]` 表示显式空列表，缺失列表省略该字段。`more_follows` 缺省为 true，`more_follows_present` 记录报文是否携带该字段。截断和解析错误分别记录。 |
| GetVariableAccessAttributes | 可信匹配把请求对象带入响应明细。响应保存 `mms_deletable`、`type_description` 和 `type_description_tree`。可选地址写入 `address`，恢复的 primitive 地址包装写入 `source_type_limit=primitive_optional_address`，无法恢复的解析问题写入 `type_parse_error`。类型树上限为 16 层、每结构 128 个成员、总计 4096 个节点。关闭逐 PDU 日志时，成功恢复的配对响应可通过业务明细的 `attributes` 查看。 |
| GetNamedVariableListAttributes | `object_name` 保存请求列表对象，`mms_deletable` 保存响应的删除标记。`variable_list_present=true`、`variables=[]`、`variable_count=0` 表示显式空列表。缺失列表记录 `variable_list_present=false`，JSON 省略 `variables` 和 `variable_count`，业务明细两列留空并标记 `parse_status=partial`。最多保留 256 个命名成员及重复项，超过上限记录 `variable_list_truncated` 和 `variable_list_truncation_reason=variable_limit`。 |
| InformationReport | 逐 PDU 日志默认保留摘要。双端回放用 `--mms-report-mode detail` 启用完整结果，用 `off` 只保留 PDU 元数据。 |

回放命令、归档结构和比对退出码见 [回放工具说明](../testing/Scripts/README)。当前验收的服务和方向见 [样本清单](../testing/Files/mms-service-json-directions.tsv) 和 [覆盖用例](../testing/tests/mms-service-json-directions.zeek)。

## 文件操作的结果与时间

在 `mms::log_file_service=T` 时，`mms_file_service.log` 对每个完整的 FileDirectory、FileDelete 和 ObtainFile 请求写一条结果。字段名、类型与顺序保持不变。开关 `mms::log_pdu` 只影响此日志是否附带末列 `pdu_seq`。下表的报文决定 `ts`、`direction` 和启用时的 `pdu_seq`。

| 观测情况 | 报文 | `result` | `success` | `parse_status` | `parse_error` |
| --- | --- | --- | --- | --- | --- |
| 匹配且响应有效 | 响应 | `success` | T | `ok` | `none` |
| 匹配 ConfirmedError | 错误 | `failure` | F | `ok` | `none` |
| 缺响应、同号重叠或无效确认 | 请求 | `unknown` | F | `partial` | `request_response_unmatched` |

未收到响应时等到连接结束才写入，因此长连接的请求时间可能早于当前日志文件的开始时间。孤立响应不产生文件操作，错服务响应不消耗原请求。统计时按 `result` 区分失败和未知。通用 `mms_error.log` 仍可记录同一个 ConfirmedError，按文件操作计数时只使用文件明细。

- `file_directory` 的 `file_path` 优先取 `fileSpecification`，缺少时取 `continueAfter`，两者都缺少时保留空路径。
- `file_delete` 记录待删除路径。`obtain_file` 同时记录 `source_file_path`、`destination_file_path` 和组合路径 `源路径 -> 目标路径`。两种操作默认保留高风险标记。缺少目标路径的 ObtainFile 仍保留解析异常，不生成文件操作。
- 文件类错误保留 `diag`。例如文件不存在记为 `file_non_existent`，解码枚举 `file_acces_denied` 规范化为 `file_access_denied`，文件类的“其他”记为 `file_other`。无法识别的错误记为 `unknown_error`。完整映射见[文件服务](../scripts/file_service.zeek)的 `file_error_codes`。

## 服务事件订阅与主动注入

`mms::readRequest`、`mms::readResponse` 等有兼容声明的服务事件支持原有的四参数订阅和带 `pdu_seq` 的五参数订阅。两个订阅版本在开启和关闭 `mms::log_pdu` 时都能收到从 PDU 分发的响应。

直接触发服务事件会通知订阅者，并执行该事件支持的直接日志投影。单独注入 `fileDirectoryRequest`、`fileDeleteRequest` 或 `obtainFileRequest` 时，省略序号或使用默认值 0 即可立即记录 `unknown`。连接内已分配的正序号用于完整 PDU 的事件分发。

脚本需要请求登记、响应匹配、独立错误归属或文件句柄跟踪时，应在 `mms` 模块中投递完整 PDU。下面示例由连接发起端发送请求，由对端发送响应。反向调用交换两个 `is_orig` 值。

```zeek
module mms;

function submit_read(c: connection, invoke_id: int, read: Read_Request,
                     result: Read_Response) {
    local request_service: ConfirmedServiceRequest = [$read=read];
    local request: Confirmed_RequestPDU =
        [$invokeID=invoke_id, $confirmedServiceRequest=request_service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request]);

    local response_service: ConfirmedServiceResponse = [$read=result];
    local response: Confirmed_ResponsePDU =
        [$invokeID=invoke_id, $confirmedServiceResponse=response_service];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response]);
}
```
