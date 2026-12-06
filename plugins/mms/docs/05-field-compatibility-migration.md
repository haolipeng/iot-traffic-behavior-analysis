# MMS 字段兼容与迁移说明

本文说明 MMS 日志字段从旧消费口径迁移到规范字段口径时的兼容策略。V1 保留旧字段 `id`、`success`、`diag`，并新增 `src_ip`、`dst_ip`、`src_port`、`dst_port`、`result`、`error_code` 等规范字段。

## V1 兼容策略

V1 的目标是让现有消费者可以渐进迁移，而不是一次性切换字段模型。本轮不删除 `id`、`success`、`diag`：

- `id` 继续保留 Zeek 原生连接四元组，便于已有脚本继续使用 `id.orig_h`、`id.resp_h`、`id.orig_p`、`id.resp_p`。
- `success` 继续保留布尔结果口径，便于已有告警和报表继续判断成功或失败。
- `diag` 继续保留原始诊断字符串，便于排查具体 MMS/DataAccess/ServiceError 原因。

新增规范字段用于后续统一消费：

- `src_ip`、`dst_ip`、`src_port`、`dst_port` 提供扁平端点字段。
- `result` 提供统一结果枚举：`success`、`failure`、`unknown`、`not_applicable`。
- `error_code` 提供跨日志族稳定错误码，成功行为使用 `none`。

## 字段对应关系

`id` 对应 `src_ip`、`dst_ip`、`src_port`、`dst_port`：`id.orig_h` 映射到 `src_ip`，`id.resp_h` 映射到 `dst_ip`，`id.orig_p` 映射到 `src_port`，`id.resp_p` 映射到 `dst_port`。

`success` 对应 `result`：`success=T` 映射为 `result=success`，`success=F` 映射为 `result=failure`；无法从旧布尔值表达的可见请求或不适用场景使用 `result=unknown` 或 `result=not_applicable`。

`diag` 对应 `error_code`：`diag` 保留原始诊断文本，`error_code` 写入规范化后的稳定错误码；成功行使用 `error_code=none`，无法映射的失败使用 `error_code=unknown_error`。

## 迁移建议

新消费者优先读取规范字段。旧消费者可以继续读取 `id`、`success`、`diag`，并逐步把端点查询迁移到 `src_ip`、`dst_ip`、`src_port`、`dst_port`，把结果判断迁移到 `result`，把跨日志错误聚合迁移到 `error_code`。

## 新版逐 PDU JSON 试运行

用 `mms::log_pdu=T mms::log_pdu_json=T` 显式启用新版 `mms_pdu.log`。离线回放使用 `replay-mms --log-pdu-json`，每次使用新输出目录。新版记录每个 PDU 一行，数组和嵌套对象可直接由 JSON 解析器读取。旧业务日志继续并行输出。

InformationReport 默认输出摘要，完整结果用 `--mms-report-mode detail` 开启，仅查看 PDU 元数据用 `--mms-report-mode off`。用 `--mms-report-port PORT` 时，新版离线回放为两端配置相同的 TPKT 端口。

```bash
plugins/mms/testing/Scripts/replay-mms "$pcap" "$out" "$suricata_repo" "$zeek_host" "$zeek_repo" --log-pdu-json
python3 plugins/mms/testing/Scripts/compare-mms.py "$out" --all-services
```

逐个服务验证可改用 `--service read` 等选项。比对器直接核对新版日志和 EVE，区分原生 JSON 数组、结果的类型与顺序，并用独立的 Zeek PDU 观测定位日志缺项。

用 `generate-json-coverage-pcaps.py` 补齐离线回放的正例。参数依次是 Suricata 验证仓库中的 `util/generate_mms_service_pcaps.py` 和生成目录，运行环境需要 Scapy。生成器复用已有会话模板。

试运行的 JSON 文件由插件脚本直接写入。默认切换前还需验证生产采集链路和日志轮转，按全覆盖矩阵核对未通过项。

### 服务及 PDU 方向覆盖

[#138](https://github.com/haolipeng/suricata-8.0.4-study/issues/138) 的 [样本清单](../testing/Files/mms-service-json-directions.tsv) 给出每份抓包的预期服务和 PDU 类型。在 Suricata 8.0.4 与 Zeek 9.0.1 上回放了 44 份 `suricata-verify` 样本（`095a4eae`）和 7 份补充的合成抓包。51 份抓包的双端回放均退出 `0`，输入 SHA-256 一致。

| PDU 类型 | 新版 JSON 同包匹配 | 源码或旧格式证据 | 未通过 |
| --- | ---: | ---: | ---: |
| Confirmed 请求 | 41 | 0 | 0 |
| Confirmed 响应 | 41 | 0 | 0 |
| Unconfirmed | 3 | 0 | 0 |

响应标签 29–35 的七个合成正例均匹配。域下载样本的两个空体响应也匹配，`initiate_download_sequence` 和 `terminate_download_sequence` 的调用号分别为 301、304，对应 `pdu_seq` 4、10。已命名的 Unconfirmed 报文保留实际方向并省略调用号。日志契约测试核对了可分发的未命名服务以 `unknown` 记录、调用号 `0` 保留，以及同一连接内只有一条记录使用给定的 PDU 序号。

全服务检查中，`mms-expect-gva-basic` 有两条仅 EVE 可见的 `unknown` 响应（第 5、7 行），`mms-expect-information-report-variables` 有四条仅 EVE 可见的 `unknown` PDU（第 173、174、176、177 行）。两份抓包的 `--all-services` 检查均退出 `1` 并报告 `zeek_pdu_missing`。已命名方向的矩阵计入同包匹配，保留未命名差异计数。原始日志可按抓包回放目录查看。

从 Zeek 插件仓库根目录运行以下命令。将 `verify_repo` 指向对应版本的 suricata-verify 仓库，`zeek_bin` 选用目标宿主上加载当前插件产物的 Zeek 入口。

```bash
testing=plugins/mms/testing
out=$(mktemp -d)
manifest="$testing/Files/mms-service-json-directions.tsv"
python3 "$testing/Scripts/generate-json-coverage-pcaps.py" \
    "$verify_repo/util/generate_mms_service_pcaps.py" "$out/synthetic"
while IFS= read -r pcap; do
    name=$(basename "$(dirname "$pcap")")
    options=(--log-pdu-json)
    case "$pcap" in
        synthetic/*) input="$out/$pcap" ;;
        *) input="$verify_repo/tests-industrial/mms/$pcap" ;;
    esac
    if [[ $name == mms-expect-information-report-variables ]]; then
        options+=(--mms-report-port 1102 --mms-report-mode detail)
    fi
    "$testing/Scripts/replay-mms" "$input" "$out/$name" \
        "$suricata_repo" "$zeek_host" "$zeek_repo" "$zeek_bin" "${options[@]}" || exit
done < <(tail -n +2 "$manifest" | cut -f1 | sort -u)
python3 "$testing/tests/mms-service-json-directions.py" \
    "$testing/Scripts/compare-mms.py" "$manifest" "$out" > "$out/coverage.tsv"
```

矩阵检查器复用逐报文比对，输出输入 SHA-256、EVE 和 Zeek 日志位置及 PDU 序号。删除 Identify 回放的 JSON 日志后运行该检查，退出 `1` 并指出对应输入。目标宿主上运行插件测试时，将对应的回放目录传给 `MMS_JSON_SERVICE_REPLAYS` 可启用矩阵检查。

### 调用关联和管理 PDU

新版 JSON 中，可信关联的 Confirmed 响应和独立 ConfirmedError 写入 `call_status=matched`、`request_pdu_seq`，请求服务可识别时写入 `request_service`。孤立终结报文写入 `unmatched`，关联有歧义时写入 `ambiguous`，这两种状态均省略请求关联字段。独立错误保留 EVE 对应的 `error_class` 和 `error_code`。Read 响应内的失败仍在 `results[].error` 中。[#139](https://github.com/haolipeng/suricata-8.0.4-study/issues/139)

管理 PDU 按类型和流向定位。Cancel 请求和响应保留原调用号，Reject 保留报文中存在的原调用号，Initiate 与 Conclude 省略调用号。Initiate 记录可见的协商整数以及 BER 服务支持位图的十六进制值。Cancel 指定样本使用构造型标签，PRES 保留原编码诊断，逐 PDU JSON 同时保留两条 Cancel 记录。

用 `replay-mms --log-pdu-json` 将下列输入回放到同一父目录 `out` 下的指定子目录。前三份输入取自抓包数据集或 suricata-verify，后三份可由 `generate-call-coverage-pcaps.py` 生成。

| 回放目录 | 输入 |
| --- | --- |
| `read-error` | `iec61850-mms/simulated/sessions/read_and_variable_access_error_session.pcap` |
| `orphan` | `tests-industrial/mms/alerts/mms-service-anomaly-write-response-only/input.pcap` |
| `cancel` | `iec61850-mms/simulated/edge-cases/cancel_response.pcap` |
| `reject` | `reject.pcap` |
| `orphan-error` | `orphan-error.pcap` |
| `same-id` | `same-id.pcap` |

```bash
testing=plugins/mms/testing
python3 "$testing/Scripts/generate-call-coverage-pcaps.py" \
    "$verify_repo/util/generate_mms_service_pcaps.py" "$out/inputs"
python3 "$testing/tests/mms-call-json-replay.py" "$testing/Scripts/compare-mms.py" "$out"
```

也可用 `MMS_CALL_JSON_REPLAYS="$out" make -C plugins/mms/testing test` 运行包含同包断言的插件测试。测试按 PDU 类型直接比较未命名的独立错误和管理记录，并验证并行启用新版 JSON 时旧版 `mms.log` 的列与内容。

## 旧版逐 PDU TSV 与业务明细

`mms::log_pdu` 默认关闭。在线策略可设置 `redef mms::log_pdu = T;`，离线回放可向 `testing/Scripts/replay-mms` 传入 `--log-pdu`。开启后，每个解码进入 `mms_pdu` 事件的报文写一条 `mms_pdu.log`，记录时间、连接 UID 与端点、方向、PDU 类型、服务名和可用的调用号。

用 `uid` 和 `pdu_seq` 关联同一次 Zeek 回放的 PDU 与业务明细。序号在每个连接内从 1 开始。同一个 PDU 拆出的多条变量明细共享序号；组合请求与响应的明细使用生成该行的响应或错误 PDU 序号。无调用号的报文保留空值，调用号 `0` 照常记录。连接摘要仍按连接写入。

关闭时，业务日志的默认列保持原样。开启时，变量访问、变量列表访问、名称列表、变量属性、变量列表属性、文件服务和错误日志追加可选的 `pdu_seq`。跨引擎回放按相同抓包中的端点、方向、服务和观察顺序关联。用 `testing/Scripts/compare-mms.py` 检查 Read 和显式变量 InformationReport 时，旧回放仍可按时间戳核对 Zeek 明细。

Confirmed 响应和独立错误在 `mms_pdu.log` 中记录 `call_status`。可信的反向请求带来 `matched`、`request_pdu_seq` 和可识别时的 `request_service`。只见响应时记为 `unmatched`，同方向同时存在多个同号请求时记为 `ambiguous`。这两种状态的请求关联字段留空。独立错误的线上 `service` 留空，其关联服务单独写入 `request_service`。

Read 和 Write 响应记录 `result_count`。缺少可信请求的 Write 响应仍在 `result_statuses` 中按顺序保留成功状态或访问错误，变量明细只能在已有对象来源时写入。

开启逐 PDU 日志时，Read 响应按线上变量说明优先确定对象，省略变量说明时使用已关联请求。Read 明细的数组和结构按线序保留，限制为每个值最多 4096 个节点，并记录树内的 `truncated`。目标端从记录中得到标签 15 的 OID 组件，比对器用其规范 BER 编码核对源端保留的字节。

Read PDU 的 `result_count` 表示保留的 AccessResult 数量。超过 256 项时，顶层 `truncated` 为真，`truncation_reason` 为 `access_result_limit`。此时 `original_count` 沿用 Suricata Read 提前停止时的计数口径，值为 256。值树截断与 AccessResult 列表截断各有独立状态。

开启逐 PDU 日志时，普通 Write 的 `write_items` 和 `write_results` 以 JSON 保存线上顺序，分别最多保留 64 项。请求项可以只有对象或只有值，数量不一致时记录 `write_item_count_mismatch`。单项的对象和值可带规范表示，无法规范化的值保留类型并写 `parse_status=unsupported`。命名列表另记 `write_variable_list`，变量列表明细用 `listindex` 记录各项位置。

`alternate_access` 依次记录成员、下标、范围或全部元素。裁剪选择链时设置 `alternate_access_truncated`，完整且可表示时提供 `alternate_path`。只见 Write 响应时，`write_results` 仍保留逐项结果，`call_status=unmatched`，请求关联字段留空。

控制写在同一 `write_items` 项内附加 `control`，同时保留线上的 `data` 结构。对象和值按位置配对，识别依据是对象名后缀与对应的结构。`action` 的取值为 `select_with_value`、`operate` 或 `cancel`。`ctlVal`、`T` 和可选的 `operTm` 保留 MMS 数据类型。`origin` 记录 `orCat` 及 UTF-8 文本 `orIdent`，无效 UTF-8 用 `orIdent_hex` 保留字节。`ctlNum` 和 `test` 记录线上值。选择和操作同时记录 `check.interlockcheck` 和 `check.synchrocheck`，取消省略 `check`。普通写和结构不完整的写请求沿用普通值投影。

GetNameList 的 `name_list_request` 记录对象类、范围、域和适用的分页起点。`name_list_response` 按线序保留最多 128 个名称，重复项占据原来的位置。`identifier_count` 是保留数，`observed_identifier_count` 统计遇到首个无效标识符前的有效名称，包含因上限省略的名称。空列表记录 `identifiers: []`，缺少列表时省略该字段。`more_follows` 省略时取默认值 true，`more_follows_present` 标明线上是否携带该字段。`name_list_parse_error` 记录首个解析错误。列表截断和分页状态独立。

逐 PDU 日志可记录只有请求或只有响应的 GetNameList。已识别为 MMS 的表示层上下文中，单个定长 PDV 的内部 BER 损坏时，开启逐 PDU 日志可保留响应诊断。旧 `mms_name_list.log` 仍由正常解码的配对事件产生。

开启逐 PDU 日志时，`mms_var_attributes.log` 按 `pdu_seq` 记录 GetVariableAccessAttributes 的请求与响应。请求项记录对象作用域、域和名称。可信调用关联为响应保留同一个对象。响应记录 `mms_deletable`、`type_description` 和 JSON 类型树。树按线序保留结构成员与数组元素类型，保留成员名的缺省、数组长度及类型参数。树的上限为 16 层嵌套、每结构 128 个成员和总共 4096 个节点。

类型解析失败时，`type_parse_error` 保留诊断，`parse_status=partial`，并保留已解析的 `mms_deletable`。对于源端拒绝的 primitive [1] 可选地址编码，`source_type_limit=primitive_optional_address`。关闭逐 PDU 日志时，变量属性日志继续使用原有的配对行和字段。

开启逐 PDU 日志时，`mms_varlist_attributes.log` 通过 `pdu_seq` 关联 GetNamedVariableListAttributes 的请求与响应。`object_name` 保存请求列表对象，可信的调用关联将该对象带入响应行。`mms_deletable` 保存删除标记。`variables` 按线序保留命名成员及重复项，`variable_count` 表示留存数，最多 256 项。遇到第 257 个有效命名成员时记录 `variable_list_truncated=true` 和 `variable_list_truncation_reason=variable_limit`。

`variable_list_present` 区分空列表和缺少列表。显式空列表记录 `variables=[]`、`variable_count=0`。缺少列表时保留响应与删除标记，两个成员字段留空，并记录 `parse_status=partial`。分段成员由 COTP 重组后交给 MMS。当采集缺少分段时，TCP 缺口可通过 `conn.log` 的 `missed_bytes` 查询，后续表示层解析错误通过 `mms_parse_status.log` 查询。
