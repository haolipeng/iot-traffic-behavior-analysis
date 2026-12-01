# MMS PCAP 分层进入情况观察

本文记录使用本地 Zeek 8.0.8 与 `/home/work/openSource/ics-security`
下同名依赖插件回放 `/home/work/pcaps_dataset` 后，发现的 MMS/IEC61850
MMS 候选样本进入协议栈情况。

统计时间：2026-07-30

## 统计口径

本次只关注文件名或目录语义上看起来像 MMS/IEC61850 MMS 的样本。以下目录
属于其它协议，未产生 MMS 日志是预期结果，不纳入异常候选：

| 目录 | 协议 |
| --- | --- |
| `s7_common/` | S7comm |
| `software_version_test/` | FTP、HTTP、MySQL、Redis、SSH、Telnet 等 |
| `profinet/` | Profinet |
| `profinet_synthetic/` | Profinet |
| `iec61850-goose/` | IEC 61850 GOOSE |

判断一个样本是否进入 MMS 相关栈时，检查 Zeek 输出目录中是否生成以下日志：

| 层级 | 判断日志 |
| --- | --- |
| PRES | `pres.log` |
| ACSE | `acse.log` |
| MMS | 任意 `mms*.log` |

## 未进入 PRES/ACSE/MMS 的 MMS 候选样本

这些样本没有生成 `pres.log`、`acse.log` 或任何 `mms*.log`，因此不能用来验证
MMS 业务日志字段契约。后续如果要覆盖对应 issue，需要先确认样本是否缺少完整
ISO/MMS 栈封装、是否为顶层 PDU 片段，或是否需要专门的测试入口。

| PCAP | 观察结果 | 备注 |
| --- | --- | --- |
| `cancel_response.pcap` | 未进入 PRES/ACSE/MMS | 看起来与 MMS Cancel 相关，但当前 Zeek 回放只生成底层/通用日志。 |
| `conclude_error.pcap` | 未进入 PRES/ACSE/MMS | 看起来与 MMS ConcludeError 相关，但当前 Zeek 回放只生成底层/通用日志。 |
| `get_name_list_full_response.pcap` | 未进入 PRES/ACSE/MMS | 看起来与 GetNameList 响应相关，但当前不能作为 `mms_name_list.log` 验证样本。 |
| `iec61850_read_variable_list_name.pcap` | 未进入 PRES/ACSE/MMS | 看起来与 IEC61850 MMS 变量列表读取相关，但未到达 PRES/ACSE/MMS。 |
| `initiate_error.pcap` | 未进入 PRES/ACSE/MMS | 看起来与 MMS InitiateError 相关，但当前未生成 MMS 解析或错误日志。 |
| `mms_top_level_remaining.pcap` | 未进入 PRES/ACSE/MMS | 看起来是 MMS 顶层/剩余 PDU 样本，可能不是完整 TCP/ISO 会话。 |
| `mms_write/write_07_unknown_alternate_malformed_failure_response.pcap` | 未进入 PRES/ACSE/MMS | Zeek 子进程返回 `134`，发生 abort；需要单独排查。 |
| `read_response_with_data.pcap` | 未进入 PRES/ACSE/MMS | 看起来与 ReadResponse 数据相关，但当前不能作为 `mms_var_access.log` 验证样本。 |
| `unconfirmed_information_report.pcap` | 未进入 PRES/ACSE/MMS | 看起来与 Unconfirmed InformationReport 相关，但当前未触发 MMS 业务日志。 |

## 本次全量统计摘要

在 `/home/work/pcaps_dataset` 下全量回放 88 个 `.pcap` 文件后：

| 分类 | 数量 |
| --- | ---: |
| 同时生成 `pres.log`、`acse.log` 和 `mms*.log` | 35 |
| 未生成 `pres.log`、`acse.log` 或 `mms*.log` | 53 |
| 只进入 PRES，未进入 ACSE/MMS | 0 |
| 进入 PRES/ACSE，但未进入 MMS | 0 |

其中 53 个未进入 MMS 相关栈的样本大多属于 S7comm、软件版本探测、Profinet
或 GOOSE。排除这些其它协议目录后，剩余 9 个 MMS 候选样本列在上表。

## 复现命令要点

回放时使用本地 Zeek 8.0.8：

```text
/home/work/openSource/ics-security/zeek-8.0.8/build/src/zeek
```

依赖插件均使用本仓库 `plugins/` 下的目录：

```text
plugins/tpkt
plugins/cotp
plugins/sess
plugins/pres
plugins/acse
plugins/mms
```

运行时需要显式加载 TPKT/COTP/SESS/PRES/ACSE/MMS 的本地脚本入口，并将
`ZEEK_PLUGIN_PATH` 指向各项目 `build` 目录。更完整的本地回放方式见
`docs/MMS_PLUGIN_BUILD_TEST_QUICKSTART.md`。
