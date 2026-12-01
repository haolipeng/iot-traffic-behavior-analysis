# GOOSE 真实样本验收与字段覆盖矩阵

## 验收环境

- 插件目录：`/home/work/openSource/ics-security/icsnpp-iec61850-goose`
- 验收时间：2026-07-30
- 回放输出目录：`tasks/artifacts/goose_acceptance/`
- 回放方式：使用当前 `icsnpp-iec61850-goose/scripts` 加载插件脚本，并对设计文档指定的 4 个 PCAP 执行 `zeek -Cr`
- 基线配置：默认未加载 GOOSE 基线，因此 `src_mac_seen` 和 `goose_publisher_seen` 输出为 unset，即 `-`

## 真实样本验收结果

| 样本 | Zeek 退出码 | 是否生成 `goose.log` | 日志行数 | `parse_status` | `parse_error` | `src_mac_seen` | `goose_publisher_seen` | 验收结论 |
| --- | ---: | --- | ---: | --- | --- | --- | --- | --- |
| `GOOSE.pcap` | 0 | 是 | 8 | `ok` | `none` | `-` | `-` | 通过 |
| `GOOSE_DEMO.pcap` | 0 | 是 | 1 | `ok` | `none` | `-` | `-` | 通过 |
| `GOOSE_array_structure.pcap` | 0 | 是 | 1 | `ok` | `none` | `-` | `-` | 通过 |
| `GOOSE_array_truncated.pcap` | 0 | 是 | 1 | `ok` | `none` | `-` | `-` | 复杂/深层 AllData 样本通过 |
| `icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap` | 0 | 是 | 1 | `failed` | `truncated_packet` | `-` | `-` | 截断验收通过 |

### 验收说明

- 4 个样本均正常退出，未出现 Zeek 崩溃。
- 4 个样本均生成 `goose.log`。
- 正常样本和结构型 AllData 样本均能输出 `all_data_hash`。
- `GOOSE_array_truncated.pcap` 当前输出为 `parse_status=ok, parse_error=none`。复核后确认该样本外层 GOOSE length、goosePdu BER length 和 AllData TLV length 与捕获帧长度自洽，不适合作为截断验收样本；详见 `tasks/goose_array_truncated_review.md`。
- `icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap` 是有效截断样本：tshark 标记 `Malformed Packet: GOOSE`，Zeek 正常退出并输出 `parse_status=failed, parse_error=truncated_packet`。

## 字段覆盖矩阵

取值说明：

- `全量有值`：该字段存在，且样本中所有日志行均非空。
- `默认空`：字段存在，但按默认配置为空；目前主要用于 `all_data_raw_hex`。
- `未执行`：字段存在，但当前未加载基线或不满足匹配前置条件，日志值为 `-`。
- `缺失`：字段未出现在当前 `goose.log` 中。

| 字段 | GOOSE | GOOSE_DEMO | GOOSE_array_structure | GOOSE_array_truncated | 结论 |
| --- | --- | --- | --- | --- | --- |
| `ts` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `src_mac` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `dst_mac` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `eth_type` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `appid` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `length` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `gocb_ref` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `time_allowed_to_live` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `dataset` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `go_id` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `timestamp` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `timestamp_quality` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `st_num` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `sq_num` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `simulation` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `conf_rev` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `nds_com` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `num_dat_set_entries` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `all_data_hash` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `all_data_raw_hex` | 默认空 | 默认空 | 默认空 | 默认空 | 已实现，默认关闭 |
| `parse_status` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `parse_error` | 全量有值 | 全量有值 | 全量有值 | 全量有值 | 已实现 |
| `src_mac_seen` | 未执行 | 未执行 | 未执行 | 未执行 | 已接入日志字段；默认未加载基线时为 `-` |
| `goose_publisher_seen` | 未执行 | 未执行 | 未执行 | 未执行 | 已接入日志字段；默认未加载基线或不适用时为 `-` |

## 基线字段语义

| 场景 | `src_mac_seen` | `goose_publisher_seen` | 含义 |
| --- | --- | --- | --- |
| 未加载 GOOSE 基线 | `-` | `-` | 未执行基线比对 |
| 已加载空基线 | `F` | `F` | 已执行比对，但未命中 |
| 已加载且源 MAC、发布源 key 均命中 | `T` | `T` | 已知源 MAC 和已知 GOOSE 发布源 |
| `parse_status=failed` 或缺少 publisher key 必需字段 | 可为 `T/F` | `-` | 源 MAC 可独立判断，但发布源匹配不适用 |

## V1 完成度判断

| 类别 | 完成情况 | 说明 |
| --- | --- | --- |
| GOOSE EtherType/VLAN 识别 | 已完成 | 当前脚本注册 Ethernet 和 VLAN 下的 `0x88b8`。 |
| 核心字段解析 | 已完成 | `src_mac`、`dst_mac`、`appid`、`gocb_ref`、`dataset`、`conf_rev`、`st_num`、`sq_num`、`num_dat_set_entries` 均已输出。 |
| AllData 摘要 | 已完成 | 4 个样本均输出 SHA-256 `all_data_hash`。 |
| AllData 原文默认隐藏 | 已完成 | `all_data_raw_hex` 字段存在，默认输出为空。 |
| 解析质量字段 | 已完成 | 字段存在且正常样本为 `ok/none`；有效截断样本输出 `failed/truncated_packet`。 |
| 基线事实字段 | 已完成字段衔接 | `src_mac_seen`、`goose_publisher_seen` 已进入 `goose.log`，使用 optional bool 表达三态语义；真实基线数据后续由通信关系/基线模块加载。 |

## 后续动作

1. 将 `GOOSE_array_truncated.pcap` 从截断验收样本调整为复杂/深层 AllData 样本。
2. 将 `icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap` 作为当前 GOOSE V1 截断验收样本，或后续重新构造一个外部截断 PCAP。
3. 为真实样本补充自动化验收脚本，至少检查退出码、`goose.log` 存在、核心字段存在、`all_data_hash` 非空，以及截断样本 `parse_status=partial/failed`。
4. 后续接入 `baseline.json` 加载逻辑时，将 `baseline.known_src_macs.goose` 灌入 `goose_known_src_macs`，将 `baseline.known_goose_publishers` 灌入 `goose_known_publishers`，并把 `goose_baseline_loaded` 置为 `T`。
