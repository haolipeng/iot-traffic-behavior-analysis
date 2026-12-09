# MMS 插件构建与抓包回放

## 构建

从仓库根目录在 Bash 中执行。让 `zeek`、`zeek-config` 和 `btest` 来自同一套 Zeek 安装。端到端回放还需要站点策略 `local` 加载 TPKT、COTP、SESS、PRES 和 ACSE。新环境的依赖构建及脚本安装见 [Dockerfile](../../../Dockerfile)。

```bash
repo=$(git rev-parse --show-toplevel)
zeek_bin=$(command -v zeek)
"$zeek_bin" --version
zeek-config --prefix

for plugin in pres mms; do
    (
        cd "$repo/plugins/$plugin"
        ./configure && cmake --build build
    ) || exit
done

"$repo/plugins/mms/testing/Scripts/run-mms-zeek" "$zeek_bin" -NN OSS::MMS
```

`run-mms-zeek` 优先使用当前 checkout 的 MMS 构建产物，并在可用时优先加载同一 checkout 的 PRES。测试环境变量和 BTest 入口见 [测试开发指南](07-btest-development-guide.md)。

## 回放一个 PCAP

把 `pcap` 换成现有抓包的绝对路径。

```bash
pcap=/path/to/read_response_two_floats.pcap
out=$(mktemp -d)
(
    cd "$out" || exit
    "$repo/plugins/mms/testing/Scripts/run-mms-zeek" "$zeek_bin" \
        -Cr "$pcap" local "$repo/plugins/mms/scripts" \
        policy/misc/loaded-scripts LogAscii::use_json=F mms::log_pdu=T
) || exit
jq -c '[.pdu_type, .direction, .service, .invoke_id, .call_status]' "$out/mms_pdu.log"
```

用同一抓包验证 Zeek 和 Suricata 时，指定 `read_response_two_floats.pcap` 和已构建的 Suricata checkout。双端回放还需要 `strace`、`jq`、`rg` 和 Python 3。

```bash
MMS_READ_REPLAY_PCAP="$pcap" \
MMS_READ_REPLAY_SURICATA=/path/to/suricata-8.0.4-study \
MMS_READ_REPLAY_ZEEK_BINARY="$zeek_bin" \
    make -C "$repo/plugins/mms/testing" test-replay
```

命令打印测试产物目录，其中有双端日志、输入 SHA-256、退出码和 Read 值检查结果。其他抓包的双端回放及服务比对见 [回放工具说明](../testing/Scripts/README)。

## 对照 InformationReport

用 `replay-mms` 回放时，`--log-pdu-json` 可验证 Zeek 默认摘要档。显式指定
`--mms-report-mode summary` 对照双端摘要，指定 `--mms-report-mode detail`
对照同一 PDU 中的摘要和 `results`。对于
`mms-expect-information-report-variables/input.pcap`，同时传入
`--mms-report-port 1102` 和所需的档位。

`0819-1.pcap` 的帧 40 和 1341 是原始抓包中的帧号。本次回放对应 Suricata EVE 的
`pcap_cnt=43` 和 `1344`，以及 Zeek 各自连接内的 `pdu_seq=1` 和 `7`。
可用端点、`rpt_id` 和 `time_of_entry` 确认对应的报告。JSON 的 `opt_flds_hex`
和位串 `value_hex` 保留线上原始字节。解读选项位和计算包含数时只使用有效位。
[双端验收样本](https://github.com/haolipeng/suricata-8.0.4-study/issues/151)

## 排查缺少 MMS 日志

- 检查退出码，再沿 `conn.log`、`tpkt.log`、`cotp_conn.log`、`sess.log`、`pres.log` 和 `acse.log` 定位协议栈。对照 `weird.log` 和 `mms_parse_status.log` 查看解析诊断。
- 用 `zeek -NN` 和 `loaded_scripts.log` 核对 analyzer 及实际脚本。双端回放另有 `zeek/loaded-libraries.txt`，可核对实际加载的原生插件。事件原型冲突时先检查是否混用了不同版本的插件和脚本。
- 分析单条报文时查 `mms_pdu.log`，连接级摘要查 `mms.log`。用 `uid` 和 `pdu_seq` 对照业务明细。字段解释见 [日志与事件兼容契约](05-field-compatibility-migration.md)。
