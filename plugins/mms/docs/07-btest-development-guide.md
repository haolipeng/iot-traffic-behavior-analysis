# MMS 插件 BTest 测试开发

从插件的 `testing/` 目录运行。构建依赖和真实抓包的双端回放见 [Quickstart](MMS_PLUGIN_BUILD_TEST_QUICKSTART.md)。

```bash
cd plugins/mms/testing
btest -c btest.cfg -l
make test
btest -c btest.cfg -d -t tests/mms-call-correlation.zeek
```

`make test` 执行 `btest -c btest.cfg`。`-d` 报告失败命令，`-t` 保留通过用例的产物，`-v` 显示实际执行的命令。每个用例的输出位于 `.tmp/<逻辑用例名>/`，基线位于 `Baseline/<逻辑用例名>/`。`$PACKAGE` 指向本插件的 `scripts/`。工具和插件查找规则见 [btest.cfg](../testing/btest.cfg) 与 [get-zeek-env](../testing/Scripts/get-zeek-env)。

## 选用测试入口

| 要验证的行为 | 输入及参考用例 |
| --- | --- |
| ASN.1 解码和编码往返 | 固定 DER 输入和 [parser](../testing/tests/parser)。 |
| 调用配对、字段投影和日志形态 | 合成 `mms_pdu`。参考 [mms-call-correlation.zeek](../testing/tests/mms-call-correlation.zeek) 和 [mms-pdu-json-read.zeek](../testing/tests/mms-pdu-json-read.zeek)。 |
| [MMS 服务频率基线与告警](service-frequency.md) | 使用报告样本核对离线学习、阈值边界与重复抑制，见 [mms-service-frequency.btest](../testing/tests/mms-service-frequency.btest)。 |
| 当前解析器在真实抓包上的输出 | 从原始 PCAP 启动引擎。参考 [read-two-floats.btest](../testing/replay-tests/read-two-floats.btest)。 |
| 多样本的字段、分段及缺段断言 | 先从原始 PCAP 生成新归档，再用 [mms-varlist-attributes-replay.zeek](../testing/tests/mms-varlist-attributes-replay.zeek) 或相应服务的用例断言。 |

- `@TEST-EXEC` 要求命令退出 `0`，每条指令使用独立 shell。用 `@TEST-EXEC-FAIL` 测负例时，也核对具体诊断或退出码。`%INPUT` 指向工作目录中的用例副本，`%DIR` 指向源用例目录。
- `@TEST-REQUIRES` 控制可选外部输入。缺少变量时可能显示 `skipped`，套件依然退出 `0`。启用归档用例后，缺文件、校验失败或引擎退出非零应使该用例失败。
- TSV 可用 `check-mms-log-contract exists|fields|enum|empty` 检查文件、列、枚举和空值，再用 `zeek-cut` 提取稳定列。文件仅有表头时也可能通过列检查，需要业务记录时另外断言行数。JSON 应断言目标记录数量、字段存在性、类型和顺序，区分缺失、`null` 与空列表。[检查器说明](../testing/Scripts/README)

## 最小日志契约用例

以下示例投递一条带显式空列表的 Confirmed 响应。将其保存为 `tests/example-varlist-empty.zeek`。

```zeek
# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" "%INPUT" mms::log_pdu=T
# @TEST-EXEC: jq -cse 'map(select(.service == "get_named_variable_list_attributes" and .pdu_type == "confirmed_response")) | select(length == 1) | .[0] | {invoke_id, variable_list_present, variable_count, variables}' mms_pdu.log > output
# @TEST-EXEC: btest-diff output

module mms;

event zeek_init() {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp,
                         $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    local c: connection = [$id=id, $orig=ep, $resp=ep, $start_time=network_time(),
                           $duration=0sec, $service=set("mms"), $history="", $uid="C1"];

    local body: GetNamedVariableListAttributes_Response =
        [$mmsDeletable=F, $listOfVariable=vector()];
    local response: Confirmed_ResponsePDU = [$invokeID=901,
        $confirmedServiceResponse=[$getNamedVariableListAttributes=body]];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response]);
}
```

```bash
btest -c btest.cfg -U tests/example-varlist-empty.zeek
cat Baseline/tests.example-varlist-empty/output
btest -c btest.cfg -d -t tests/example-varlist-empty.zeek
```

预期基线为 `{"invoke_id":901,"variable_list_present":true,"variable_count":0,"variables":[]}`。可在构造响应前给 `body$listOfVariable` 加一个命名成员，确认比对会报告差异。只在有意改变业务预期时更新基线。新基线可能尚未被 Git 跟踪，录制后直接检查文件内容。

## 归档回放与失败定位

归档应保留原始 PCAP、双方日志、退出码和输入哈希。使用 `replay-mms --log-pdu-json` 生成归档，用 `compare-mms.py` 比对。归档目录结构、辅助工具和退出码见 [回放工具说明](../testing/Scripts/README)。

例如，命名变量列表回放的输入变量是 `MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS`。将它指向新回放的根目录，子目录名按用例的 `collect.sh` 指令填写。其他归档变量看各用例的 `@TEST-REQUIRES`。

```bash
MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS="$replays" \
    btest -c btest.cfg -d -t tests/mms-varlist-attributes-replay.zeek
```

失败时先看 `.log` 的实际命令和 `.stderr`，再从 `.diag` 核对基线差异。归档用例可按 `evidence.jsonl` 中的样本名查回原始 EVE 或 Zeek 日志。全局规整器会改写形似时间戳的数值，业务数值、顺序和关联键用结构化断言检查原值。[规整器](../testing/Scripts/diff-remove-timestamps)

并行运行独立批次时可显式传 `-s "workdir=$work"` 与 `-s "StateFile=$work/failed.dat"`。报告通过、失败和因缺少归档而跳过的数量。
