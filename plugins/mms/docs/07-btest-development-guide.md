# MMS 插件 BTest 测试开发指南

在 MMS 插件里，BTest 负责找到用例、准备环境、按顺序执行命令，并根据退出码判定结果。Zeek 执行协议解析、日志脚本和归档回放断言。`jq` 和 `btest-diff` 检查固定日志输出，Python 负责读取归档与调用双引擎比对器。一条测试通常只需要说明输入、执行命令和通过条件。

本文以 Zeek 仓库提交 `72eb3ff9` 的测试布局为依据。在 94 机器上核对的版本是 Zeek `9.0.1`、BTest `1.3-28`、Python `3.12.3`。运行参数以目标机器上的 `btest --help` 为准。 [BTest 官方手册](https://github.com/zeek/btest) · [1.3-28 版手册](https://github.com/zeek/btest/blob/76a47a3ecf8e7e4d95c92943b7da6e5490ba6545/README) · [Zeek 9.0.1 回归测试指南](https://docs.zeek.org/en/v9.0.1/advanced/devel/btest.html)

## 1. 在 94 机器上运行

在 `10.107.12.94` 的 shell 中执行下列命令。插件构建见[编译与 PCAP 测试 Quickstart](MMS_PLUGIN_BUILD_TEST_QUICKSTART.md)。

```bash
cd /home/work/iot-traffic-behavior-analysis/plugins/mms/testing
export PATH="/usr/local/zeek/bin:$PATH"

zeek --version
btest --version
btest -c btest.cfg -l
make test

btest -c btest.cfg -d -t tests/mms-varlist-attributes-contract.zeek
```

`make test` 执行 `btest -c btest.cfg`。`-l` 只列出发现的用例，`-d` 报告失败命令和诊断信息，`-t` 保留工作目录。最近一次在上述版本上检查时发现 60 个用例，未提供外部回放变量时 38 个通过、22 个跳过。

| 路径 | 在测试中的用途 |
| --- | --- |
| [btest.cfg](../testing/btest.cfg) | 配置 `TestDirs=tests`、默认 `.tmp` 工作目录、`Baseline` 和环境变量 |
| [tests/](../testing/tests/) | 默认扫描入口。包括合成事件与归档回放的 `.zeek` 用例、两个 `.btest` 用例和无后缀的 `parser` |
| [replay-tests/](../testing/replay-tests/) | 单独启动的双引擎回放用例。当前 `make test-replay` 明确选择 `read-two-floats.btest` |
| [Scripts/](../testing/Scripts/) | 构建环境、回放和可复用的检查器，例如 `get-zeek-env`、`replay-mms`、`compare-mms.py` 和 `mms-replay-data` |
| [Files/](../testing/Files/) 和 [Traces/](../testing/Traces/) | 固定文本、种子、样本等输入。现有 `Traces/pdus.der` 用于 ASN.1 往返检查 |
| [Baseline/](../testing/Baseline/) | `btest-diff` 使用的已确认预期输出 |

`$PACKAGE` 指向 `plugins/mms/scripts`，`$TRACES` 指向 `testing/Traces`。`get-zeek-env` 根据 `build/CMakeCache.txt` 中的 `ZEEK_DIST` 选择源码树工具或系统安装工具，并计算 `ZEEKPATH` 和 `ZEEK_PLUGIN_PATH`。单独在 shell 里执行 `zeek -N OSS::MMS` 时，继承的是当前 shell 的环境，可以用下列命令核对 BTest 环境里的插件。 [环境脚本](../testing/Scripts/get-zeek-env)

```bash
btest -c btest.cfg -d -v tests/show-plugin.zeek
```

## 2. 读懂一条测试

| 写法 | 行为 |
| --- | --- |
| `@TEST-EXEC: 命令` | 命令退出 `0` 才继续。每条指令有独立的 shell，共用该用例的临时目录。需要 `cd` 后立即运行命令时，写在同一条指令里 |
| `@TEST-EXEC-FAIL: 命令` | 预期命令退出非零。再检查预期的错误文本或状态码，才能区分目标故障和路径、依赖错误 |
| `@TEST-REQUIRES: 命令` | 执行测试前探测可选前置条件。非零会跳过该用例，整套测试仍可能退出 `0` |
| `%INPUT` 和 `%DIR` | 分别引用工作目录中的测试输入副本、仓库中用例文件所在目录 |
| `@TEST-START-FILE 文件名` 和 `@TEST-END-FILE` | 把两行之间的内容写到用例工作目录中的文件，并从 `%INPUT` 中移除这段内容 |
| `btest-diff 文件` | 将产物与该用例在 `Baseline/` 中的同名预期输出比较 |

BTest 在测试文件中识别指令。Zeek 脚本把这些指令写在注释里。已配置的扫描目录里，`tests/example.zeek` 对应逻辑名 `tests.example`。同一目录下避免不同后缀的文件使用相同的名称。 [官方用例编写](https://github.com/zeek/btest#writing-a-test) · [官方指令参考](https://github.com/zeek/btest#supported-keywords)

可以从 `testing/` 用文件路径选择单例，也可以用列表中的逻辑名筛选。每个逻辑名对应 `.tmp/<逻辑名>/`，例如 `.tmp/tests.mms-varlist-attributes-contract/`。相对输出文件都写到这个目录，通过的用例通常会清理工作目录。用 `-t` 保留产物，用 `-v` 查看实际执行的命令。把供多个用例调用的工具放到 `Scripts/`，避免扫描目录里的辅助文件因包含 BTest 指令而成为额外的用例。

`@TEST-REQUIRES` 适合声明是否启用外部回放。启用后，归档缺文件、校验失败或引擎退出非零都应该让测试失败。排查回放用例时，先确认 BTest 报的是 `ok` 或 `failed`，再检查日志。出现 `skipped` 时，核对变量是否通过 `export` 或命令前的赋值传给 BTest。

### 新增一个 Zeek 用例

当前 `testing/tests/` 下有 57 个 `.zeek` 用例、两个 `.btest` 用例和无后缀的 `parser`。其中 21 个 Zeek 用例检查归档回放。新增 MMS 事件处理和日志契约测试时，优先参考相邻的 `.zeek` 用例。文件头声明执行步骤，`zeek_init` 构造输入事件，执行后检查 Zeek 写出的日志。 [TSV 契约示例](../testing/tests/mms-varlist-attributes-contract.zeek) · [JSON 契约示例](../testing/tests/mms-pdu-json-read.zeek)

下面的例子在 `zeek_init` 发送一条带显式空列表的响应，检查 `mms_pdu.log` 中唯一的目标响应。将它保存为 `testing/tests/example-varlist-empty.zeek`。固定输入来自构造的事件，适合验证日志投影。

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

从 `testing/` 第一次只为该用例录制基线，读取输出并确认字段，再按普通模式运行。

```bash
btest -c btest.cfg -U tests/example-varlist-empty.zeek
cat Baseline/tests.example-varlist-empty/output
btest -c btest.cfg -d -t tests/example-varlist-empty.zeek
```

基线正文预期是这条 JSON。

```json
{"invoke_id":901,"variable_list_present":true,"variable_count":0,"variables":[]}
```

确认测试能捕获变化时，在构造 `response` 前给 `body$listOfVariable` 加一项，然后用普通模式重跑。预期差异会指出计数从 `0` 变成 `1`。去掉这一项后再跑应通过。

```zeek
    local name: ObjectName = [$vmd_specific="MEMBER"];
    local spec: VariableSpecification = [$name=name];
    body$listOfVariable[0] = [$variableSpecification=spec];
```

### 回放与共享检查工具

已有归档时，在 `.zeek` 用例头部用 `mms-replay-data` 读取 JSON 或 TSV，或者调用 `compare-mms.py`。工具会按样本名将证据写到 `evidence.jsonl`。随后加载 `mms-replay-check.zeek`，用 `event ready()` 检查条数、字段、顺序和状态，最后调用 `finish()`。比对证据含退出码、标准错误和比对行。字段状态可以直接用 `expect` 核对，例如字段缺失用 `"<missing>"`，显式空列表用 `"[]"`，显式空值用 `"null"`。 [最小回放例](../testing/tests/mms-pdu-json-file-ack.zeek) · [回放工具用法](../testing/Scripts/README)

需要在测试中实际启动两个引擎时，可用 `.btest` 声明回放及检查命令。将可复用的检查器放在 `Scripts/`，固定数据放在 `Files/` 或 `Traces/`。 [双引擎入口示例](../testing/replay-tests/read-two-floats.btest)

## 3. 选用能观察到目标行为的测试

| 需要验证的行为 | 可以参考的现有用例 |
| --- | --- |
| ASN.1 数据能正确解码与重新编码 | [tests/parser](../testing/tests/parser) 运行 `test-parser`，比较 XML 输出，并将重新生成的 DER 与 `Traces/pdus.der` 比较 |
| 事件到业务日志的映射、调用关联、TSV 字段契约 | [mms-varlist-attributes-contract.zeek](../testing/tests/mms-varlist-attributes-contract.zeek) 从 `zeek_init` 发出合成事件，用 `check-mms-log-contract` 检查字段与枚举，再通过 `zeek-cut` 投影稳定列 |
| 每个 PDU 的 JSON 字段、值、类型和顺序 | [mms-pdu-json-read.zeek](../testing/tests/mms-pdu-json-read.zeek) 发送合成的 Read 响应，用 `jq -se` 核对唯一响应、调用号、两项结果及浮点值 |
| TCP、COTP 分段重组、真实抓包上的字段对齐 | [read-two-floats.btest](../testing/replay-tests/read-two-floats.btest) 从同一 PCAP 启动两端引擎，另在产物副本上修改一个浮点值，验证检查器会报出具体差异 |
| 对多份已回放的 PCAP 检查 PDU 配对与服务字段 | [mms-varlist-attributes-replay.zeek](../testing/tests/mms-varlist-attributes-replay.zeek) 和 [compare-mms.py](../testing/Scripts/compare-mms.py) |

合成事件从 `mms_pdu` 入口开始，适合验证字段投影、缺失值与空值、日志格式和脚本内的关联逻辑。PCAP 从捕获的帧开始，覆盖协议识别、TCP 与 COTP/PRES 重组、ASN.1 解码，以及解码后写出的日志。归档测试可以快速反复检查这些日志。要验证当前编译产物的解析行为，应从原始 PCAP 重新回放，再把新产物交给用例。

### 编写断言

- TSV 用 `check-mms-log-contract fields` 核对列名，用 `enum` 或 `empty` 检查约定，再用 `zeek-cut` 提取用于比较的字段。如果业务要求有记录，额外检查行数或目标行。只有日志表头的文件仍可能满足字段存在条件。
- 直接检查合成事件的 JSON 日志时可以用 `jq -se`。归档回放的 JSON 行通过 `mms-replay-data` 传给 Zeek。先确认有目标记录和预期条数，再检查值、类型与顺序。在 `jq` 中用 `has("variables")` 检查字段是否存在，在 Zeek 归档测试中分别断言 `"<missing>"` 和 `"[]"`。断言遇到缺项或重复调用时，给出带样本名与调用号的诊断。
- 比较固定输出时优先投影稳定字段。`btest.cfg` 的全局规整脚本会改写形似时间戳的数值和 Zeek `#open`、`#close` 标记。业务字段本身是数值、时间、顺序或关联键时，用结构化断言检查原值，避免规整掩盖差异。 [项目规整器](../testing/Scripts/diff-remove-timestamps) · [官方基线规整说明](https://github.com/zeek/btest#canonifying-diffs)

## 4. 用命名变量列表练习归档回放

[**mms-varlist-attributes-replay.zeek**](../testing/tests/mms-varlist-attributes-replay.zeek) 读取现成的回放结果。文件中的 `@TEST-REQUIRES` 声明可选输入，`collect.sh` 汇集证据，Zeek 脚本执行断言。

- `MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS` 指向 `--log-pdu-json` 的结果根目录。
- GetNameList 归档使用 `MMS_NAME_LIST_JSON_REPLAYS`，其他用例沿用各自的环境变量并指向新回放目录。
- 在每个根目录下，`mms-expect-named-list`、`mms-expect-named-list-segmented`、`mms-service-anomaly-get-named-variable-list-attributes`、`empty`、`absent`、`exact`、`overflow`、`missing-segment` 各有一份回放。

一个回放目录至少要保留原始输入、双方的指纹和退出码，以及原始日志。`replay-mms` 生成这些目录。`compare-mms.py` 会先核对输入 SHA-256 与引擎退出码，再处理日志。比对器还会核对两份逐 PDU JSON Lines 和引擎计数。旧 TSV 归档应从原始 `input.pcap` 重建。回放脚本遇到旧参数 `--log-pdu` 时退出 `2` 并提示改用 `--log-pdu-json`。 [回放脚本](../testing/Scripts/replay-mms) · [通用比对器](../testing/Scripts/compare-mms.py)

```text
<回放根目录>/
└── empty/
    ├── input.pcap
    ├── suricata/
    │   ├── input.sha256
    │   ├── engine.exit
    │   ├── environment.txt
    │   └── eve.json
    └── zeek/
        ├── input.sha256
        ├── engine.exit
        ├── engine.log
        ├── environment.txt
        ├── mms-pdus.jsonl
        ├── mms_pdu.log
        └── mms_varlist_attributes.log
```

### 先生成回放，再跑 BTest

94 机器上直接运行系统 `zeek` 时有可能加载已安装的旧 `OSS::MMS`，与当前仓库脚本的事件签名冲突。可在 Zeek 运行机器上创建一个临时启动脚本，将本仓库的 MMS 和 PRES 构建产物排在插件搜索路径前面。此例使用 94 机器上的实际安装路径。

```bash
zeek_wrapper_dir=$(mktemp -d)
zeek_bin="$zeek_wrapper_dir/zeek"
cat > "$zeek_bin" <<'SH'
#!/usr/bin/env bash
repo=/home/work/iot-traffic-behavior-analysis
export ZEEK_PLUGIN_PATH="$repo/plugins/mms/build:$repo/plugins/pres/build:/usr/local/zeek/lib/zeek/plugins"
exec /usr/local/zeek/bin/zeek "$@"
SH
chmod +x "$zeek_bin"
"$zeek_bin" -N OSS::MMS
```

回放后用 `zeek/loaded-libraries.txt` 和 `zeek/loaded_scripts.log` 核对实际加载路径。出现 `argument type mismatch in event invocation` 时，先核对这些路径和 `zeek/engine.log` 中的事件定义来源。

以下为单份 PCAP 的操作顺序。`pcap`、`suricata_repo`、`zeek_repo` 指向实际的绝对路径，`testing` 指向可以访问的 Zeek 仓库 `plugins/mms/testing` 目录。两端在同一机器上时用 `--local`，提前确认选用的 Zeek 能加载对应的 MMS 插件及传输协议栈。

```bash
out=$(mktemp -d)
"$testing/Scripts/replay-mms" --local "$pcap" "$out/empty" \
    "$suricata_repo" "$zeek_repo" "$zeek_bin" --log-pdu-json
python3 "$testing/Scripts/compare-mms.py" "$out/empty" \
    --service get_named_variable_list_attributes
```

若 Suricata 和 Zeek 分居两台机器，在 Suricata 所在机器执行 SSH 形式。`zeek_repo` 和 `zeek_bin` 均为 94 机器上的路径。在 Suricata 机器上填写上一步生成的启动脚本绝对路径。`replay-mms` 会传输 PCAP 和取回 Zeek 日志。SSH 使用非交互认证，Zeek 端需要 `strace`。如使用 Bash 循环从清单读路径，调用回放脚本时可用 `</dev/null`，将循环的输入留给 `read`。

```bash
out=$(mktemp -d)
"$testing/Scripts/replay-mms" "$pcap" "$out/empty" \
    "$suricata_repo" 10.107.12.94 "$zeek_repo" \
    "$zeek_bin" --log-pdu-json
```

同样处理其余样本，使输出子目录名与用例一致。前三个样本来自 `suricata-verify/tests-industrial/mms`。其余输入需要提前准备，并记录来源、生成命令和版本。现有 `generate-json-coverage-pcaps.py` 可以作为生成器的参考，它依赖明确版本的 `suricata-verify` 会话模板。

把 JSON 回放根目录的绝对路径赋给 `json_replays`，然后从 `plugins/mms/testing` 启动。回放数据应放在执行 BTest 的机器可读的位置。开始前可核对 `$json_replays/empty/zeek/` 下的 `mms_pdu.log` 和 `mms-pdus.jsonl`。不传 `--log-pdu-json` 的普通回放只写独立观察文件。

```bash
MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS="$json_replays" \
    btest -c btest.cfg -d -t tests/mms-varlist-attributes-replay.zeek
```

输出应显示 `tests.mms-varlist-attributes-replay ... ok`，命令退出 `0`。`-t` 保留通过用例的产物。检查 `.tmp/tests.mms-varlist-attributes-replay/.stdout`，应有一行 `17 named variable list attribute PDUs match`。用例检查普通响应的 20 项、分段响应的 36／11／9 项、空与缺失列表、256 项上限和截断。对 `missing-segment`，比对器退出 `1` 是预期结果，测试还核对丢失的 `944` 字节、`pres_parse_error` 和具体的缺失响应，最后整个 BTest 用例退出 `0`。

可以复制 `empty` 样本并从 Zeek 的空列表响应删除 `variables`，复查用例是否能检测字段缺失。其余样本用符号链接引用原始归档。以下命令从 `testing/` 运行。

```bash
negative=$(mktemp -d)
mkdir "$negative/replays"
for sample in "$json_replays"/*; do
    name=${sample##*/}
    if [ "$name" = empty ]; then
        cp -aL "$sample" "$negative/replays/empty"
    else
        ln -s "$sample" "$negative/replays/$name"
    fi
done
log="$negative/replays/empty/zeek/mms_pdu.log"
jq -c 'if .service == "get_named_variable_list_attributes" and .pdu_type == "confirmed_response"
       then del(.variables) else . end' "$log" > "$negative/pdu.log"
mv "$negative/pdu.log" "$log"

MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS="$negative/replays" \
    btest -c btest.cfg -d -t -s "workdir=$negative/work" \
    -s "StateFile=$negative/failed" tests/mms-varlist-attributes-replay.zeek
```

BTest 应退出 `1`。`$negative/work/tests.mms-varlist-attributes-replay/.stderr` 应指出 `empty`、比对器实际退出 `1` 和 `variables` 差异。检查 `evidence.jsonl` 中的该样本可以定位比对行。对于用例内置的 `missing-segment` 负例，Zeek 还核对响应调用号、状态和日志引用。缺少输入时，比对器报告退出 `2`，BTest 失败。

另一个现成入口会自行启动回放操作。只有变量指定了 `read_response_two_floats.pcap`，且两端已在同一机器上构建并可运行时，使用下列命令。从 `plugins/mms/testing` 执行，`read_pcap` 和 `suricata_repo` 均为绝对路径。

```bash
MMS_READ_REPLAY_PCAP="$read_pcap" \
MMS_READ_REPLAY_SURICATA="$suricata_repo" \
MMS_READ_REPLAY_ZEEK_BINARY="$zeek_bin" \
    make test-replay
```

`make test-replay` 为每次执行建立 `.tmp-replay/run.*`，保留原始产物、检查摘要和负例诊断。更多参数见 [Scripts/README](../testing/Scripts/README)。

## 5. 整理现有回放用例时保留什么

`tests/` 内的 21 个归档回放用例都通过 BTest 指令启动，并用环境变量判断是否有外部输入。未设置这些变量时，用例报告 `skipped`。

1. **默认运行的日志契约。** 例如 `variable_list_present`、`variables=[]` 和字段缺失，可在合成 `mms_pdu` 的 `.zeek` 用例中核对。用例聚焦日志投影，像现有 `mms-pdu-json-read.zeek` 一样指定 Zeek 脚本和断言。需要证明数据从网络解析出来时，再用 PCAP 用例覆盖传输与解码。
2. **可重建的 PCAP 验收。** 为必跑的用例准备一个明确的入口，由它读取固定输入或调用生成器、运行回放并检查结果。入口的必需输入缺失时返回非零并提示缺哪个路径。只有真正可选的外部数据才用 `@TEST-REQUIRES` 跳过，并在验收记录里列出跳过了什么。
3. **复用已有检查器。** 把共享的读日志、调用比对器和制作负例副本放到 `Scripts/`。用 `compare-mms.py` 做配对和跨引擎对比，服务专属 Zeek 用例再断言字段及负例。预期差异应同时核对退出码、比对状态、差异字段和相关调用号。
4. **让输入和结果可追溯。** 每个用例写清样本文件、版本、生成方式和预期结果，给每次回放使用新目录。先用错误字段或旧代码看到测试失败，再用正确行为确认通过。留存引擎日志、输入哈希、提交号、加载脚本及插件信息，便于区分解析问题和环境问题。

## 6. 更新基线和排查失败

```bash
# 查看命令、失败原因，并保留工作目录
btest -c btest.cfg -d -t -v tests/mms-varlist-attributes-contract.zeek

# 同时查看通过用例的诊断
btest -c btest.cfg -D tests/mms-pdu-json-read.zeek

# 只在预期已确认时更新指定用例
btest -c btest.cfg -U tests/mms-varlist-attributes-contract.zeek
git diff -- Baseline/tests.mms-varlist-attributes-contract/
btest -c btest.cfg -d tests/mms-varlist-attributes-contract.zeek
```

录制后检查 `git diff` 和基线正文。新生成的基线可能尚未跟踪，要直接打开文件检查预期行、顺序及投影列。失败时先看 `.tmp/<用例名>/.stderr` 和 `.log` 中的命令。若有基线差异，再看 `.diag`，比较生成的日志、投影文件和 `Baseline/`。若是归档断言失败，按样本名查看 `evidence.jsonl`，再回到原始 EVE 或 Zeek 日志。`-r` 从状态文件读取上次失败的测试。`-j 3` 可以并行执行，确保用例输出留在自己的工作目录。独立的并发运行可分别指定 `-s "workdir=$work"` 和 `-s "StateFile=$work/failed.dat"`，现有 `Makefile` 的 `test-replay` 已用这一做法。只有业务预期确有变化时才更新基线。 [官方命令行参考](https://github.com/zeek/btest#command-line-usage)

测试节点需要产出 JUnit 报告时，可用 `btest -c btest.cfg -x btest.xml`。同时记录通过、失败与跳过的数量，便于核对本次验收实际覆盖了哪些用例。
