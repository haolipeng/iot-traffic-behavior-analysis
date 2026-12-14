---
anchors:
  paths:
    - Dockerfile
    - entrypoint.sh
    - zeek/scripts/site/local.zeek
    - plugins/sess/testing/btest.cfg
    - plugins/sess/testing/Scripts/get-zeek-env
    - plugins/sess/testing/tests/standalone.spicy
    - plugins/mms/testing/Makefile
    - plugins/mms/testing/Scripts/run-replay-suite
    - plugins/mms/testing/btest.cfg
    - plugins/mms/testing/Scripts/run-mms-zeek
    - plugins/goose/testing/btest.cfg
    - plugins/goose/analyzer/CMakeLists.txt
    - docs/MMS_PLUGIN_BUILD_TEST_QUICKSTART.md
    - docs/local-script-debug.md
---
# 构建、装配与本地验证

| 运行资源 | 使用位置 |
| --- | --- |
| [容器与站点策略](#container) | 从仓内 Zeek 源码构建，统一装配插件脚本 |
| [MMS 调试与回放](#mms-tests) | 本地插件构建、解析器与关联测试 |
| [GOOSE 调试与回放](#goose-tests) | Spicy 产物发现、二层注册与基准日志 |

<a id="container"></a>

### 容器与站点策略

Debian trixie 多阶段镜像先编译仓内 Zeek，再构建 Spicy 插件 TPKT、COTP、SESS、GOOSE 和动态插件 PRES、ACSE、MMS。镜像另行复制日志脚本到 `site/packages`，生成包加载入口，并启用站点策略中的 `@load packages`。

容器在 `/pcap` 执行 Zeek。入口脚本在参数中没有 `local` 时追加它，再直接执行 Zeek，退出状态由 Zeek 决定。离线回放用 `-Cr` 指定 PCAP，在线采集用 `-i` 指定接口。日志写入当次工作目录。重复回放时每次使用独立输出目录，因为可选的 MMS PDU JSON 会追加到已有文件。

启动后没有预期日志时，分两步检查。

1. 用 `zeek -NN` 确认分析器可见，查看 GOOSE 注册提示。
2. 确认 `local` 已找到并加载包脚本，再用样本回放检查日志是否落盘。

下述验证在目标机使用 Zeek 9.0.1 执行。

<a id="mms-tests"></a>

### MMS 回放

使用当前 Zeek 前缀的 `zeek-config`、`bifcl`、`btest`。安排 ISO 依赖，先用 `zeek -NN` 核对动态插件和分析器。已有 CMake 配置时，重新构建当前工作树的 MMS 插件与 `test-parser`。在 `plugins/mms/testing` 中执行 `make test`，每次从同一份输入重新生成 Suricata EVE 和 Zeek 日志。需要同级 `suricata-verify`、已构建的 Suricata 和补充抓包目录 `MMS_REPLAY_INPUTS`，其默认位置为 `.tmp-replay/inputs`。依赖与输入清单见 `Scripts/README`。检查 `.tmp-replay/suite.*` 下的单例回放日志和 `btest.log`。缺少输入、回放失败、测试失败或跳过都会使整次检查失败。

仅调试本地用例时运行 `make test-local`。未配置回放目录时，依赖外部日志的检查会跳过。使用 `btest -c btest.cfg` 筛选时，可用 `tests.mms-read-journal`、`tests.mms-pdu-json-read`、`tests.mms-read-var-access-invoke-id` 作为定向入口。回放包装脚本优先使用当前构建目录中的 MMS，有本地 PRES 时也优先使用。原生 BER 测试失败时应先确认 `test-parser` 与当前源码对应，再看回放证据。

在仓库根目录运行 `make -C plugins/sess/testing test`。`tests.standalone` 用 Spicy 源码检查独立和串联的会话报文，`tests.trace` 用 Zeek 插件逐条核对回放事件。两者结果不一致时，先确认 `plugins/sess/build/sess.hlto` 已重新构建。

若 TPKT、COTP 和 SESS 的本地构建产物齐全，且 `ZEEK_SPICY_MODULE_PATH` 未设置或为空，SESS 测试将 `ZEEK_PLUGIN_PATH` 指向本地 SESS 构建目录，并只从同级 TPKT 和 COTP 构建目录加载依赖。这可避免同时加载系统或 zkg 安装的 SESS。若依赖未在同级构建或已指定模块搜索路径，测试沿用原有插件搜索方式。单独执行 Zeek 回放时需另行核对实际加载路径。

<a id="goose-tests"></a>

### GOOSE 回放

构建使用 Zeek 配套的 `spicyz`，验证时用 CMake 重新构建安装 `goose.hlto`，在插件 `testing` 目录执行 `make test` 或用 `btest -c btest.cfg` 按用例筛选。安装目录由 Spicy CMake 插件配置决定，可能采用 Zeek 安装的绝对路径。先核对加载位置和注册提示，再检查 `tests.test-GOOSE`、`tests.test-GOOSE-truncated` 或两条基线场景；检查输出基准时保留 TSV 里的 unset 语义。打包验证涉及 `zkg` 安装，应遵循插件的工作区约束。
