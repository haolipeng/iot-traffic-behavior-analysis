---
anchors:
  paths:
    - Dockerfile
    - entrypoint.sh
    - zeek/scripts/site/local.zeek
    - plugins/sess/testing/btest.cfg
    - plugins/sess/testing/Scripts/get-zeek-env
    - plugins/sess/testing/tests/standalone.spicy
    - plugins/install-plugins.sh
    - plugins/verify-plugins.sh
    - plugins/rollback-plugins.sh
    - plugins/mms/install/manage.py
    - plugins/mms/install/transaction.py
    - plugins/mms/install/verify.py
    - plugins/mms/install/acceptance.py
    - plugins/mms/install/replays.tsv
    - plugins/mms/testing/Scripts/compare-mms.py
    - plugins/mms/testing/Scripts/get-zeek-env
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

### 系统 Zeek 的 MMS 入口

目标机使用 Zeek 9.0.1。在已有 ISO 依赖和站点策略的主机上，`install-plugins.sh` 从同一 Git 提交构建 PRES、MMS，先在副本中安装、回滚和重装。默认只演练。显式指定 `--apply` 后，工具在独占锁内保存旧目录和站点配置，发现运行中的 Zeek 会暂缓切换。切换后自动回放样本，检查真实加载路径、旧业务日志和报告摘要、明细。切换或验收失败时，工具按组件核对现场，保留并发修改并恢复其余组件。无冲突且清单与安装前一致才会生成 `restored.json`。出现 `conflicts.json` 时可能存在版本混用，暂缓启动 Zeek，按 `recovery.json`、`backup/` 和 `pending-*/` 核对现场并处理冲突。需要撤回已成功的安装时，使用 `rollback-plugins.sh --backup <版本目录>` 校验备份与当前状态，再加 `--apply` 恢复。

系统安装保留站点原有的 `@load packages`。`local` 另行加载 MMS 业务脚本，`zeek -C -r input.pcap local` 默认写旧业务日志。加 `mms::log_pdu=T` 开启逐 PDU JSON，再加 `mms::log_pdu_information_report_values=T` 保留完整报告结果。`verify-plugins.sh` 清除开发环境变量后从独立目录验证系统加载。默认只做冒烟检查。指定 `--replays` 后，工具先按 `replays.tsv` 核验 140 个主用例和 25 个补充用例的清单、抓包、Suricata 与 suricata-verify 版本及 EVE，再运行系统 Zeek。按连接逐条比对，包含无服务名记录、调用关联和两项固定例外，并核对旧业务日志。每例查看 `zeek/comparison.jsonl`，整批查看 `acceptance.json`。`install-plugins.sh --apply --replays` 在切换前完成输入预检，双端验收失败触发同一恢复流程。系统工具不修改容器入口和 zkg 的包清单。

<a id="mms-tests"></a>

### MMS 回放

使用当前 Zeek 前缀的 `zeek-config`、`bifcl`、`btest`。安排 ISO 依赖，先用 `zeek -NN` 核对动态插件和分析器。已有 CMake 配置时，重新构建当前工作树的 MMS 插件与 `test-parser`。在 `plugins/mms/testing` 中执行 `make test`，每次从同一份输入重新生成 Suricata EVE 和 Zeek 日志。需要同级 `suricata-verify`、已构建的 Suricata 和补充抓包目录 `MMS_REPLAY_INPUTS`，其默认位置为 `.tmp-replay/inputs`。依赖与输入清单见 `Scripts/README`。检查 `.tmp-replay/suite.*` 下的单例回放日志和 `btest.log`。缺少输入、回放失败、测试失败或跳过都会使整次检查失败。

仅调试本地用例时运行 `make test-local`。未配置回放目录时，依赖外部日志的检查会跳过。使用 `btest -c btest.cfg` 筛选时，可用 `tests.mms-read-journal`、`tests.mms-pdu-json-read`、`tests.mms-read-var-access-invoke-id` 作为定向入口。`run-mms-zeek` 和 BTest 都设置 `MMS_DEVELOPMENT=1`，使受管站点入口跳过系统 MMS 业务脚本。开发回放显式传入当前项目的脚本目录。两者从本地构建加载 MMS，有完整的本地 PRES 时也选用它，并排除相应的系统副本。原生 BER 测试失败时应先确认 `test-parser` 与当前源码对应，再看回放证据。

在仓库根目录运行 `make -C plugins/sess/testing test`。`tests.standalone` 用 Spicy 源码检查独立和串联的会话报文，`tests.trace` 用 Zeek 插件逐条核对回放事件。两者结果不一致时，先确认 `plugins/sess/build/sess.hlto` 已重新构建。

若 TPKT、COTP 和 SESS 的本地构建产物齐全，且 `ZEEK_SPICY_MODULE_PATH` 未设置或为空，SESS 测试将 `ZEEK_PLUGIN_PATH` 指向本地 SESS 构建目录，并只从同级 TPKT 和 COTP 构建目录加载依赖。这可避免同时加载系统或 zkg 安装的 SESS。若依赖未在同级构建或已指定模块搜索路径，测试沿用原有插件搜索方式。单独执行 Zeek 回放时需另行核对实际加载路径。

<a id="goose-tests"></a>

### GOOSE 回放

构建使用 Zeek 配套的 `spicyz`，验证时用 CMake 重新构建安装 `goose.hlto`，在插件 `testing` 目录执行 `make test` 或用 `btest -c btest.cfg` 按用例筛选。安装目录由 Spicy CMake 插件配置决定，可能采用 Zeek 安装的绝对路径。先核对加载位置和注册提示，再检查 `tests.test-GOOSE`、`tests.test-GOOSE-truncated` 或两条基线场景；检查输出基准时保留 TSV 里的 unset 语义。打包验证涉及 `zkg` 安装，应遵循插件的工作区约束。
