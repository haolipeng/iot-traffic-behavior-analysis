# MMS 插件编译安装与测试 Quickstart

本文档用于记录 MMS 插件及其依赖的编译、安装、测试流程，以及 Zeek 回放 PCAP 后日志文件的查看位置。

## 1. 环境路径

运行命令需要用到的路径如下：

```text
Zeek 安装路径：/usr/local/zeek
MMS 插件源码：plugins/mms
PCAP 样本目录：/home/work/pcaps_dataset
测试输出目录：/tmp/mms-test-output
```

检查当前 Zeek 环境：

```bash
which zeek
zeek -v
zeek-config --prefix
```

## 2. 核对系统依赖

本流程用于 Linux 上已有的 Zeek 安装。目标环境使用 Zeek 9.0.1，系统的 TPKT、COTP、SESS 来自 `lib/zeek/spicy`，ACSE 为 `OSS_ACSE` 动态插件，站点使用 `@load packages` 加载 zkg 包。先确认这些依赖和原有站点策略可用。保留 GOOSE 和已有的 ISO 协议插件，仅成套升级 PRES 与 MMS。

```bash
export PATH=/usr/local/zeek/bin:$PATH
prefix=$(zeek-config --prefix)
zeek -NN | grep -E 'ANALYZER_(TPKT|COTP|SESS|ACSE|PRES|MMS)'
zeek-config --plugin_dir
zeek-config --site_dir
zkg list
```

准备 Python 3.10 或更高版本、Git、GNU tar、cp、支持 `-ffile-prefix-map` 的 C/C++ 编译器、CMake、Make、pgrep、strace，以及同一前缀的 zeek-config、bifcl 和 Zeek 开发文件。保证当前用户有权跟踪自己启动的 Zeek 进程。系统模式使用该前缀默认的脚本、插件和 Spicy 搜索路径。站点需有常规文件 `local.zeek`，并启用 `misc/loaded-scripts`。插件、site 和备份目录应在同一文件系统上。以下命令从仓库根目录执行。

## 3. 统一安装、验证与恢复

### 系统模式

```bash
revision=$(git rev-parse HEAD)
python3 -B plugins/mms/install/test_transaction.py -v
plugins/install-plugins.sh --prefix "$prefix" --revision "$revision" --dry-run
plugins/install-plugins.sh --prefix "$prefix" --revision "$revision" --apply
plugins/verify-plugins.sh --prefix "$prefix"
```

安装工具默认只演练。它从指定提交导出源码，使用当前前缀的编译环境重新构建两份插件包。未提交的改动不会进入安装。编译器会将临时构建路径映射到源码路径，用于保持 ASN.1 约束错误的原始诊断文本。日志中的源码位置不构成运行时依赖。工具在隔离副本上执行安装、回滚和再次安装，逐次核对清单及真实加载记录。旧日志、默认关闭的逐 PDU 日志、报告摘要和完整结果都要通过样本检查。每次运行在终端输出独立的 `Evidence` 目录。

正式切换需要安装目录的写权限。工具锁定前缀，在切换前复查 Zeek 进程。如果有运行中的 Zeek，工具保留隔离验证结果并退出。等待采集任务结束后再运行。切换期间请避免启动其他 Zeek 任务。工具不会停止进程或重启服务。

安装依次替换 `OSS_PRES`、`OSS_MMS`、站点的 `packages/mms` 和 `local.zeek`。原有 `@load packages` 保留，新增受管区块仅在 `MMS_DEVELOPMENT` 不等于 `1` 时加载 `./packages/mms`。zkg 的 `packages.zeek` 保持原样。重复安装不会重复追加区块。安装后普通用户可在新目录直接回放。下列三条命令分别使用独立输出目录，避免逐 PDU 文件追加。

```bash
pcap=$(realpath input.pcap)
out=$(mktemp -d)
mkdir "$out"/{legacy,summary,detail}
(cd "$out/legacy" && zeek -C -r "$pcap" local)
(cd "$out/summary" && zeek -C -r "$pcap" local mms::log_pdu=T)
(cd "$out/detail" && zeek -C -r "$pcap" local mms::log_pdu=T mms::log_pdu_information_report_values=T)
```

### 复核与回滚

正式安装的版本目录位于 `$prefix/var/backups/mms-plugins/install-*`。从当次输出选取完整路径。目录中的 `revision`、`build.log`、`initial/`、`installed/` 记录构建提交、插件和站点文件的 SHA-256、权限、所有者、软链接和 zkg 状态。`backup/` 保存四个切换目标的原件副本，`before.json` 和 `after.json` 用于校验。备份含站点配置，应限制访问。演练的清单在 `install/`、`rollback/`、`reinstall/` 中。

```bash
backup="$prefix/var/backups/mms-plugins/install-<本次版本>"
plugins/rollback-plugins.sh --prefix "$prefix" --backup "$backup" --dry-run
plugins/rollback-plugins.sh --prefix "$prefix" --backup "$backup" --apply
```

回滚默认仅校验。备份损坏或当前安装与安装后清单不一致时工具会拒绝覆盖。检查本地编辑和版本选择。连续安装了多个版本时，按时间从新到旧逐次回滚，每次先校验。正式回滚也会先备份当前状态并检查进程。恢复旧版本后，按 `before.json` 和旧版本的日志契约复核，旧版可能没有逐 PDU 日志。

切换或内置验收失败时，工具按相反顺序恢复原件。检查 `failure.log`、`smoke/*/engine.log`，并比较 `restored.json` 与 `before.json`。遇到断电、强制终止或恢复失败，先保留 `pending-*/original` 和 `backup/`，逐项核对清单。确认无采集进程后用备份完整恢复受影响的目录及站点文件，恢复权限、所有者和链接。旧版遗留文件不能混入新目录。

### 批量系统回放

`plugins/verify-plugins.sh --prefix "$prefix" --replays "$batch" --jobs 4` 读取证据批次的 `schedule.txt` 和 `more.txt`。两份清单每行依次填写用例名、抓包 SHA-256、报告模式（`default`、`off`、`summary` 或 `detail`）和端口（默认填 `-`）。输入位于 `cases/<用例名>/input.pcap` 和 `extra/<用例名>/input.pcap`。使用全新目录，已有同名 `zeek/` 时会拒绝重用。只用可信输入和清单。加到安装命令的 `--apply` 后，批量回放也受自动恢复保护。

工具清除开发环境变量，用系统 Zeek 逐例生成 `zeek/`，核对抓包哈希、实际打开的库、加载脚本、通用事件和逐 PDU JSON，检查引擎及 Reporter 错误。另用同包生成的 Suricata `suricata/eve.json`、`input.sha256`、`engine.exit` 做双端比对。运行 `python3 plugins/mms/testing/Scripts/compare-mms.py "$case_dir" --all-services` 检查具名服务，完整批次按证据包内的复核步骤检查无服务名 PDU、例外记录和覆盖率。

### 开发模式

在源码树独立构建两个插件。开发构建保留脚本软链接，便于修改和回放。

```bash
for plugin in pres mms; do
  (cd "plugins/$plugin" &&
    ./configure --with-bifcl="$prefix/bin/bifcl" &&
    cmake --build build -j4) || exit 1
done
repo=$PWD
pcap=$repo/plugins/mms/testing/Traces/report-bit-string-padding.pcap
(cd "$(mktemp -d)" && "$repo/plugins/mms/testing/Scripts/run-mms-zeek" \
  "$prefix/bin/zeek" -C -r "$pcap" local "$repo/plugins/mms/scripts" mms::log_pdu=T)
```

`run-mms-zeek` 和 BTest 设置 `MMS_DEVELOPMENT=1`，跳过系统 MMS 业务入口。包装脚本要求本地 MMS 构建，优先使用完整的本地 PRES，缺少时允许使用已安装的 PRES。显式传入本地业务脚本目录。直接运行 BTest 内的 `local "$PACKAGE"` 也使用同一套搜索路径。日常终端不要全局导出开发标记或项目插件路径。

## 4. 运行 MMS 插件测试

### 双端回放与本地测试

从仓库根目录运行 `make -C plugins/mms/testing test`。默认入口重新生成 Suricata EVE 和 Zeek 日志。缺少输入、回放出错、用例失败或跳过都会导致命令失败。每次回放结果保存在 `plugins/mms/testing/.tmp-replay/suite.*`。

需要已构建的 Suricata 和 Zeek 插件、同级 `suricata-verify` 以及 11 份补充抓包。默认从 `plugins/mms/testing/.tmp-replay/inputs` 读取补充抓包，可设置 `MMS_REPLAY_INPUTS` 指定其他目录。依赖、文件清单和复现步骤见 [测试说明](../plugins/mms/testing/Scripts/README)。

只运行现有环境支持的检查时使用 `make -C plugins/mms/testing test-local`。未配置双端回放目录时，此命令会跳过依赖外部日志的用例。

### 批量 PCAP 回放

下面脚本会回放 MMS 需求文档中的核心 PCAP，并打印每个样本生成了哪些 `.log` 文件及其数据行数。

```bash
OUT=$(mktemp -d)

PCAPS=(
  /home/work/pcaps_dataset/client-server-mms.pcap
  /home/work/pcaps_dataset/client-server-mms-clean.pcap
  /home/work/pcaps_dataset/iec61850_get_name_list.pcap
  /home/work/pcaps_dataset/get_name_list_full_response.pcap
  /home/work/pcaps_dataset/iec61850_read.pcap
  /home/work/pcaps_dataset/mms-readRequest.pcap
  /home/work/pcaps_dataset/iec61850_write.pcap
  /home/work/pcaps_dataset/mms_write/write_02_domain_boolean_success_response.pcap
  /home/work/pcaps_dataset/mms_file_transfer/iec61850_mms_file_download.pcap
  /home/work/pcaps_dataset/mms_file_transfer/iec61850_mms_file_upload.pcap
  /home/work/pcaps_dataset/initiate_error.pcap
  /home/work/pcaps_dataset/conclude_error.pcap
)

for pcap in "${PCAPS[@]}"; do
  name=$(basename "$pcap" .pcap)
  run_dir="$OUT/$name"
  mkdir -p "$run_dir"

  (
    cd "$run_dir"
    zeek -Cr "$pcap" local \
      > zeek.stdout 2> zeek.stderr
  )

  status=$?
  logs=$(find "$run_dir" -maxdepth 1 -name '*.log' -printf '%f ' | sort)
  printf '%s | exit=%s | logs=%s\n' "$pcap" "$status" "$logs"

  for log in \
    conn.log \
    tpkt.log \
    cotp_conn.log \
    sess.log \
    pres.log \
    acse.log \
    mms.log \
    mms_name_list.log \
    mms_var_access.log \
    mms_varlist_access.log \
    mms_var_attributes.log \
    mms_varlist_attributes.log \
    weird.log; do
    if [ -f "$run_dir/$log" ]; then
      lines=$(grep -vc '^#' "$run_dir/$log" || true)
      printf '  %s data_lines=%s\n' "$log" "$lines"
    fi
  done

  if [ -s "$run_dir/zeek.stderr" ]; then
    printf '  stderr='
    tr '\n' ' ' < "$run_dir/zeek.stderr" | cut -c1-300
    printf '\n'
  fi
done
```

## 5. 查看日志文件

Zeek 会把日志写到执行 `zeek` 命令时所在的当前目录。如果先 `cd` 到 `/tmp/mms-test-output/client-server-mms` 后运行 Zeek，则日志就在该目录下。

常见日志文件如下：

```text
conn.log                   Zeek TCP 连接日志
tpkt.log                   TPKT 层日志
cotp_conn.log              COTP 层日志
sess.log                   Session 层日志
pres.log                   Presentation 层日志
acse.log                   ACSE 层日志
mms_pdu.log                开启 mms::log_pdu=T 后的逐 PDU JSON
mms.log                    MMS 会话/设备识别相关日志
mms_name_list.log          GetNameList 相关日志
mms_var_access.log         Read/Write 变量访问日志
mms_varlist_access.log     变量列表访问日志
mms_var_attributes.log     GetVariableAccessAttributes 日志
mms_varlist_attributes.log GetNamedVariableListAttributes 日志
weird.log                  解析异常日志
```

查看日志文件：

```bash
ls -lh
zeek-cut < mms.log
zeek-cut operation variable success diag < mms_var_access.log
zeek-cut name addl < weird.log
```

`zeek-cut operation variable success diag < mms_var_access.log` 仅适用于 `mms_var_access.log` 存在且包含对应字段的情况。
