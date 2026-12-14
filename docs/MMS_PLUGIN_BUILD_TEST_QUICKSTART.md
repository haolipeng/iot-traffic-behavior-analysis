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

## 2. 安装 MMS 依赖

MMS over TCP/102 依赖 ISO 协议栈。先安装 TPKT、COTP、SESS、PRES、ACSE：

```bash
zkg install --force plugins/tpkt
zkg install --force plugins/cotp
zkg install --force plugins/sess
zkg install --force plugins/pres
zkg install --force plugins/acse
```

验证依赖安装状态：

```bash
zkg list | rg -i 'tpkt|cotp|sess|pres|acse'
zeek -NN | rg -i 'TPKT|COTP|SESS|PRES|ACSE'
```

## 3. 编译安装 MMS 插件

将 MMS 插件统一安装到 `/usr/local/zeek` 对应的 Zeek 插件目录：

```bash
cd plugins/mms

rm -rf build
./configure \
  --with-bifcl=/usr/local/zeek/bin/bifcl \
  --install-root=/usr/local/zeek/lib/zeek/plugins
cmake --build build -j"$(nproc)"
cmake --build build --target install
```

验证 MMS 插件是否可见：

```bash
zeek -NN | rg -i 'MMS|ISO_1_0_9506'
```

## 4. 运行 MMS 插件测试

### 双端回放与本地测试

从仓库根目录运行 `make -C plugins/mms/testing test`。默认入口重新生成 Suricata EVE 和 Zeek 日志。缺少输入、回放出错、用例失败或跳过都会导致命令失败。每次回放结果保存在 `plugins/mms/testing/.tmp-replay/suite.*`。

需要已构建的 Suricata 和 Zeek 插件、同级 `suricata-verify` 以及 11 份补充抓包。默认从 `plugins/mms/testing/.tmp-replay/inputs` 读取补充抓包，可设置 `MMS_REPLAY_INPUTS` 指定其他目录。依赖、文件清单和复现步骤见 [测试说明](../plugins/mms/testing/Scripts/README)。

只运行现有环境支持的检查时使用 `make -C plugins/mms/testing test-local`。未配置双端回放目录时，此命令会跳过依赖外部日志的用例。

### 单个 PCAP 回放

Zeek 会把日志写到执行 `zeek` 命令时所在的当前目录。下面示例将日志写到 `/tmp/mms-test-output/client-server-mms`：

```bash
OUT=/tmp/mms-test-output/client-server-mms
rm -rf "$OUT"
mkdir -p "$OUT"
cd "$OUT"

zeek -Cr /home/work/pcaps_dataset/client-server-mms.pcap \
  packages \
  plugins/mms/scripts
```

### 批量 PCAP 回放

下面脚本会回放 MMS 需求文档中的核心 PCAP，并打印每个样本生成了哪些 `.log` 文件及其数据行数。

```bash
OUT=/tmp/mms-test-output
rm -rf "$OUT"
mkdir -p "$OUT"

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
  rm -rf "$run_dir"
  mkdir -p "$run_dir"

  (
    cd "$run_dir"
    zeek -Cr "$pcap" \
      packages \
      plugins/mms/scripts \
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
