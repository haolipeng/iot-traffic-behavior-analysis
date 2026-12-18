# MMS 服务使用频率检测

功能默认关闭。适用于固定通信环境中发现新服务或使用频率较低的服务。告警只能说明服务偏离基线，判断是否越权还需核对操作记录和授权信息。

## 学习与检测

从项目根目录执行。将 `data` 设为本机的 PCAP 目录，按需修改文件名。使用已构建的 MMS 插件和项目脚本，无需开启 `mms::log_pdu`。

```bash
set -eu
export PATH=/usr/local/zeek/bin:$PATH
data=/home/work/alert_dataset/iec61850-service-frequency
mms="$PWD/plugins/mms"
runner="$mms/testing/Scripts/run-mms-zeek"
out=$(mktemp -d)
mkdir "$out/train" "$out/test"
(
  cd "$out/train"
  "$runner" zeek -r "$data/train-05.pcap" local "$mms/scripts" mms::service_frequency_mode=learn
)
(
  cd "$out/test"
  "$runner" zeek -r "$data/test.pcap" local "$mms/scripts" \
    "$out/train/mms-service-baseline.zeek" LogAscii::use_json=T
)
echo "$out"
```

训练采用单进程离线回放。仅用经过审核的正常流量训练，每次使用新目录。没有有效服务样本时训练失败。输出文件已存在时拒绝覆盖，可通过 `mms::service_frequency_output` 指定新文件名。

训练生成的 `mms-service-baseline.zeek` 是 Zeek 配置脚本，只加载可信来源。该脚本设置 `mms::service_frequency_mode` 为 `detect` 并提供各组合的计数。显式启用检测但基线为空或条目无效时，Zeek 报错退出。检测不更新计数。更换基线时重新加载新脚本。

## 读懂告警

以所有连接中有明确服务名的业务 PDU 总数为分母，按方向和服务名分别计数。忽略服务名为空、`-` 或 `unknown` 的 PDU。方向取 TCP 连接发起方到响应方或反向。查询请求和查询响应分别参与判断。

| 历史计数或占比 | 默认结果 |
| --- | --- |
| 未出现 | `mms::New_Service` |
| 已出现且占比不超过 0.5% | `mms::Rare_Service` |
| 占比大于 0.5% | 无告警 |

`notice.log` 的 `src`、`dst` 是触发该条告警的报文源和目的地址，`uid` 可关联原连接。`msg` 记录服务和方向，`sub` 记录基线计数、总数、占比及阈值。阈值 `mms::service_frequency_threshold` 取 0 到 1，默认 0.005。相同告警类型、源和目的 IP、方向及服务默认抑制 30 秒。设置 `mms::service_frequency_suppress_for=0secs` 可关闭抑制。

## 验收

归档中的四份训练集互相独立使用。分别训练后回放同一份 `test.pcap`。每组有 1,000 条有效业务 PDU，测试集包含查询请求、查询响应和信息报告。信息报告均不应告警。

| 训练文件 | 各方向的 GetNameList 基线占比 | 预期告警 |
| --- | ---: | --- |
| train-00.pcap | 0% | 2 条新服务 |
| train-04.pcap | 0.4% | 2 条低频服务 |
| train-05.pcap | 0.5% | 2 条低频服务 |
| train-06.pcap | 0.6% | 0 条 |

不依赖外部归档的回归用例使用插件自带的报告样本，在 `plugins/mms/testing` 下运行 `btest -c btest.cfg -d tests/mms-service-frequency.btest`。
