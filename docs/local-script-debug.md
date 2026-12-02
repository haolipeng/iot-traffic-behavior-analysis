# 本机脚本调试

改 MMS 的 `.zeek` 时，在本机回放加上目录挂载。保存文件后直接再跑容器，不用重新 `docker build`。

客户使用的镜像不挂这些目录，仍然使用镜像里已经装好的脚本。宿主机路径不写进镜像，镜像里也不带编译器。

## 改哪个目录

编辑并保存下面两个目录中的文件：

- `plugins/mms/scripts/`：协议日志脚本，例如 `main.zeek`，决定 `mms.log` 等日志和字段。容器内路径是 `/usr/local/share/zeek/site/packages/mms`。
- `plugins/mms/plugin/scripts/`：分析器脚本，例如 `events.zeek`。容器内路径是 `/usr/local/lib/zeek/plugins/OSS_MMS/scripts`。

仓库根目录是 `/home/work/openSource/iot-traffic-behavior-analysis`。`ics-security/icsnpp-mms/` 里的同名文件不在这次挂载范围内，改那里不会进容器。

`.spicy` 和 `plugin/src` 里的 C++ 不在这个调试方式里。那两类改动需要重新编译。

## 回放命令

在要写日志的目录中执行。下面以 `iec61850_read.pcap` 为例：

```bash
docker run --rm \
  -v /home/work/pcaps_dataset:/data:ro \
  -v /home/work/openSource/iot-traffic-behavior-analysis/plugins/mms/scripts:/usr/local/share/zeek/site/packages/mms \
  -v /home/work/openSource/iot-traffic-behavior-analysis/plugins/mms/plugin/scripts:/usr/local/lib/zeek/plugins/OSS_MMS/scripts \
  -v "$PWD:/pcap" \
  ics-zeek:x86 -C -r /data/iec61850_read.pcap
```

日志写在当前目录。换 PCAP 时只改 `-r` 后面的路径。
