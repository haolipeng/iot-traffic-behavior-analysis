# GOOSE 插件 3 天学习与验证计划

## 目标

本计划面向 Zeek 新手，服务于 `GOOSE_PLUGIN_V1_DESIGN.md` 中的 GOOSE-M0 和 GOOSE-M1。

3 天结束时，需要达到以下目标：

- 能跑通 `DINA-community/icsnpp-iec61850-goose` 插件。
- 能用 Zeek 8.0.8 回放本项目 4 个 GOOSE PCAP。
- 能从源码层面追清该插件从报文解析到 `goose.log` 输出的主链路。
- 能从源码层面判断该插件与本项目 `goose.log` 字段契约的差距。
- 能区分哪些字段可以通过 Zeek 脚本适配，哪些字段必须修改 Spicy 解析层。

本计划只补充当前事情刚好够用的 Zeek、Spicy 和网络协议知识，不扩展学习 Zeek C++ 插件开发、集群、Broker、Notice 框架等内容。

这里的“从源码层面追清主链路”指能在代码中定位：

```text
哪个文件注册/加载插件
哪个 .spicy 结构解析 appid、gocbRef、stNum、sqNum 等字段
哪个 .evt 定义 Zeek event
哪个 Zeek event handler 接收这些字段
哪个 record 定义 goose.log 字段
哪个 Log::write 写入 goose.log
```

这里的“从源码层面判断字段契约差距”指不仅看最终日志有没有字段，还要判断：

```text
当前代码有没有解析这个字段
解析后有没有传到 Zeek event
Zeek 脚本层有没有拿到这个字段
日志 record 有没有定义这个字段
Log::write 有没有写这个字段
字段类型和格式是否符合项目契约
```

## 第 1 天：会跑 Zeek，跑通插件

### 目标

先不要深读源码，先确认插件能不能在 Zeek 8.0.8 和本项目 PCAP 上工作。

### 上午：补最小 Zeek 使用知识

需要掌握的命令：

```bash
zeek -r sample.pcap
zeek -r sample.pcap script.zeek
zeek -N
zeek -NN
zkg install .
zkg list
```

含义：

```text
zeek -r sample.pcap              回放 pcap
zeek -r sample.pcap script.zeek  回放并加载脚本
zeek -N                          查看插件
zeek -NN                         查看 analyzer
zkg install .                    安装当前 Zeek 包
zkg list                         查看已安装包
```

需要知道的日志文件：

```text
conn.log
weird.log
loaded_scripts.log
goose.log
```

只需要理解：

- `conn.log`：Zeek 默认连接日志。
- `weird.log`：解析异常或异常流量。
- `loaded_scripts.log`：本次运行实际加载了哪些脚本。
- `goose.log`：GOOSE 插件生成的目标日志。

### 上午：看 DINA 插件工程入口

阅读以下文件：

```text
README.md
zkg.meta
CMakeLists.txt
scripts/__load__.zeek
scripts/main.zeek
```

只回答三个问题：

```text
插件怎么安装？
加载入口是哪个文件？
goose.log 在哪里定义？
```

### 下午：执行 M0 跑通验证

克隆插件：

```bash
cd /home/work
git clone https://github.com/DINA-community/icsnpp-iec61850-goose.git
cd icsnpp-iec61850-goose
```

安装插件：

```bash
zkg install .
```

结果显示为：

```
root@r630-PowerEdge-R630:/home/work/openSource/icsnpp-iec61850-goose# zkg install .
The following packages will be INSTALLED:
  /home/work/openSource/icsnpp-iec61850-goose (main)
Proceed? [Y/n] y
Running unit tests for "/home/work/openSource/icsnpp-iec61850-goose"

Installing "/home/work/openSource/icsnpp-iec61850-goose"......
...................................................................................

Installed "/home/work/openSource/icsnpp-iec61850-goose" (main)
Loaded "/home/work/openSource/icsnpp-iec61850-goose"
```



确认 analyzer 可见：

```bash
zeek -NN | grep -i goose
```

回放 4 个样本：

创建测试文件夹：

```
mkdir -p /tmp/goose-m0
cd /tmp/goose-m0
```

开始回放 pcap。这里必须显式加载 `icsnpp-iec61850-goose` 包；只执行 `zeek -r xxx.pcap` 只会运行 Zeek 默认脚本，不会创建该插件的 `goose.log`。

```bash
zeek -r /home/work/pcaps_dataset/iec61850-goose/GOOSE.pcap icsnpp-iec61850-goose
zeek -r /home/work/pcaps_dataset/iec61850-goose/GOOSE_DEMO.pcap icsnpp-iec61850-goose
zeek -r /home/work/pcaps_dataset/iec61850-goose/GOOSE_array_structure.pcap icsnpp-iec61850-goose
zeek -r /home/work/openSource/ics-security/icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap icsnpp-iec61850-goose
```



### 晚上：产出运行记录

建议产出文件：

```text
GOOSE_M0_RUN_NOTES.md
```

内容包括：

```text
1. 插件是否安装成功
2. zeek -NN 看到的 analyzer 名称
3. 4 个 PCAP 分别是否生成 goose.log
4. goose.log 实际字段列表
5. 哪个样本失败，错误是什么
```

### 第 1 天不要做

- 不深入 Zeek C++ 插件开发。
- 不研究完整 IEC 61850。
- 不研究 MMS。
- 不解析 AllData 业务语义。

## 第 2 天：读懂 .spicy -> .evt -> main.zeek -> goose.log

### 目标

对新手来说，不要从 `.spicy` 开始硬读。第 2 天采用“从结果反推源码”的方式：先看已经生成的 `goose.log`，再找是谁创建日志、是谁写日志、写日志的数据来自哪个 event，最后只追几个关键字段回到 `.evt` 和 `.spicy`。

当天结束时能画出这条链即可：

```text
Ethernet/VLAN frame
  -> EtherType 0x88b8
  -> Spicy GOOSE analyzer
  -> .evt Zeek event
  -> scripts/main.zeek event handler
  -> Log::write
  -> goose.log
```

### 准备：先生成一份可对照的 goose.log

先在干净目录重新生成日志：

```bash
export PATH=/usr/local/zeek/bin:$PATH
export ASAN_OPTIONS=detect_odr_violation=0

rm -rf /tmp/goose-day2
mkdir -p /tmp/goose-day2
cd /tmp/goose-day2

zeek -r /home/work/pcaps_dataset/iec61850-goose/GOOSE.pcap icsnpp-iec61850-goose
```

确认日志字段：

```bash
head -20 goose.log
```

重点看 `#fields` 这一行。它就是后面读源码的锚点：

```text
ts src dst vlan appid length gocbRef timeAllowedtoLive dataSet t stNum sqNum simulation confRev ndsCom numDatSetEntries
```

### 第 1 步：先理解 Zeek 日志最小语法

只需要懂 5 个点。

| 代码形态 | 作用 | 新手理解 |
|---|---|---|
| `module goose;` | 定义命名空间。 | 后面的 `goose::LOG`、`goose::Info` 都属于这个模块。 |
| `redef enum Log::ID += { LOG };` | 注册日志流 ID。 | 告诉 Zeek 新增一种日志。 |
| `type Info: record { ... &log; }` | 定义日志字段。 | `goose.log` 的列基本来自这里。 |
| `Log::create_stream(..., $path="goose")` | 创建日志流。 | `$path="goose"` 对应输出文件 `goose.log`。 |
| `Log::write(...)` | 写一行日志。 | 真正把一条解析结果写进 `goose.log`。 |

### 第 2 步：只读 scripts/main.zeek 的 4 个位置

进入插件源码目录：

```bash
cd /home/work/openSource/icsnpp-iec61850-goose
```

用搜索定位，不要从头逐行读：

```bash
rg -n "type Info|create_stream|Log::write|event goose::goose_packet" scripts/main.zeek
```

按这个顺序读：

| 阅读顺序 | 位置 | 需要看懂什么 |
|---|---|---|
| 1 | `type Info: record` | `goose.log` 有哪些列，字段类型是什么。 |
| 2 | `Log::create_stream` | 为什么输出文件叫 `goose.log`。 |
| 3 | `event goose::goose_packet(...)` | 写日志的数据从哪个 Zeek event 来。 |
| 4 | `Log::write(goose::LOG, rec)` | event 参数如何进入日志。 |

读完后，在笔记里写一句：

```text
goose.log 的字段由 scripts/main.zeek 中的 goose::Info 定义；
日志流由 zeek_init() 中的 Log::create_stream 创建；
每一行日志由 event goose::goose_packet(...) 里的 Log::write 写入。
```

### 第 3 步：把 goose.log 字段和 event 参数对上

打开 `scripts/main.zeek` 里的 event：

```bash
rg -n "event goose::goose_packet" -A25 scripts/main.zeek
```

重点看 event 参数：

```text
appid
length
gocbRef
timeAllowedtoLive
dataSet
t
stNum
sqNum
simulation
confRev
ndsCom
numDatSetEntries
```

然后看 `local rec: goose::Info = [...]`，确认这些参数如何写入日志字段。

新手只需要形成这个判断：

```text
如果字段出现在 event 参数里，Zeek 脚本层就能拿到它。
如果字段没有出现在 event 参数里，单靠 main.zeek 通常拿不到它。
```

这句话对后面判断 `all_data_hash`、`timestamp_quality` 很关键。

### 第 4 步：再读 .evt，看 Spicy 给了 Zeek 哪些字段

`.evt` 是 Spicy 和 Zeek 的边界。先只看 event 定义：

```bash
rg -n "goose_packet|event" analyzer/goose.evt
sed -n '1,160p' analyzer/goose.evt
```

你只需要回答：

```text
.evt 里触发的 Zeek event 是不是 goose::goose_packet？
传给 Zeek 的参数有哪些？
有没有 allData 原始 bytes？
有没有 GOOSE T 字段的 timeQuality？
```

如果 `.evt` 没有传出某个字段，`scripts/main.zeek` 通常就没法直接写这个字段。

### 第 5 步：最后读 .spicy，只追 4 个代表字段

不要一开始追所有字段。先追 4 个：

```text
appid
gocbRef
stNum
allData
```

用搜索：

```bash
rg -n "appid|gocbRef|stNum|allData|numDatSetEntries|goose_packet" analyzer
```

按字段类型理解：

| 字段 | 为什么追它 | 需要判断什么 |
|---|---|---|
| `appid` | GOOSE 外层头字段。 | 它在哪里解析，是否传到 event，当前是否为整数。 |
| `gocbRef` | 发布源 key 的核心字段。 | 它在哪里解析，是否传到 event 和日志。 |
| `stNum` | 行为分析核心序列字段。 | 它在哪里解析，是否传到 event 和日志。 |
| `allData` | 项目要求 `all_data_hash`。 | DINA 是否保留原始 TLV bytes，是否传到 Zeek event。 |

读 `.spicy` 时只认这些词即可：

| Spicy 词 | 当前够用理解 |
|---|---|
| `module` | 模块名。 |
| `type ... = unit` | 定义一个二进制结构。 |
| `uint16` / `uint32` | 整数字段。 |
| `bytes` / `string` | 字节或字符串字段。 |
| `on %done` | 结构解析完成后执行动作。 |

如果看不懂某一行，先跳过。当前目标不是学会写 Spicy，而是确认字段有没有被解析、有没有被传出去。

### 第 6 步：做一张“字段流向小表”

只做 6 个字段即可：

```text
appid
gocbRef
dataSet
stNum
sqNum
allData
```

模板：

```text
字段       .spicy是否解析   .evt是否传出   main.zeek是否写日志   结论
appid     ?                ?              ?                    ?
gocbRef   ?                ?              ?                    ?
dataSet   ?                ?              ?                    ?
stNum     ?                ?              ?                    ?
sqNum     ?                ?              ?                    ?
allData   ?                ?              ?                    ?
```

填写规则：

```text
.spicy 解析 + .evt 传出 + main.zeek 写日志 = 当前 goose.log 已支持
.spicy 解析 + .evt 没传出 = 需要改 .evt 和 Zeek 脚本
.spicy 没保留原始值 = 可能需要改 .spicy
```

### 晚上：输出当天结果

当天产出一个短笔记即可：

```text
GOOSE_DAY2_CODE_PATH_NOTES.md
```

建议内容：

```text
1. goose.log 是哪个文件创建的
2. goose.log 字段由哪个 record 定义
3. 哪个 event 负责写日志
4. .evt 把哪些字段传给 Zeek
5. appid/gocbRef/stNum/allData 的字段流向表
6. allData 是否传到 Zeek 脚本层
7. timestamp_quality 是否传到 Zeek 日志
```

### 第 2 天自检问题

能回答下面问题，就算过关：

```text
goose.log 字段在哪里定义？
Log::write 的数据来自哪个 event？
这个 event 是 .evt 从哪里来的？
appid/gocbRef/stNum/sqNum 在 .spicy 哪里解析？
allData 原始 TLV bytes 有没有传到 Zeek 脚本层？
GOOSE T 字段是否只转成 Zeek time？timeQuality 有没有传出？
```

### 第 2 天不要做

- 不系统学习 Spicy 语言。
- 不实现新 parser。
- 不改插件代码。
- 不做字段契约重构。

## 第 3 天：对照项目设计，做缺口判断

### 目标

产出 M0 缺口清单，并判断 M1 适合外部依赖适配、fork 最小二开，还是后续自建统一插件。

### 上午：补最小网络知识

只需要知道：

```text
GOOSE 不跑 TCP/UDP
GOOSE 直接跑在 Ethernet 上
GOOSE EtherType 是 0x88b8
VLAN tag 可能夹在 Ethernet 和 GOOSE 之间
802.1Q VLAN EtherType 常见是 0x8100
```

报文大致理解为：

```text
dst_mac
src_mac
eth_type 或 vlan tag
GOOSE header
GOOSE APDU
```

源码里重点看：

```text
是否识别 0x88b8
是否支持 VLAN
src/dst MAC 从哪里取
```

### 下午：做字段覆盖矩阵

对照 `GOOSE_PLUGIN_V1_DESIGN.md`，填写以下矩阵：

```text
字段                     DINA是否已有     是否满足项目格式     补齐方式
ts                       ?               ?                   ?
src_mac                  ?               ?                   ?
dst_mac                  ?               ?                   ?
eth_type                 ?               ?                   ?
appid                    ?               ?                   ?
length                   ?               ?                   ?
gocb_ref                 ?               ?                   ?
time_allowed_to_live     ?               ?                   ?
dataset                  ?               ?                   ?
go_id                    ?               ?                   ?
timestamp               ?               ?                   ?
timestamp_quality       ?               ?                   ?
st_num                   ?               ?                   ?
sq_num                   ?               ?                   ?
simulation               ?               ?                   ?
conf_rev                 ?               ?                   ?
nds_com                  ?               ?                   ?
num_dat_set_entries      ?               ?                   ?
all_data_hash            ?               ?                   ?
all_data_raw_hex         ?               ?                   ?
parse_status             ?               ?                   ?
parse_error              ?               ?                   ?
src_mac_seen             ?               ?                   ?
goose_publisher_seen     ?               ?                   ?
```

补齐方式只分三类：

```text
直接复用
Zeek 脚本适配
必须改 Spicy/解析层
```

判断标准：

```text
字段重命名：通常 Zeek 脚本能做
appid int -> 0x hex：通常 Zeek 脚本能做
eth_type 固定 0x88b8：通常 Zeek 脚本能补
src_mac_seen / goose_publisher_seen：通信关系模块补
all_data_hash：大概率必须改 Spicy
all_data_raw_hex：大概率必须改 Spicy
timestamp：现有 Zeek time 可复用并重命名
timestamp_quality：需要 .evt 和 Zeek 脚本传出
parse_error 精简错误码：截断和 BER 异常通常需要解析层配合
截断 BER 错误分类：通常需要解析层配合
```

### 下午：判断 M1 落地方案

按以下标准判断。

方案 A：外部依赖 + Zeek 适配脚本。

适合：

```text
字段基本都有
只差命名、格式、固定字段
```

不适合：

```text
all_data_hash 需要 AllData 完整原始 TLV bytes
timestamp_quality 需要从 GOOSE T 字段最后 1 字节传出
parse_error 需要解析层错误上下文
```

方案 B：fork DINA 插件最小二开。

适合：

```text
需要改 .spicy/.evt
需要输出 AllData 完整原始 TLV 或 hash
需要稳定 parse_status / parse_error
需要输出 timestamp_quality
整体解析链路仍然可以复用
```

当前预期判断：

```text
M0 使用原版 DINA 插件验证。
M1 优先考虑 fork DINA 插件最小二开。
纯 Zeek 适配脚本大概率不足以完成 all_data_hash、timestamp_quality 和解析层错误上下文。
```

### 晚上：产出最终审阅文档

建议产出文件：

```text
/home/work/ics-Behavioral-Analysis/GOOSE_M0_DINA_REVIEW.md
```

建议结构：

```text
1. 插件安装和运行结果
2. 源码主链路说明
3. DINA goose.log 实际字段
4. 与 GOOSE_PLUGIN_V1_DESIGN.md 的字段差异
5. M1 推荐方案
```

## 3 天结束时必须能回答的问题

```text
1. 这个插件是怎么被 Zeek 加载的？
2. zeek -NN 里 analyzer 叫什么？
3. goose.log 是哪个 Zeek 脚本创建的？
4. goose.log 字段在哪里定义？
5. Log::write 的数据来自哪个 event？
6. 这个 event 是 .evt 从哪个 Spicy unit 映射来的？
7. appid/gocbRef/stNum/sqNum/allData 在 .spicy 哪里解析？
8. allData 原始 TLV bytes 有没有传到 Zeek 脚本层？
9. 当前字段和 GOOSE_PLUGIN_V1_DESIGN.md 差哪些？
10. 差的字段能脚本适配，还是必须改解析层？
```

## 明确不要学习的内容

这 3 天不要学习以下内容：

```text
Zeek C++ analyzer 从零开发
Zeek 集群部署
Broker
Notice 框架
文件分析框架
TCP reassembly
完整 IEC 61850 标准
MMS
AllData array/structure 递归解析
GOOSE 业务语义映射
复杂自动化测试体系
```

## 最小验收标准

完成本计划后，需要达到：

```text
能安装插件
能跑 4 个 PCAP
知道 goose.log 实际输出什么
知道 .spicy -> .evt -> main.zeek 的链路
知道哪些字段脚本能补
知道哪些字段必须改解析层
能写出 M0 缺口清单
```

最终标准：能跑、能追字段、能列差距、能判断 M1 改哪里。
