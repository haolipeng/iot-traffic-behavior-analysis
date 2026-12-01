# Zeek btest 新手教程：如何为本项目编写测试用例

本文面向 Zeek btest 新手，结合本仓库 `goose` 的实际测试结构，说明如何新增一个可维护的 btest 测试用例。

官方项目地址：

- <https://github.com/zeek/btest>

## 1. btest 在本项目里测什么

本项目是 GOOSE 协议解析器。最重要的外部可见行为是 Zeek 回放 pcap 后生成的 `goose.log`。

因此，新增测试时优先在日志边界断言：

```text
pcap -> Zeek/Spicy analyzer -> goose.log -> baseline diff
```

不要优先测试 Spicy 内部变量或 `.evt` 参数。那些属于实现细节，容易在重构时变化。

## 2. 一个 btest 用例需要几步

### 第一步：明确测试行为

先用一句话说明测试验证什么。

例如：

```text
缺少可选字段 go_id 时，goose.log 中 go_id 应为 "-"，但 parse_status 仍然是 ok。
```

写到测试文件中：

```zeek
# @TEST-DOC: Test GOOSE missing optional go_id keeps parse quality ok and logs go_id unset.
```

`@TEST-DOC` 是 btest 支持的测试说明标记，用来描述测试目的。

### 第二步：准备测试输入

本项目常见输入是 pcap，放在：

```text
testing/Traces/
```

例如：

```text
testing/Traces/GOOSE_missing_go_id.pcap
```

如果 pcap 是从标准样本派生出来的，优先扩展：

```text
testing/Scripts/make-goose-fixtures
```

这样别人以后能重新生成样本，并理解每个测试样本到底修改了哪个字段。

### 第三步：新增测试文件

测试文件放在：

```text
testing/tests/
```

例如：

```text
testing/tests/test-GOOSE-missing-go-id.zeek
```

一个最小测试文件如下：

```zeek
# @TEST-DOC: Test GOOSE missing optional go_id keeps parse quality ok and logs go_id unset.
#
# @TEST-EXEC: zeek -Cr ${TRACES}/GOOSE_missing_go_id.pcap ${PACKAGE} %INPUT >output1
# @TEST-EXEC: btest-diff output1
# @TEST-EXEC: btest-diff goose.log
```

这里的关键点：

- `@TEST-EXEC`：btest 要执行的命令。
- `${TRACES}`：来自 `testing/btest.cfg`，指向 `testing/Traces`。
- `${PACKAGE}`：来自 `testing/btest.cfg`，本项目中指向 `../scripts`。
- `%INPUT`：btest 的占位符，表示当前测试文件本身。
- `btest-diff goose.log`：把本次运行生成的 `goose.log` 和 baseline 中的期望结果比较。

### 第四步：先运行测试

新增测试第一次运行通常会失败，因为还没有 baseline。

本项目日常开发验证优先使用 CMake 构建/安装路径：

```bash
cmake --build build
cmake --install build
cd testing
make test
```

这一步失败是正常的。它相当于 TDD 中的 red 阶段。

### 第五步：检查实际输出

不要马上更新 baseline。先检查 `.tmp` 下的实际输出。

例如：

```bash
sed -n '1,80p' testing/.tmp/tests.test-GOOSE-missing-go-id/goose.log
```

确认关键字段是否符合需求：

```text
go_id = -
parse_status = ok
parse_error = none
```

如果输出不符合需求，应先修实现；如果输出符合需求，才更新 baseline。

### 第六步：更新 baseline

确认输出正确后，使用非交互方式更新 baseline：

```bash
cd testing
btest -c btest.cfg -U tests/test-GOOSE-missing-go-id.zeek
```

`-U` 是 `--update-baseline`，会把当前输出记录成后续测试比较用的期望结果。

更新后通常会新增目录：

```text
testing/Baseline/tests.test-GOOSE-missing-go-id/
```

其中可能包含：

```text
goose.log
output1
```

### 第七步：完整验证

最后重新运行完整测试：

```bash
cd testing
make test
```

看到类似结果才算完成：

```text
all 17 tests successful
```

## 3. 本项目常见测试模板

### 回放 pcap 并比较 goose.log

```zeek
# @TEST-DOC: Test recognized GOOSE with an unsupported context tag logs partial parse quality.
#
# @TEST-EXEC: zeek -Cr ${TRACES}/GOOSE_unsupported_tlv.pcap ${PACKAGE} %INPUT >output1
# @TEST-EXEC: btest-diff output1
# @TEST-EXEC: btest-diff goose.log
```

适合验证：

- 字段是否存在
- 字段值是否符合契约
- `parse_status` / `parse_error` 是否正确
- 可选字段缺失时是否输出 `-`
- 默认配置下 `all_data_raw_hex` 是否为空

### 直接测试 Zeek 纯函数

有些逻辑不需要 pcap，例如 `normalize_parse_error()` 或 `classify_parse_quality()`。

这种测试可以直接写 Zeek 代码：

```zeek
# @TEST-DOC: Test Spicy parser error normalization maps raw messages to stable parse_error codes.
#
# @TEST-EXEC: zeek ${PACKAGE} %INPUT >output1
# @TEST-EXEC: btest-diff output1

event zeek_init()
{
    print goose::normalize_parse_error("unexpected end of data");
    print goose::normalize_parse_error("invalid BER length encoding");
}
```

适合验证：

- 字符串归一化
- 分类函数
- 不依赖 pcap 的 Zeek 脚本逻辑

但纯函数测试不能替代 pcap 回放测试，因为它覆盖不到 Spicy 解析、`.evt` 事件和日志写入链路。

## 4. 用一个测试例子完整讲解

这一节用 `test-GOOSE-missing-go-id.zeek` 作为例子，完整说明一个 btest 测试从需求到 baseline 是怎么形成的。

### 4.1 测试需求

PRD 中规定：

- `go_id` 是可选字段。
- PDU 中没有 tag 3 时，`go_id` 日志字段输出为 `-`。
- `go_id` 单独缺失不影响 `parse_status`。

所以这个测试要验证：

```text
当 GOOSE 报文缺少 goID 字段时：
1. goose.log 中 go_id 输出为 -
2. parse_status 仍为 ok
3. parse_error 仍为 none
```

### 4.2 准备 pcap

测试输入是：

```text
testing/Traces/GOOSE_missing_go_id.pcap
```

它由脚本生成：

```bash
testing/Scripts/make-goose-fixtures
```

脚本中这行负责生成该样本：

```python
"GOOSE_missing_go_id.pcap": remove_goose_field(packet, 0x83),
```

这里的 `0x83` 是 GOOSE PDU 中 `goID` 的 context-specific tag。

也就是说，这个 pcap 是从正常 `GOOSE.pcap` 派生出来的，只删除了 `goID` 字段。

### 4.3 编写测试文件

测试文件是：

```text
testing/tests/test-GOOSE-missing-go-id.zeek
```

内容如下：

```zeek
# @TEST-DOC: Test GOOSE missing optional go_id keeps parse quality ok and logs go_id unset.
#
# @TEST-EXEC: zeek -Cr ${TRACES}/GOOSE_missing_go_id.pcap ${PACKAGE} %INPUT >output1
# @TEST-EXEC: btest-diff output1
# @TEST-EXEC: btest-diff goose.log
```

逐行解释：

```zeek
# @TEST-DOC: Test GOOSE missing optional go_id keeps parse quality ok and logs go_id unset.
```

这是测试说明。它告诉读者：这个测试验证 `go_id` 缺失时解析质量仍然是 `ok`。

```zeek
# @TEST-EXEC: zeek -Cr ${TRACES}/GOOSE_missing_go_id.pcap ${PACKAGE} %INPUT >output1
```

这是主测试命令。

它会执行 Zeek：

- `-C`：忽略 checksum 校验，测试 pcap 时常用。
- `-r`：读取 pcap。
- `${TRACES}/GOOSE_missing_go_id.pcap`：测试输入。
- `${PACKAGE}`：加载本项目 Zeek 脚本。
- `%INPUT`：加载当前测试文件本身。
- `>output1`：把 Zeek 标准输出写入 `output1`。

```zeek
# @TEST-EXEC: btest-diff output1
```

比较 Zeek 标准输出。这个项目初始化时会打印 analyzer 注册信息，所以需要比对 `output1`。

```zeek
# @TEST-EXEC: btest-diff goose.log
```

比较核心日志 `goose.log`。这个文件才是本测试最重要的断言对象。

### 4.4 第一次运行

运行：

```bash
cmake --build build
cmake --install build
cd testing
make test
```

如果这是一个新测试，第一次通常会失败，因为还没有 baseline。

此时可以查看实际输出：

```bash
sed -n '1,40p' .tmp/tests.test-GOOSE-missing-go-id/goose.log
```

重点看这一行数据中的几个字段：

```text
go_id = -
parse_status = ok
parse_error = none
```

如果这三个值符合预期，说明实现行为是对的。

### 4.5 更新 baseline

确认输出正确后，更新这个测试的 baseline：

```bash
btest -c btest.cfg -U tests/test-GOOSE-missing-go-id.zeek
```

更新后会生成：

```text
testing/Baseline/tests.test-GOOSE-missing-go-id/output1
testing/Baseline/tests.test-GOOSE-missing-go-id/goose.log
```

其中 `goose.log` 会包含类似这样的字段头：

```text
#fields ts src_mac dst_mac eth_type appid length gocb_ref time_allowed_to_live dataset go_id timestamp timestamp_quality st_num sq_num simulation conf_rev nds_com num_dat_set_entries all_data_hash all_data_raw_hex parse_status parse_error
```

以及一行符合预期的数据：

```text
... GEDeviceF650/LLN0$GOOSE1 - 946781171.258166 0xa ... ok none
```

这里最关键的是：

- `go_id` 是 `-`
- `timestamp` 和 `timestamp_quality` 仍正常存在
- `parse_status` 是 `ok`
- `parse_error` 是 `none`

### 4.6 再次验证

最后重新运行完整测试：

```bash
make test
```

如果看到：

```text
all 17 tests successful
```

这个测试就完成了。

### 4.7 这个例子体现了什么

这个测试虽然很短，但覆盖了一条完整链路：

```text
派生 pcap
  -> Zeek 读取 pcap
  -> Spicy 解析 GOOSE
  -> .evt 触发 goose::goose_packet
  -> main.zeek 写 goose.log
  -> btest-diff 比对 baseline
```

这就是为什么协议解析器项目里推荐优先写 pcap 回放测试。它验证的是最终用户和下游模块真正能看到的行为。

## 5. 新手常见问题

### 为什么第一次测试会失败

新增测试没有 baseline 时，`btest-diff` 找不到期望输出，失败是正常的。

正确流程是：

1. 运行测试。
2. 检查 `.tmp` 下实际输出。
3. 确认输出符合需求。
4. 用 `btest -U` 固化 baseline。

### `-U` 和 `-u` 有什么区别

- `-U` / `--update-baseline`：非交互更新 baseline。
- `-u` / `--update-interactive`：交互式询问是否更新 baseline。

在自动化或代理执行时，优先使用 `-U`，避免卡在交互提示上。

### 为什么要先 `cmake --install build`

修改 `.spicy`、`.evt` 或 Zeek 脚本后，仅构建不一定等于测试加载到了新版本。

本项目测试路径会加载安装后的 analyzer 产物，因此日常验证使用：

```bash
cmake --build build
cmake --install build
cd testing
make test
```

### 能不能只改 baseline 让测试通过

不要这样做。

baseline 是“期望行为”的记录，不是修测试失败的捷径。更新 baseline 前必须人工检查输出是否符合 PRD 或测试意图。

## 6. 推荐工作流

新增一个 GOOSE btest 时，按这个顺序执行：

```bash
# 1. 如有需要，生成或更新派生 pcap
testing/Scripts/make-goose-fixtures

# 2. 构建并安装 analyzer
cmake --build build
cmake --install build

# 3. 跑测试，观察失败
cd testing
make test

# 4. 检查实际输出
sed -n '1,80p' .tmp/tests.test-GOOSE-xxx/goose.log

# 5. 确认正确后更新 baseline
btest -c btest.cfg -U tests/test-GOOSE-xxx.zeek

# 6. 全量验证
make test
```

## 7. 记住一句话

```text
btest 文件描述怎么运行，baseline 描述什么才算正确。
```

对本项目来说，优先让测试站在 `goose.log` 这个外部可见边界上。这样测试既能覆盖真实解析链路，又不会被内部实现重构轻易打碎。
