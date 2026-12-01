# GOOSE_array_truncated.pcap 样本复核结论

## 复核目标

复核 `/home/work/pcaps_dataset/iec61850-goose/GOOSE_array_truncated.pcap` 是否真的满足 `GOOSE_PLUGIN_V1_DESIGN.md` 中“截断样本应输出 `partial` 或 `failed`”的验收前提。

## 复核结果

结论：该样本不是 GOOSE V1 当前解析边界上的截断包。

它的外层 GOOSE 长度、`goosePdu` BER 长度和 AllData TLV 长度均与实际捕获帧长度自洽。当前插件能完整定位 AllData TLV，并输出稳定 `all_data_hash`，因此输出 `parse_status=ok, parse_error=none` 是合理的。

## 证据

### tshark 外层长度

`GOOSE_array_truncated.pcap`：

```text
frame.len = 342
frame.cap_len = 342
eth.type = 0x88b8
goose.length = 328
```

以太网头 14 字节，`342 - 14 = 328`，与 GOOSE `Length=328` 一致。

### BER / AllData 长度

从 hexdump 可见：

```text
61 82 01 3c
```

`goosePdu` 长度为 `0x013c = 316`，TLV 总长度为 `4 + 316 = 320`。`goosePdu` 从偏移 `0x16` 开始，`0x16 + 320 = 342`，正好到帧末尾。

AllData 起始处：

```text
ab 81 d5 a1 81 d2 ...
```

`allData` 长度为 `0xd5 = 213`，TLV 总长度为 `3 + 213 = 216`。`allData` 从偏移 `0x7e` 开始，`0x7e + 216 = 342`，同样正好到帧末尾。

### Zeek 插件对比

外部样本：

```text
length  num_dat_set_entries  all_data_hash                                                     parse_status  parse_error
328     1                    6f28dcb675d83714e8e6df08b6a935ad097ed92825b353eb8f1ace5968834c56  ok            none
```

插件内真实截断样本 `icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap`：

```text
length  num_dat_set_entries  all_data_hash  parse_status  parse_error
145     0                    (empty)        failed        truncated_packet
```

## tshark Malformed 说明

tshark 对 `GOOSE_array_truncated.pcap` 和 `GOOSE_array_structure.pcap` 都报告了 Wireshark GOOSE dissector 的 recursion depth assertion，而不是捕获长度不足。由于 GOOSE V1 当前不递归展开 AllData，只计算完整 AllData TLV 的 SHA-256，因此该类 Wireshark dissector 递归告警不应直接等同于 V1 的截断解析失败。

## 建议

建议把 `GOOSE_array_truncated.pcap` 从“截断验收样本”中移出，改名或归类为“复杂/深层 AllData 样本”。GOOSE V1 的截断验收应使用插件内已有的 `GOOSE_truncated.pcap`，或重新构造一个外层长度、BER length 或 AllData TLV length 明确不完整的样本。

## 使用插件内截断样本复测

样本：`icsnpp-iec61850-goose/testing/Traces/GOOSE_truncated.pcap`

tshark 关键信息：

```text
frame.len = 147
frame.cap_len = 147
eth.type = 0x88b8
goose.length = 145
expert = Malformed Packet (Exception occurred)
```

以太网头 14 字节，实际 GOOSE payload 为 `147 - 14 = 133` 字节，但 GOOSE `Length=145`，外层长度不自洽。hexdump 末尾停在不完整 TLV：

```text
... 8a 01 08 ab 20 83
01 00 84 03 03 00 00 83 01 00 84 03 03 00 00 83
01 00 84
```

Zeek 插件输出：

```text
src_mac            dst_mac            eth_type  appid  length  gocb_ref  dataset  st_num  sq_num  conf_rev  num_dat_set_entries  all_data_hash  parse_status  parse_error       src_mac_seen  goose_publisher_seen
00:a0:f4:08:2f:77  01:a0:f4:08:2f:77  0x88b8    0x1    145     (empty)   (empty)  0       0       0         0                    (empty)        failed        truncated_packet  -             -
```

结论：该样本满足当前 GOOSE V1 截断验收要求，可用于替代外部 `GOOSE_array_truncated.pcap` 作为截断样本。
