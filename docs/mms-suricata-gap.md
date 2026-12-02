# MMS 解析差异清单

对照集：本机 `/home/work/pcaps_dataset/mixed/active_scan` 的 8 个抓包。已复制到 `10.107.12.94:/home/work/pcaps_dataset/mixed/active_scan`。

- Suricata：本机 `src/suricata`，配置 `suricata.yaml`，只保留 `event_type == iec61850_mms`。
- Zeek：`10.107.12.94` 上镜像 `ics-zeek:x86`，命令与之前成功回放相同：`docker run --rm -v /home/work/pcaps_dataset:/data:ro -v <outdir>:/pcap ics-zeek:x86 -C -r /data/mixed/active_scan/<pcap>`。日志在 `/tmp/ics-zeek-replay/active_scan/`。

对齐方式：流上的 `invoke_id` 加服务名。Zeek 的 `mms_name_list.value` 与 Suricata GetNameList 响应的 `identifiers` 逐项比较。

这 8 个包里没有 Write、ctlVal、文件服务，也没有 `truncated=true`。这些项记为未覆盖，不算 Zeek 缺陷。

共同现象：能解出名字列表的包，Zeek 在后续 MMS 上报 `pres_parse_error`（`unable to parse packet`），之后的 GetNameList、Read、GetVariableAccessAttributes、GetNamedVariableListAttributes 都没有日志。

`178-250读取全量型号NSD500V.pcap` 与同名 `.pcapng` 的 MMS 载荷一致。去掉 `timestamp`、`flow_id`、`pcap_cnt` 后，两边 EVE 相同。差异清单因此相同。

## 178-250读取全量型号NSD500V.pcap

Suricata `iec61850_mms` 事件数：486。
服务计数：get_name_list 278，read 108，get_variable_access_attributes 84，get_named_variable_list_attributes 12，conclude_request 1，conclude_response 1，initiate_request 1，initiate_response 1。
Zeek 日志行数：mms_name_list 2，mms_parse_status 1。

- GetNameList 名字列表一致的 invoke_id 有 2 个：1,2。
- Zeek 漏了 GetNameList 响应 invoke_id：3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32…。Suricata 这些响应的名字条数：100,100,100,100,100,100,100,100。
- Zeek 漏了全部 Read：Suricata 请求 54 个。样例 invoke_id=116，对象 `['CM2201LD0/LLN0$EX$NamPlt$ldNs']`。
- Zeek 漏了全部 GetVariableAccessAttributes：Suricata 请求 42 个。样例 invoke_id=80，对象 `CM2201LD0/LLN0`。
- Zeek 漏了全部 GetNamedVariableListAttributes：Suricata 请求 6 个。样例 invoke_id=185，对象 `CM2201LD0/LLN0$dsAlarm`。
- 控制写：本批未覆盖。Suricata 没有 write 或 ctlVal。
- 文件服务：本批未覆盖。
- 截断：本批未覆盖。Suricata 出现过的 truncated 标记都是 false。
- Zeek 解析失败 1 条。样例 10.107.12.178:53537 -> 10.107.12.250:102，parse_error=`pres_parse_error`，diag=`unable to parse packet`。

## 178-250读取全量型号NSD500V.pcapng

Suricata `iec61850_mms` 事件数：486。
服务计数：get_name_list 278，read 108，get_variable_access_attributes 84，get_named_variable_list_attributes 12，conclude_request 1，conclude_response 1，initiate_request 1，initiate_response 1。
Zeek 日志行数：mms_name_list 2，mms_parse_status 1。

- GetNameList 名字列表一致的 invoke_id 有 2 个：1,2。
- Zeek 漏了 GetNameList 响应 invoke_id：3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32…。Suricata 这些响应的名字条数：100,100,100,100,100,100,100,100。
- Zeek 漏了全部 Read：Suricata 请求 54 个。样例 invoke_id=116，对象 `['CM2201LD0/LLN0$EX$NamPlt$ldNs']`。
- Zeek 漏了全部 GetVariableAccessAttributes：Suricata 请求 42 个。样例 invoke_id=80，对象 `CM2201LD0/LLN0`。
- Zeek 漏了全部 GetNamedVariableListAttributes：Suricata 请求 6 个。样例 invoke_id=185，对象 `CM2201LD0/LLN0$dsAlarm`。
- 控制写：本批未覆盖。Suricata 没有 write 或 ctlVal。
- 文件服务：本批未覆盖。
- 截断：本批未覆盖。Suricata 出现过的 truncated 标记都是 false。
- Zeek 解析失败 1 条。样例 10.107.12.178:53537 -> 10.107.12.250:102，parse_error=`pres_parse_error`，diag=`unable to parse packet`。

## 2-3读取全量型号NSR-303A-G-L.pcapng

Suricata `iec61850_mms` 事件数：618。
服务计数：get_name_list 284，read 176，get_variable_access_attributes 120，get_named_variable_list_attributes 36，initiate_request 1，initiate_response 1。
Zeek 日志行数：mms 1，mms_name_list 1，mms_parse_status 1。

- GetNameList 名字列表一致的 invoke_id 有 1 个：1。
- Zeek 漏了 GetNameList 响应 invoke_id：2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,26,27,29,30,32,33,35…。Suricata 这些响应的名字条数：100,100,100,100,100,100,100,100。
- Zeek 漏了全部 Read：Suricata 请求 88 个。样例 invoke_id=37，对象 `['PL2201RCD/LLN0$EX$NamPlt$ldNs', 'PL2201RCD/LPHD1$EX$DeviceName$cdcNs', 'PL2201RCD/LPHD1$EX$SettingGrp$dataNs', 'PL2201RCD/LPHD1$EX$DeviceName$dataNs', 'PL2201RCD/RFLO1$EX$FltValA$dataNs', 'PL2201RCD/RFLO1$EX$FltValV$dataNs', 'PL2201RCD/RFLO1$EX$FltDifA$dataNs', 'PL2201RCD/RFLO1$EX$FltValA0$dataNs']`。
- Zeek 漏了全部 GetVariableAccessAttributes：Suricata 请求 60 个。样例 invoke_id=25，对象 `PL2201RCD/LLN0`。
- Zeek 漏了全部 GetNamedVariableListAttributes：Suricata 请求 18 个。样例 invoke_id=206，对象 `PL2201LD0/LLN0$dsAin`。
- 控制写：本批未覆盖。Suricata 没有 write 或 ctlVal。
- 文件服务：本批未覆盖。
- 截断：本批未覆盖。Suricata 出现过的 truncated 标记都是 false。
- Zeek 解析失败 1 条。样例 192.168.1.2:49909 -> 192.168.1.3:102，parse_error=`pres_parse_error`，diag=`unable to parse packet`。

## 2-4读取部分值NSR3620SH.pcap

Suricata `iec61850_mms` 事件数：2。
服务计数：read 2。
Zeek 日志行数：没有 MMS 日志。

- 本包 Suricata 没有 GetNameList 响应。
- Zeek 漏了全部 Read：Suricata 请求 1 个。样例 invoke_id=199，对象 `['UC3505PROT/LPHD1$DC$PhyNam']`。
- 控制写：本批未覆盖。Suricata 没有 write 或 ctlVal。
- 文件服务：本批未覆盖。
- 截断：本批未覆盖。Suricata 出现过的 truncated 标记都是 false。

## 253-178读取其中一个属性.pcapng

Suricata `iec61850_mms` 事件数：2。
服务计数：read 2。
Zeek 日志行数：没有 MMS 日志。

- 本包 Suricata 没有 GetNameList 响应。
- Zeek 漏了全部 Read：Suricata 请求 1 个。样例 invoke_id=401，对象 `['CM1001LD0/LPHD1$DC$PhyNam']`。
- 控制写：本批未覆盖。Suricata 没有 write 或 ctlVal。
- 文件服务：本批未覆盖。
- 截断：本批未覆盖。Suricata 出现过的 truncated 标记都是 false。

## 253-178读取全量.pcapng

Suricata `iec61850_mms` 事件数：625。
服务计数：get_name_list 269，read 171，get_variable_access_attributes 99，empty_event 59，get_named_variable_list_attributes 24，initiate_request 1，initiate_response 1，confirmed_error 1。
Zeek 日志行数：mms_name_list 3，mms_parse_status 1。

- GetNameList 名字列表一致的 invoke_id 有 1 个：1。
- Zeek 漏了 GetNameList 响应 invoke_id：4,21,28,38,41,58,61,65,68,71,76,79,82,85,88,92,97,100,103,112,115,118,121,124,127,133,134,153,156,157…。Suricata 这些响应的名字条数：100,100,100,100,100,100,100,100。
- Zeek 多出的 GetNameList invoke_id：2,3。
- Zeek 漏了全部 Read：Suricata 请求 94 个。样例 invoke_id=191，对象 `['CM1001LD0/LLN0$EX$NamPlt$ldNs', 'CM1001LD0/DevAlmLTSM1$EX$NamPlt$lnNs', 'CM1001LD0/LPHD1$EX$DeviceName$cdcNs', 'CM1001LD0/LPHD1$EX$SwRev$cdcNs', 'CM1001LD0/LPHD1$EX$SerNum$cdcNs', 'CM1001LD0/LPHD1$EX$SynMod$cdcNs', 'CM1001LD0/LPHD1$EX$IcdCrc$cdcNs', 'CM1001LD0/LPHD1$EX$ScdCrc$cdcNs', 'CM1001LD0/LPHD1$EX$DeviceIpA$cdcNs', 'CM1001LD0/LPHD1$EX$DeviceIpB$cdcNs', 'CM1001LD0/LPHD1$EX$SettingGrp$dataNs', 'CM1001LD0/LPHD1$EX$Freq$dataNs', 'CM1001LD0/LPHD1$EX$StationName$dataNs', 'CM1001LD0/LPHD1$EX$DeviceName$dataNs', 'CM1001LD0/LPHD1$EX$SwRev$dataNs', 'CM1001LD0/LPHD1$EX$SerNum$dataNs', 'CM1001LD0/LPHD1$EX$SynMod$dataNs', 'CM1001LD0/LPHD1$EX$IcdCrc$dataNs', 'CM1001LD0/LPHD1$EX$ScdCrc$dataNs', 'CM1001LD0/LPHD1$EX$DeviceIpA$dataNs', 'CM1001LD0/LPHD1$EX$DeviceIpB$dataNs', 'CM1001LD0/STMP1$EX$Wrn$dataNs', 'CM1001LD0/STMP1$EX$TmpMrg$dataNs', 'CM1001LD0/STMP1$EX$TmpWrnSpt$dataNs', 'CM1001LD0/SPVT1$EX$Alm$dataNs', 'CM1001LD0/SPVT1$EX$Wrn$dataNs', 'CM1001LD0/SPVT1$EX$VolMrg$dataNs', 'CM1001LD0/SPVT1$EX$Vol$dataNs', 'CM1001LD0/SPVT1$EX$VolAlmUSpt$dataNs', 'CM1001LD0/SPVT1$EX$VolAlmLSpt$dataNs', 'CM1001LD0/SPVT1$EX$VolWrnUSpt$dataNs', 'CM1001LD0/SPVT1$EX$VolWrnLSpt$dataNs', 'CM1001LD0/DevAlmLTSM1$EX$HostTPortAlarm$dataNs', 'CM1001LD0/DevAlmLTSM1$EX$HostTSrvAlarm$dataNs', 'CM1001LD0/DevAlmLTSM1$EX$HostContAlarm$dataNs']`。
- Zeek 漏了全部 GetVariableAccessAttributes：Suricata 请求 71 个。样例 invoke_id=137，对象 `CM1001LD0/LLN0`。
- Zeek 漏了全部 GetNamedVariableListAttributes：Suricata 请求 16 个。样例 invoke_id=294，对象 `CM1001LD0/LLN0$dsWarning`。
- 控制写：本批未覆盖。Suricata 没有 write 或 ctlVal。
- 文件服务：本批未覆盖。
- 截断：本批未覆盖。Suricata 出现过的 truncated 标记都是 false。
- Zeek 解析失败 1 条。样例 10.107.12.253:12735 -> 10.107.12.178:102，parse_error=`pres_parse_error`，diag=`unable to parse packet`。

invoke_id 2 和 3 是 Zeek 有、Suricata 响应里没有的 GetNameList。同一包里 Suricata 还有 59 条没有 `iec61850_mms` 对象的空事件。这两条先不算 Zeek 解错。

## 重读全量节点.pcapng

Suricata `iec61850_mms` 事件数：484。
服务计数：get_name_list 278，read 108，get_variable_access_attributes 84，get_named_variable_list_attributes 12，initiate_request 1，initiate_response 1。
Zeek 日志行数：mms_name_list 2，mms_parse_status 1。

- GetNameList 名字列表一致的 invoke_id 有 2 个：1,2。
- Zeek 漏了 GetNameList 响应 invoke_id：3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32…。Suricata 这些响应的名字条数：100,100,100,100,100,100,100,100。
- Zeek 漏了全部 Read：Suricata 请求 54 个。样例 invoke_id=116，对象 `['CM1101LD0/LLN0$EX$NamPlt$ldNs']`。
- Zeek 漏了全部 GetVariableAccessAttributes：Suricata 请求 42 个。样例 invoke_id=80，对象 `CM1101LD0/LLN0`。
- Zeek 漏了全部 GetNamedVariableListAttributes：Suricata 请求 6 个。样例 invoke_id=185，对象 `CM1101LD0/LLN0$dsAlarm`。
- 控制写：本批未覆盖。Suricata 没有 write 或 ctlVal。
- 文件服务：本批未覆盖。
- 截断：本批未覆盖。Suricata 出现过的 truncated 标记都是 false。
- Zeek 解析失败 1 条。样例 192.168.1.2:54721 -> 192.168.1.3:102，parse_error=`pres_parse_error`，diag=`unable to parse packet`。

## NSR-303A-G-L读取swRev字段.pcapng

Suricata `iec61850_mms` 事件数：4。
服务计数：read 4。
Zeek 日志行数：没有 MMS 日志。

- 本包 Suricata 没有 GetNameList 响应。
- Zeek 漏了全部 Read：Suricata 请求 2 个。样例 invoke_id=309，对象 `['PL2201PROT/LPHD1$DC$PhyNam$swRev']`。
- 控制写：本批未覆盖。Suricata 没有 write 或 ctlVal。
- 文件服务：本批未覆盖。
- 截断：本批未覆盖。Suricata 出现过的 truncated 标记都是 false。
