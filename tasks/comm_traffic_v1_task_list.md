# 通信关系与流量异常 V1 开发任务清单

# 一、已完成工作

## 1、1 GOOSE 协议字段解析

| 协议               | 类别     | 工作内容                                                     | 状态   |
| ------------------ | -------- | ------------------------------------------------------------ | ------ |
| GOOSE 协议字段解析 | 基础学习 | 熟悉 Zeek 新插件的编写流程并梳理成 conf 文档                 | 已完成 |
| GOOSE 协议字段解析 | 外部验证 | 编译安装 `icsnpp-iec61850-goose`，验证 Zeek 8.0.8 能加载 GOOSE analyzer | 已完成 |
| GOOSE 协议字段解析 | 基础学习 | 阅读并梳理 `icsnpp-iec61850-goose` 插件 Spicy 解析代码和 Zeek 脚本代码 | 已完成 |
| GOOSE 协议字段解析 | 外部验证 | 使用 4 个 GOOSE 核心 PCAP 回放参考实现，保存结果日志、加载结果和错误输出 | 已完成 |
| GOOSE 协议字段解析 | 字段分析 | 根据结果日志 `goose.log` 梳理 `icsnpp-iec61850-goose` 插件的 GOOSE 协议字段解析能力 | 已完成 |
| GOOSE 协议字段解析 | 字段分析 | 根据 PCAP 回放产生的 `goose.log` 结果做字段覆盖分析，建立字段对照表 | 已完成 |
| GOOSE 协议字段解析 | 解析实现 | 基于 `icsnpp-iec61850-goose` 现有事件，完成项目 `goose.log` 字段适配 | 已完成 |
| GOOSE 协议字段解析 | 解析实现 | 补充缺失的字段，包括 MAC、`appid`、`eth_type`、时间戳、`goid` 等 | 已完成 |
| GOOSE 协议字段解析 | 解析实现 | 实现 `parse_status` 和 `parse_error` 解析状态字段            | 已完成 |
| GOOSE 协议字段解析 | 解析实现 | 基于 AllData 的 TLV 数值计算哈希值 `all_data_hash`           | 已完成 |
| GOOSE 协议字段解析 | 解析实现 | 输出 AllData 原始 TLV hex 字节和解析异常信息，并联调到 `goose.log` 输出 | 已完成 |
| GOOSE 协议字段解析 | 解析实现 | 编写 GOOSE btest 用例，覆盖正常、状态变化、AllData、异常/截断报文 | 已完成 |
| GOOSE 协议字段解析 | 测试验证 | 执行 GOOSE btest 测试，验证字段映射、格式规范、AllData 和解析状态 | 已完成 |
| GOOSE 协议字段解析 | 测试验证 | 使用典型 PCAP 回放验证 `goose.log` 输出结果                  | 已完成 |
| GOOSE 协议字段解析 | 交付     | 固化二开补丁、构建安装步骤、Zeek 加载方式、btest 和回放验证流程 | 已完成 |
| GOOSE 协议字段解析 | 交付     | 整理最终交付物，包括二开源码或补丁、字段适配脚本、构建说明、测试结果、回放结果和字段映射文档 | 已完成 |



## 1、2 MMS 协议字段解析

| 协议 | 类别 | 工作内容 | 状态 |
| --- | --- | --- | --- |
| MMS 协议字段解析 | 外部验证 | 搭建 `icsnpp-mms` 插件的构建环境并进行技术调研 | 已完成 |
| MMS 协议字段解析 | 外部验证 | 编译安装 TPKT、COTP、SESS、PRES、ACSE、MMS 依赖插件 | 已完成 |
| MMS 协议字段解析 | 外部验证 | 验证 Zeek 能加载 `icsnpp-mms` 插件的依赖插件和 analyzer 分析器 | 已完成 |
| MMS 协议字段解析 | 外部验证 | 抽出 MMS 统一字段填充 helper | 已完成 |
| MMS 协议字段解析 | 外部验证 | 实现 MMS 日志字段契约的 btest 检查方式 | 已完成 |
| MMS 协议字段解析 | 字段分析 | 定义 `parse_status` 与 `parse_error` 映射表 | 已完成 |
| MMS 协议字段解析 | 字段分析 | MMS 会话摘要日志输出统一端点与富化占位字段 | 已完成 |
| MMS 协议字段解析 | 字段分析 | MMS 会话摘要日志输出 `result`、`error`、`parse` 状态字段 | 已完成 |
| MMS 协议字段解析 | 路线决策 | 将 `direction` 传到 MMS 业务事件层 | 已完成 |
| MMS 协议字段解析 | 适配设计 | 将 `invoke_id` 传到 Read 变量日志 | 已完成 |
| MMS 协议字段解析 | 适配设计 | 将 `invoke_id` 传到 Write 变量日志 | 已完成 |
| MMS 协议字段解析 | 适配设计 | 明确 Unconfirmed 业务日志不携带 `invoke_id` | 已完成 |
| MMS 协议字段解析 | 适配设计 | 规范化单变量访问日志的 `object_path` 与 IEC 61850 拆分字段 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 规范化变量列表访问日志的 `object_path` 与索引上下文 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 规范化单变量访问日志的 `result` / `error_code` 字段 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 规范化变量列表访问日志的 `result` / `error_code` 字段 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 为变量访问类日志计算行为派生的 high-risk 标识 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 补齐名称列表日志的统一字段契约 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 补齐变量属性日志的统一字段契约 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 补齐变量列表属性日志的统一字段契约 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 补齐已缓存请求的 ConfirmedError 业务落盘 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 补齐未匹配 ConfirmedError 的通用错误日志 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 补齐 Reject PDU 错误可观测输出 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 补齐 CancelError 与 ConcludeError 可观测输出 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 实现 FileOpen 文件服务日志与句柄建表 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 实现 FileRead/FileClose 文件句柄关联 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 实现 FileDelete 与 FileDirectory 文件服务日志 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 实现 ObtainFile 文件服务日志 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 将 MMS 解析异常纳入业务解析状态日志体系 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 分类 PRES/ISO-only 样本 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 建立成功路径字段契约回归测试 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 建立 request-only 与 unmatched 回归测试 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 建立错误 PDU 字段契约回归测试 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 建立文件服务字段契约回归测试 | 已完成 |
| MMS 协议字段解析 | 日志实现 | 建立 ISO-only/PRES 分类回归测试 | 已完成 |
| MMS 协议字段解析 | 文档补充 | 补充旧字段兼容与迁移说明 | 已完成 |



# 二、待开展的工作

## 阶段 1：基线文件与加载

| 编号 | 类别       | 任务                                    | 验收标准                                                     | 优先级 |
| ---- | ---------- | --------------------------------------- | ------------------------------------------------------------ | ------ |
| B1   | 通用任务   | 创建 `baseline.json` V1 人工样例        | 样例覆盖地址集合、MMS 通信对、GOOSE 发布源和流量阈值         | 高     |
| B2   | 通用任务   | 实现 `baseline.json` 配置入口和加载状态 | Zeek 脚本可通过 `&redef` 指定文件路径；未指定时视为未加载基线 | 高     |
| B3   | 通用任务   | 实现基线加载失败和 schema 校验策略      | 文件不存在、JSON 错误、字段类型错误时有稳定行为；不会误判为已加载空基线 | 高     |
| B4   | 通用任务   | 实现流量阈值加载和优先级选择            | 能加载 `window_seconds`、`default`、`per_src_ip`、`per_src_mac`；MMS/GOOSE 阈值优先级符合设计 | 高     |
| B5   | GOOSE 任务 | 实现 GOOSE 地址和发布源基线加载         | 能加载 `known_src_macs.goose` 和 `known_goose_publishers`    | 高     |
| B6   | GOOSE 任务 | 规范化 GOOSE 发布源 key                 | 基于 `src_mac + appid + gocb_ref` 生成稳定 key，供后续查找和告警复用 | 高     |
| B7   | MMS 任务   | 实现 MMS 地址集合加载                   | 能加载 `known_src_ips.mms` 和 `known_src_macs.mms`           | 高     |
| B8   | MMS 任务   | 实现 MMS 通信关系基线加载               | 能加载 `known_mms_pairs` 中的 IP/MAC 通信关系字段            | 高     |

## 阶段 2：历史基线查找表与基线事实字段

| 编号 | 类别       | 任务                                       | 验收标准                                                     | 优先级 |
| ---- | ---------- | ------------------------------------------ | ------------------------------------------------------------ | ------ |
| I1   | 通用任务   | 固化基线事实字段三态语义                   | `T/F/-` 语义统一；unknown 告警只消费 `F`                     | 高     |
| I2   | GOOSE 任务 | 建立 GOOSE 历史基线查找表                  | 可判断 `src_mac_seen` 和 `goose_publisher_seen`              | 高     |
| I3   | GOOSE 任务 | 在 `goose.log` 写入 GOOSE 基线事实字段     | `src_mac_seen`、`goose_publisher_seen` 按三态语义输出        | 高     |
| I4   | GOOSE 任务 | 处理 GOOSE 发布源匹配前置条件              | `parse_status=failed` 或 key 字段缺失时，`goose_publisher_seen=-` | 高     |
| I5   | MMS 任务   | 建立 MMS 地址和通信关系历史基线查找表      | 可判断源 IP、源 MAC、IP pair、IP+MAC full pair 是否历史见过  | 高     |
| I6   | MMS 任务   | 建立 MMS 历史目标查找表                    | 可按源查询历史 `dst_ip` 集合，用于 `new_target_count`        | 高     |
| I7   | MMS 任务   | 在 `mms.log` 写入 MMS 源地址基线事实字段   | `src_ip_seen`、`src_mac_seen` 按三态语义输出                 | 高     |
| I8   | MMS 任务   | 在 `mms.log` 写入 MMS 通信关系基线事实字段 | `mms_ip_pair_seen`、`mms_full_pair_seen` 按三态语义输出      | 高     |

## 阶段 3：窗口统计日志

| 编号 | 类别       | 任务                                  | 验收标准                                                     | 优先级 |
| ---- | ---------- | ------------------------------------- | ------------------------------------------------------------ | ------ |
| W1   | 通用任务   | 创建 `traffic_window.log` 日志流      | record 字段、日志流注册、默认值策略符合设计文档              | 高     |
| W2   | 通用任务   | 实现窗口配置和窗口生命周期            | 能按 `window_seconds` 初始化、切换窗口，并在离线回放结束时 flush | 高     |
| W3   | 通用任务   | 实现 global/protocol/src 三类窗口状态 | 能维护全局、协议级、源级三类聚合状态                         | 高     |
| W4   | 通用任务   | 实现基础流量计数                      | `packet_count`、`byte_count`、`mms_packet_count`、`goose_packet_count`、`parse_error_count` 正确累加 | 高     |
| W5   | 通用任务   | 输出三类 scope 窗口日志               | 能输出 global、protocol、src 三类 `traffic_window.log` 行    | 高     |
| W6   | 通用任务   | 实现 `traffic_window.log.src_seen`    | 仅 `scope=src` 时有意义；未执行基线比对时为 `-`              | 中     |
| W7   | GOOSE 任务 | 接入 GOOSE 事件到窗口统计             | GOOSE 事件能进入 global、protocol、src 三类窗口              | 高     |
| W8   | GOOSE 任务 | 实现 GOOSE 窗口固定口径字段           | GOOSE 行中 `conn_count=0`、`new_target_count=0`，表示不适用  | 高     |
| W9   | MMS 任务   | 明确并接入 MMS 窗口统计事件源         | 明确消费哪些 MMS 日志事件，并能进入 global、protocol、src 三类窗口 | 高     |
| W10  | MMS 任务   | 实现 MMS operation 和高危操作计数     | `mms_operation_count`、`high_risk_mms_operation_count` 正确统计 | 高     |
| W11  | MMS 任务   | 实现 MMS 连接数统计                   | MMS 按 `uid` 去重；global 只汇总 MMS 连接数                  | 高     |
| W12  | MMS 任务   | 实现 MMS 新目标统计                   | 同一窗口内同一源访问同一新目标只计一次，并输出 `new_target_count` | 高     |

## 阶段 4：行为告警日志

| 编号 | 类别       | 任务                              | 验收标准                                                | 优先级 |
| ---- | ---------- | --------------------------------- | ------------------------------------------------------- | ------ |
| A1   | 通用任务   | 创建 `behavior_alert.log` 日志流  | record 字段、日志流注册、默认值和空值策略符合设计文档   | 高     |
| A2   | 通用任务   | 实现告警字段填充策略              | 通信关系类告警和阈值类告警字段填充口径稳定              | 高     |
| A3   | 通用任务   | 实现全局阈值告警                  | 支持全局包数和全局字节数阈值告警                        | 高     |
| A4   | 通用任务   | 实现窗口级去重和稳定 `alert_id`   | 同一窗口同一 key 只输出一次；`alert_id` 可稳定复现      | 高     |
| A5   | GOOSE 任务 | 实现 GOOSE 未知源和未知发布源告警 | 支持 `unknown_goose_src_mac`、`unknown_goose_publisher` | 高     |
| A6   | GOOSE 任务 | 实现 GOOSE 流量阈值告警           | 支持 GOOSE 包数阈值和 GOOSE 未知源包数阈值告警          | 高     |
| A7   | MMS 任务   | 实现 MMS 未知源告警               | 支持 `unknown_mms_src_ip`、`unknown_mms_src_mac`        | 高     |
| A8   | MMS 任务   | 实现 MMS 未知通信关系告警         | 支持 `unknown_mms_ip_pair`、`unknown_mms_full_pair`     | 高     |
| A9   | MMS 任务   | 实现 MMS 协议级和源级阈值告警     | 支持 MMS 包数、连接数、高危操作、新目标阈值告警         | 高     |
| A10  | MMS 任务   | 实现 MMS 未知源包数阈值告警       | MMS 满足 `src_ip_seen=F && src_mac_seen=F` 时计数并告警 | 高     |

## 阶段 5：测试与验收

| 编号 | 类别       | 任务                       | 验收标准                                                     | 优先级 |
| ---- | ---------- | -------------------------- | ------------------------------------------------------------ | ------ |
| T1   | 通用任务   | 增加基线加载测试           | 覆盖正常加载、未加载、文件不存在、JSON 错误、schema 错误     | 高     |
| T2   | 通用任务   | 增加窗口统计测试           | 覆盖 global、protocol、src 三类 scope、窗口 flush 和主要计数字段 | 高     |
| T3   | 通用任务   | 增加阈值和告警通用测试     | 覆盖阈值优先级、全局阈值告警、告警去重和稳定 `alert_id`      | 高     |
| T4   | 通用任务   | 增加真实 PCAP 回放验收     | 使用现有 GOOSE/MMS 样本验证日志生成、字段存在、无崩溃        | 中     |
| T5   | 通用任务   | 更新设计文档和实现差异说明 | 文档、字段契约、测试结果与最终实现一致                       | 中     |
| T6   | GOOSE 任务 | 增加 GOOSE 基线和告警测试  | 覆盖基线字段三态、未知源、未知 publisher、GOOSE 流量阈值告警 | 高     |
| T7   | MMS 任务   | 增加 MMS 基线字段测试      | 覆盖源 IP/MAC、IP pair、full pair 的未加载、命中、未命中、不适用 | 高     |
| T8   | MMS 任务   | 增加 MMS 告警测试          | 覆盖未知源、未知通信关系、连接数、高危操作、新目标和未知源包数阈值 | 高     |

