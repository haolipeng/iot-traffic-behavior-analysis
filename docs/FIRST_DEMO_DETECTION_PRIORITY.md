# 行为分析引擎首批核心检测能力

## 1. 文档目的

本文用于说明行为分析引擎首版发布后优先落地的核心检测能力，并解释这些检测项在检测效果、误报控制和现场展示价值上的选择依据。

首批能力的核心目标是：

```text
学习正常通信关系，发现偏离正常行为的异常通信。
```

## 2. 筛选原则

首批检测项优先满足以下条件：

```text
检测效果直观
误报率低
不依赖 SCD/CID 文件
不依赖完整资产清单或信号点表
可通过 2-4 小时正常流量形成初始基线
告警原因清晰，便于客户理解
```

## 3. 首批核心检测项

| 序号 | 检测项 | 检测内容 | 检测价值 | 误报控制依据 |
| --- | --- | --- | --- | --- |
| 1 | `unknown_goose_publisher` | 检测历史未见的 GOOSE 发布源，基于 `src_mac + appid + gocb_ref` 判断 | 发现异常 GOOSE 发布、伪造发布源或新增发布源 | GOOSE 发布关系通常固定，且不依赖 AllData 业务含义 |
| 2 | `unknown_goose_src_mac` | 检测历史未见的 GOOSE 源 MAC | 发现未知设备接入、异常设备发送 GOOSE | GOOSE 源设备相对固定，判断口径简单 |
| 3 | `unknown_mms_ip_pair` | 检测历史未见的 MMS IP 通信对，基于 `src_ip + dst_ip` 判断 | 发现异常主机访问 IED、新增 MMS 客户端或异常通信路径 | MMS 通信关系通常稳定，且不依赖二层地址 |
| 4 | `unknown_mms_full_pair` | 检测历史未见的 MMS 完整通信关系，基于 `src_ip + dst_ip + src_mac + dst_mac` 判断 | 发现设备替换、MAC 变化、旁路接入或地址伪装 | 四元组判断更精确；二层地址缺失时不强行告警 |
| 5 | `new_targets_per_src_per_window_exceeded` | 检测同一 MMS 源在窗口内访问多个历史未见目标 | 发现扫描、探测、横向访问或异常遍历目标行为 | 不因单次新通信立即告警，可通过保守阈值降低误报 |

## 4. 能力覆盖

这 5 个检测项覆盖三类首批关键能力：

| 能力方向 | 覆盖检测项 |
| --- | --- |
| GOOSE 异常发布发现 | `unknown_goose_publisher`、`unknown_goose_src_mac` |
| MMS 异常通信关系发现 | `unknown_mms_ip_pair`、`unknown_mms_full_pair` |
| MMS 探测行为发现 | `new_targets_per_src_per_window_exceeded` |

## 5. 发布依赖

为保证首批检测效果和较低误报率，首版需要具备以下基础能力：

```text
支持加载或生成 baseline.json
支持记录 MMS / GOOSE 基线比对事实字段
支持输出统一 behavior_alert.log
支持窗口级告警去重
支持基于 2-4 小时正常流量形成初始基线
```

## 6. 汇报结论

行为分析引擎首版发布建议优先落地以下 5 个检测项：

```text
unknown_goose_publisher
unknown_goose_src_mac
unknown_mms_ip_pair
unknown_mms_full_pair
new_targets_per_src_per_window_exceeded
```

这批检测项检测效果直观、误报率低、实现边界清楚，能够体现行为分析引擎区别于普通流量统计的价值。
