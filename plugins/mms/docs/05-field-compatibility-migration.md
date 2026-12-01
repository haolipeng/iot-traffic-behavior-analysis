# MMS 字段兼容与迁移说明

本文说明 MMS 日志字段从旧消费口径迁移到规范字段口径时的兼容策略。V1 保留旧字段 `id`、`success`、`diag`，并新增 `src_ip`、`dst_ip`、`src_port`、`dst_port`、`result`、`error_code` 等规范字段。

## V1 兼容策略

V1 的目标是让现有消费者可以渐进迁移，而不是一次性切换字段模型。本轮不删除 `id`、`success`、`diag`：

- `id` 继续保留 Zeek 原生连接四元组，便于已有脚本继续使用 `id.orig_h`、`id.resp_h`、`id.orig_p`、`id.resp_p`。
- `success` 继续保留布尔结果口径，便于已有告警和报表继续判断成功或失败。
- `diag` 继续保留原始诊断字符串，便于排查具体 MMS/DataAccess/ServiceError 原因。

新增规范字段用于后续统一消费：

- `src_ip`、`dst_ip`、`src_port`、`dst_port` 提供扁平端点字段。
- `result` 提供统一结果枚举：`success`、`failure`、`unknown`、`not_applicable`。
- `error_code` 提供跨日志族稳定错误码，成功行为使用 `none`。

## 字段对应关系

`id` 对应 `src_ip`、`dst_ip`、`src_port`、`dst_port`：`id.orig_h` 映射到 `src_ip`，`id.resp_h` 映射到 `dst_ip`，`id.orig_p` 映射到 `src_port`，`id.resp_p` 映射到 `dst_port`。

`success` 对应 `result`：`success=T` 映射为 `result=success`，`success=F` 映射为 `result=failure`；无法从旧布尔值表达的可见请求或不适用场景使用 `result=unknown` 或 `result=not_applicable`。

`diag` 对应 `error_code`：`diag` 保留原始诊断文本，`error_code` 写入规范化后的稳定错误码；成功行使用 `error_code=none`，无法映射的失败使用 `error_code=unknown_error`。

## 迁移建议

新消费者优先读取规范字段。旧消费者可以继续读取 `id`、`success`、`diag`，并逐步把端点查询迁移到 `src_ip`、`dst_ip`、`src_port`、`dst_port`，把结果判断迁移到 `result`，把跨日志错误聚合迁移到 `error_code`。
