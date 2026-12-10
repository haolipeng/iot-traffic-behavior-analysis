---
anchors:
  paths:
    - plugins/mms/plugin/scripts/pairing.zeek
    - plugins/mms/plugin/scripts/events.zeek
    - plugins/goose/scripts/main.zeek
    - plugins/goose/scripts/parse-quality.zeek
---
# 调用生命周期与帧处理阶段

| 生命周期 | 状态由谁维护 |
| --- | --- |
| [MMS 调用缓存](#mms-state) | 连接内的配对脚本登记请求并消耗终结消息 |
| [GOOSE 单帧处理](#goose-state) | 解析和日志事件决定当帧质量，发布源查询使用预置集合 |

<a id="mms-state"></a>

### MMS 调用缓存

<!-- modus:visual:call-lifecycle -->
```mermaid
stateDiagram-v2
    [*] --> Empty
    Empty --> Pending: 观察到确认请求
    Pending --> Empty: 匹配的响应或确认错误
    Pending --> Overlap: 同方向同调用号再次请求
    Overlap --> Overlap: 还有未结束调用
    Overlap --> Empty: 相关终结消息耗尽计数
    Pending --> [*]: 连接移除
    Overlap --> [*]: 连接移除
    Empty --> [*]: 连接移除
```

图中 `Empty` 表示该键未登记，`Pending` 表示唯一候选，`Overlap` 表示同键重叠。没有对应项或响应服务不匹配时可产生 `unmatched`，不会据此消耗不相关项。匹配响应先取得请求上下文再释放项，队列中的投影保留关联信息。重叠时响应可消耗相应服务的计数，关联保持 `ambiguous`。连接结束清除剩余状态。被动采集期间没有向设备发送重试的动作，补证要重新回放完整会话。

<a id="goose-state"></a>

### GOOSE 单帧处理

帧经接入、解码、质量判定、可选集合查询和日志写入。`ok`、`partial`、`failed` 是单帧输出分类。后续帧会重新处理，它们不继承前一帧的状态。当前脚本持有配置集合供事实查询，未见持久维护的发布者状态机或重放进度。详细分支见 [GOOSE 帧解析](modules/goose-observation.md)。
