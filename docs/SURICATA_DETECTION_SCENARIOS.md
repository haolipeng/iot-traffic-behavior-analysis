# Suricata 规则引擎适用检测场景

## 1. 定位说明

Suricata 适合承担确定性强、协议字段明确、单包或少量报文即可判断的检测任务。

在本项目中，Suricata 主要用于：

- 协议畸形和编码异常检测。
- 已知攻击特征和固定字段组合检测。
- MMS/GOOSE 高危操作或高危字段的快速识别。
- 为统一告警中心和事件与告警存储提供规则告警和上下文线索。

Suricata 可以独立判定的规则告警，不需要 Zeek 行为分析引擎重复实现同一条检测逻辑。Zeek 行为分析引擎不消费 Suricata 规则告警或统一规则告警；规则告警与行为告警的关联展示、风险升级和研判说明由统一告警中心或事件与告警存储侧完成。

## 2. 适合 Suricata 的检测场景

| 检测方向 | 适合规则引擎的内容 | 说明 |
| --- | --- | --- |
| GOOSE 报文格式畸形/编码异常 | GOOSE PDU 无法解析、BER 编码异常、字段缺失、字段类型异常、长度字段不一致、关键字段缺失。 | Suricata 独立告警；Zeek 行为分析引擎不重复检测同一类协议畸形。 |
| GOOSE 仿真/未投运标志 | 检测 simulation=true、ndsCom=true。 | Suricata 可识别字段出现；历史未见、突然变化、混发等上下文判断由 Zeek 基于流量和历史基线独立完成。GOOSE V1 不采集 test 字段。 |
| MMS 高危操作出现 | 检测 Operate、SetDataValues、SetDataSetValues、Write、FileRead、FileWrite、FileDelete 等操作出现。 | Suricata 可标记高危操作出现；时序、频次、来源和基线偏离由 Zeek 基于流量和历史基线独立判断。 |
| MMS 明确错误响应 | 检测 access-denied、object-non-existent、type-inconsistent、操作失败、连接拒绝、异常释放等响应特征。 | Suricata 可识别单次错误；大量错误、连续尝试和错误模式由 Zeek 基于流量和历史基线独立统计。 |
| MMS/GOOSE 明显长度异常 | 报文过短、过长、声明长度与实际长度不一致。 | Suricata 独立告警；统一告警中心可在研判中关联该规则告警。 |
| 已知攻击或工具特征 | 固定 payload、固定字段组合、已知漏洞利用特征、已知扫描或伪造工具特征。 | Suricata 独立告警；Zeek 行为分析引擎不重复实现签名规则。 |

## 3. 规则告警与行为告警的关系

适合 Suricata 的检测场景分为两类：

- **规则引擎独立告警**：协议畸形、编码异常、长度异常、字段缺失、已知攻击签名、已知工具特征。这类检测由 Suricata 直接产生规则告警，Zeek 行为分析引擎不重复实现。
- **规则引擎标记事件**：MMS 高危操作出现、GOOSE simulation/ndsCom 标志出现、MMS 单次错误响应。这类事件可由 Suricata 快速标记；如果需要判断时序、频次、通信关系或历史基线偏离，Zeek 行为分析引擎基于镜像流量和历史基线独立检测，不依赖 Suricata 告警输入。

Suricata 规则告警与 Zeek 行为告警的关联方式：

- Zeek 行为分析引擎不接收 Suricata 规则告警，也不接收统一规则告警。
- 统一告警中心或事件与告警存储按同一源、同一目标、同一 APPID/GoCBRef 或同一时间窗口进行关联展示。
- 风险等级增强和研判说明在统一告警中心侧完成，不在 Zeek 行为分析引擎内完成。
- 不重复实现 Suricata 已经独立判定的协议畸形、已知攻击签名和固定字段规则。

## 4. 场景细化

### 4.1 GOOSE 报文格式畸形/编码异常

适合 Suricata 检测：

- GOOSE PDU 无法正常解析。
- BER 编码异常。
- 关键字段缺失，例如 APPID、GoCBRef、DataSet、stNum、sqNum、AllData。
- 字段类型异常。
- 报文声明长度与实际长度不一致。
- 报文长度明显不符合协议结构。

不建议仅由 Suricata 判断：

- 同一 GOOSE 流报文长度是否偏离历史基线。
- AllData 元素数量是否相对历史异常。
- 解析失败是否来自历史未见源。

这些需要 Zeek 行为分析引擎结合历史基线和上下文判断。

### 4.2 GOOSE 仿真/未投运标志

适合 Suricata 检测：

- `simulation=true`
- `ndsCom=true`

不建议仅由 Suricata 判断：

- 该标志是否历史未见。
- 该标志是否突然变化。
- 同一 GOOSE 流是否真实报文与测试/仿真报文混发。

这些判断需要维护 GOOSE 流状态和历史分布，应交给 Zeek 行为分析引擎。

### 4.3 MMS 高危操作出现

适合 Suricata 检测：

- `Operate`
- `SetDataValues`
- `SetDataSetValues`
- `Write`
- `FileRead`
- `FileWrite`
- `FileDelete`
- `GetNameList`

Suricata 在这里的作用是快速发现高危操作或敏感操作出现，并生成规则告警或标记事件。

不建议仅由 Suricata 判断：

- `Operate` 前是否存在 `Select`。
- `Select` 后是否超时 `Operate`。
- 是否连续多次 `Operate`。
- 是否短时间多次修改定值。
- 是否存在模型遍历。
- 是否存在批量文件读取。
- 操作是否由历史未见源发起。

这些属于行为时序、频次统计和历史基线判断，应由 Zeek 行为分析引擎完成。

### 4.4 MMS 明确错误响应

适合 Suricata 检测：

- `access-denied`
- `object-non-existent`
- `type-inconsistent`
- 操作失败响应。
- 连接拒绝。
- 协议异常释放。

不建议仅由 Suricata 判断：

- 同一源是否触发大量错误。
- 同一源是否触发多类错误。
- 失败后是否更换对象继续尝试。
- 错误码是否偏离历史分布。

这些需要窗口统计和行为上下文，应由 Zeek 行为分析引擎完成。

### 4.5 已知攻击或工具特征

适合 Suricata 检测：

- 已知 MMS/GOOSE 攻击 payload。
- 固定字段组合。
- 已知畸形报文构造方式。
- 已知扫描工具或伪造工具特征。
- 已知漏洞利用特征。

这类检测可直接作为 Suricata 规则库维护内容，并输出规则告警。

## 5. 不适合仅用 Suricata 的检测场景

以下场景需要历史状态、时间窗口、频次统计或通信关系学习，不应只依赖 Suricata：

- MMS Select/Operate/Cancel 控制时序异常。
- MMS 定值/参数修改频次异常。
- MMS 定值组/定值区切换行为异常。
- MMS 模型遍历异常。
- MMS 批量文件读取或文件操作频次异常。
- GOOSE stNum/sqNum 时序异常。
- GOOSE 重放检测。
- GOOSE 风暴和频率突增检测。
- 同一 APPID/GoCBRef 出现多个源 MAC。
- 历史未见源地址。
- 历史未见源目的组合。
- 任何依赖历史基线的异常判断。

## 6. 推荐分工

| 检测类型 | 推荐处理方式 |
| --- | --- |
| 协议畸形、编码异常、字段缺失 | Suricata 独立告警，Zeek 行为分析引擎不重复检测 |
| 已知攻击签名、固定 payload 特征 | Suricata 独立告警，Zeek 行为分析引擎不重复检测 |
| 高危 MMS 操作或 GOOSE 标志出现 | Suricata 可标记；Zeek 可基于流量和历史基线独立做上下文判定 |
| 响应错误码出现 | Suricata 可标记；Zeek 可基于流量和历史基线独立做错误模式统计 |
| 控制流程、时序关系、频次统计 | Zeek 行为分析引擎 |
| 历史未见源、通信关系异常 | Zeek 行为分析引擎 |
| 基线偏离、长期趋势异常 | Zeek 行为分析引擎 |

## 7. 结论

Suricata 负责“明确可匹配的规则特征”，Zeek 行为分析引擎负责“需要上下文记忆和历史比较的异常行为”。

首期建议将 Suricata 作为第一层规则检测能力，用于捕获协议畸形、已知攻击、高危操作出现和明确错误响应。Zeek 行为分析引擎不重复处理 Suricata 已经能够独立判定的规则场景，只负责基于镜像流量和历史基线检测 MMS/GOOSE 的时序、频次、基线和通信关系异常。Suricata 规则告警与 Zeek 行为告警的上下文关联和风险升级由统一告警中心或事件与告警存储侧完成。
