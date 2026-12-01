# ILP 离线规则学习技术设计

## 1. 定位

ILP 引擎归属于行为规则离线学习系统，不放在实时检测链路中。

离线学习系统不负责在线实时检测，也不负责自动修改在线规则。它的定位是离线发现候选规则、分析误报模式、提出阈值优化建议，并将候选结果交给人工审核。

候选规则经人工审核后发布到在线规则库，由 Zeek 行为分析引擎加载执行。Zeek 不直接调用 ILP 引擎。

## 2. 推荐引擎

推荐首期采用 Popper，Aleph 作为备选。

## 3. 输入数据

离线学习系统的输入包括：

- 主要输入：历史 Zeek Logs / Event Stream，以及由 Zeek 日志标准化后的历史行为事件。
- 基线输入：历史地址集合、历史通信关系、操作频次分布、GOOSE 发布频率等历史基线数据。
- 辅助上下文：历史行为告警、Suricata 规则告警、告警前后关联事件。
- 关键标签：人工研判结果，例如确认异常、误报、正常运维、需调整阈值、需新增规则。

行为告警本身不是事实标签，不能直接作为正例或负例。只有经过人工研判后的标签，才能作为离线学习的样本标签。这样可以避免把误报继续学习进规则，造成规则自我强化。

## 4. 离线学习流程

1. 从历史 Zeek 日志、标准化行为事件和事件与告警存储中抽取样本。
2. 关联历史行为告警、Suricata 规则告警和告警前后上下文。
3. 读取人工研判标签，构造正例、负例和背景知识。
4. 将样本转换为 ILP facts。
5. 使用 ILP 引擎学习候选规则，或生成阈值优化建议。
6. 对候选规则进行覆盖率、误报率、可解释性和工程可落地性评估。
7. 人工审核候选规则。
8. 审核后的规则发布到在线规则库。
9. Zeek 行为分析引擎加载审核后规则并执行检测。

## 5. 行为规则离线学习系统架构

```mermaid
flowchart TB
    A[历史 Zeek 日志 / 标准化行为事件] --> B[历史事件抽取]
    A1[历史基线<br/>地址集合 / 通信关系 / 频次分布] --> B
    A2[告警上下文<br/>行为告警 / Suricata规则告警] --> B
    A3[人工研判标签<br/>确认异常 / 误报 / 正常运维] --> C

    B --> C[样本标注与筛选]
    C --> C1[正常样本<br/>正例]
    C --> C2[异常样本<br/>负例]
    C --> C3[背景知识<br/>操作类型 / 对象路径 / 通信关系 / 时序关系]

    C1 --> D[样本构造]
    C2 --> D
    C3 --> D

    D --> E[事实转换<br/>event -> fact]
    E --> E1[Prolog Facts<br/>事件事实 / 时序事实 / 关系事实]

    E1 --> F[ILP 学习服务<br/>Popper / Aleph]
    F --> G[候选行为规则]

    G --> H[规则评估]
    H --> H1[覆盖率 / 误报率 / 可解释性]
    H1 --> I[人工审核]

    I -->|通过| J[审核后规则库]
    I -->|退回| C

    J --> K[规则格式转换<br/>Prolog / Horn -> 在线规则 DSL]
    K --> L[在线规则库]
    L --> M[Zeek 行为分析引擎]
```

## 6. Zeek 输出行为事件

Zeek 将 MMS、GOOSE 流量解析为结构化日志，例如：

```json
{
  "ts": "2026-06-29T10:00:00.000Z",
  "protocol": "mms",
  "src_ip": "10.0.0.10",
  "src_mac": "00:11:22:33:44:55",
  "dst_ip": "10.0.0.21",
  "dst_mac": "00:11:22:33:44:66",
  "operation": "Operate",
  "ln": "CSWI",
  "do": "Pos"
}
```

## 7. 标准化事件转换为 ILP 事实

离线学习服务将历史日志和标准化行为事件转换为 ILP 可处理的事实：

```prolog
event(e1).
protocol(e1, mms).
src(e1, scada_1).
dst(e1, ied_7).
op(e1, operate).
ln(e1, cswi).
data_object(e1, pos).
```

时序关系可以表达为：

```prolog
prev(e0, e1).
op(e0, read).
op(e1, operate).
```

GOOSE 事件可以表达为：

```prolog
goose(g1).
src_mac(g1, mac_ied_1).
appid(g1, appid_1001).
stnum(g1, 15).
sqnum(g1, 3).
all_data_hash(g1, h123).
```

## 8. ILP 学习候选规则

ILP 引擎基于正例、负例和背景知识学习候选规则。

背景知识示例：

```prolog
high_risk_op(operate).
requires_select(operate).
same_control_object(e0, e1).
within_seconds(e0, e1, 30).
```

候选规则示例：

```prolog
abnormal(E) :-
    op(E, operate),
    not_has_previous_select(E).
```

## 9. 规则入库与在线执行

学习出的规则只是候选规则，必须经过人工审核。审核通过后转换为 Zeek 行为分析引擎可执行的规则格式，例如：

```yaml
id: mms_operate_without_select
name: MMS Operate Without Select
type: sequence
severity: high
when:
  current:
    protocol: mms
    operation: Operate
  not_previous:
    operation: Select
    within_seconds: 30
```

Zeek 行为分析引擎加载审核后规则执行实时检测。Zeek 不承担 ILP 学习任务，离线学习系统不直接改写在线规则库，候选规则必须经过人工审核和发布流程。
