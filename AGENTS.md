<!-- MODUS:BEGIN modus -->
## Modus

由用户调用的 Modus 工作流：`modus-init`, `modus-reinit`, `modus-update-knowledge`, `modus-skill-settings`:

### Modus 项目知识

按任务选择 Skill 时，查看项目 `.modus/skills/<Skill 名>/` 下的调用设置。自调用要求 `SKILL.md` 头部为 `disable-model-invocation: false`，`agents/openai.yaml` 的 `policy` 下为 `allow_implicit_invocation: true`，且当前宿主允许调用。工作流确需使用自调用未开启的 Skill 时，用户本轮已点名或授权即可继续，否则说明用途和范围，询问一次。同意后在本轮使用，拒绝则跳过该 Skill 并继续原任务。任务需要项目业务知识、工程规范或实现依据时，按上述设置选用 using-modus。展开源码调查前查阅相关知识正文，本轮已读且适用的条目可复用。技能或知识不可用时沿当前源码和用户材料继续。与项目无关或仅凭给定材料即可完成的任务跳过 Modus 目录与检索。项目没有知识正文时，代码改动验收后直接交付。已有正文时按本轮实际差异核对知识影响，受影响或影响尚未查清时按调用设置选用 modus-sync-knowledge。面向用户的说明与新创作的知识默认使用简体中文，用户指定其他语言时按其要求。

默认自动能力：`using-modus`, `modus-sync-knowledge`。局部知识维护和项目 Skill 设置按用户意图选择相应工作流：`modus-update-knowledge`, `modus-skill-settings`。显式工作流：`modus-init`, `modus-reinit`, `modus-update-knowledge`, `modus-skill-settings`。其他工作流在用户提出相应需求后，按该需求的范围运行。
需要核对工程验收或拟定提交信息时，读取项目根目录的 `.modus/references/engineering-workflow.md`。用户明确要求更新 Modus 时，读取 `.modus/references/framework-update.md`。

**项目证据与生命周期协调（按需读取）：**
- `using-modus`: 解释项目术语、追踪业务流程、设计或评审改动、排障或撰写材料需要项目事实时，查阅 Modus 知识库。修改实现后判断对已有知识的影响。

**意图路由工作流（明确匹配用户意图或显式调用）：**
- `modus-update-knowledge`: 用户明确请求根据源码或材料局部维护项目知识时使用，定向更新受影响正文；全量复核使用 modus-reinit，代码任务内的知识同步使用 modus-sync-knowledge。
- `modus-skill-settings`: 查看、打开或关闭当前项目的 Modus Skill 自调用。用户询问某个 Skill 会不会自动触发，或提出“关闭知识同步自调用”等设置请求时使用。

**完整知识库工作流（按用户授权的范围执行）：**
- `modus-init`: 用户请求首次建立完整项目知识时，基于当前源码与材料初始化知识树；已有稳定 Domain/Module 身份时转入 modus-reinit 全量复核。
- `modus-reinit`: 用户请求全量复核或重建已有项目知识时使用，保留稳定 Domain/Module 身份及人工材料；局部事实更新使用 modus-update-knowledge。

**知识影响调查与维护（默认可自动调用）：**
- `modus-sync-knowledge`: 代码改动可能影响已有项目知识时，调查受影响场景并做最小语义修订；候选为空不代表无影响。

当前项目允许自调用的 Skill：`using-modus`, `modus-update-knowledge`, `modus-sync-knowledge`, `modus-skill-settings`。
<!-- MODUS:END modus -->
