# 威胁分析模块 + 内置规则模块

提供：
- 可直接拷贝的analyzer
- 内置规则数据
- `LogEvent -> Alert -> Action -> AuditLog` 的集成辅助代码
- 接入清单

## 目录结构

- `drop_in/backend/api/analyzer/`
  要复制到 `backend/api/analyzer/` 的核心威胁分析代码
- `drop_in/backend/api/analyzer/data/`
  内置标签、规则迁移、场景规则
- `drop_in/backend/api/integration_hooks.py`
  给 `views.py` 和告警生成流程使用的集成钩子
- `drop_in/backend/api/tests_rule_engine.py`
  面向目标仓库的建议测试文件
- `INTEGRATION_CHECKLIST.md`
  需要修改哪些文件、怎么接入

## 推荐接入流程：

1. 把 `drop_in/backend/api/analyzer/*` 复制到 `backend/api/analyzer/`
2. 把 `drop_in/backend/api/integration_hooks.py` 复制到 `backend/api/`
3. 把 `drop_in/backend/api/tests_rule_engine.py` 复制到 `backend/api/`
4. 按照 `INTEGRATION_CHECKLIST.md` 修改目标仓库

## 文件作用说明

### 根目录文件

- `README.md`
  总说明文档，介绍目录结构、文件职责、接入方式和与 APTSHIELD 的关系。
- `INTEGRATION_CHECKLIST.md`
  集成清单，说明哪些文件要复制、哪些仓库文件要修改、怎么验证。

### `drop_in/backend/api/` 下的文件

- `integration_hooks.py`
  提供与目标仓库模型的集成辅助方法，包括：
  在 `LogEvent` 保存后调用规则引擎，
  自动创建 `Alert`、`Action`、`AuditLog`，
  以及批量事件分析和内置规则概览辅助函数。
- `tests_rule_engine.py`
  给目标仓库补测试时直接使用的样例测试。

### `drop_in/backend/api/analyzer/` 下的文件

- `analyzer/__init__.py`
  分析器包标记文件，用于让 `analyzer/` 作为 Python 模块被导入。
- `analyzer/rule_engine.py`
  规则引擎总入口。负责把 `LogEvent` 转成分析输入，并提供单条分析、批量分析、
  规则重载、规则概览、图谱构建、解释生成等对外能力。
- `analyzer/service.py`
  分析编排层。把归一化、规则匹配、关联分析、图谱输出、解释生成串起来。
- `analyzer/schemas.py`
  标准化事件和分析结果的数据结构定义。
- `analyzer/adapters.py`
  事件归一化，支持 generic、auditd 风格、sysmon 风格输入。
- `analyzer/engine.py`
  内置标签推理、迁移规则、场景匹配、置信度和严重等级评分。
- `analyzer/rule_loader.py`
  从 JSON 文件读取规则数据，并支持热重载。
- `analyzer/compressor.py`
  APTSHIELD 风格的轻量压缩层。对文件读写、进程、网络事件做分类统计，
  并对连续重复事件做删减，输出压缩摘要。
- `analyzer/correlation.py`
  用于批量事件的摘要和攻击时间线生成。
- `analyzer/graph.py`
  生成适合前端或图数据库使用的图谱结构。
- `analyzer/recommender.py`
  根据场景输出建议动作。
- `analyzer/explainer.py`
  当前为确定性解释层，后续可替换成真实大模型。
- `analyzer/ai_agent.py`
  把分析结果转换成 `Alert.ai_analysis` 所需的数据结构。

### `drop_in/backend/api/analyzer/data/` 下的文件

- `analyzer/data/labels.json`
  内置标签定义文件，描述每个标签的编号、类别、置信度分值和语义说明。
- `analyzer/data/transitions.json`
  标签迁移规则文件，描述某些事件类型下标签如何从一个状态传播到另一个状态。
- `analyzer/data/scenarios.json`
  场景匹配规则文件，定义哪些标签组合会被识别为具体攻击场景。

## 关键文件定位

- 数据压缩模块：
  `drop_in/backend/api/analyzer/compressor.py`

- APT 检测模块：
  如果按“整个检测子模块”看，是 `drop_in/backend/api/analyzer/` 整个目录。
  如果只看“最核心的判定文件”，是 `drop_in/backend/api/analyzer/engine.py`。
  如果只看“对外统一调用入口”，是 `drop_in/backend/api/analyzer/rule_engine.py`。

## 必须修改的文件

必须修改：
- `backend/api/views.py`
- `backend/api/urls.py`

建议修改：
- `backend/api/tests.py`
- `backend/api/models.py`

第一版接入不强制要求数据库迁移，因为目标仓库现有的 `Alert`、`Action`、`AuditLog` 模型已经足够承接本模块的输出。

## 接入后的目标效果

项目负责人完成仓库侧接入后，目标仓库应该具备这条链路：

`collector -> LogEvent -> compression -> rule_engine -> Alert -> ai_analysis -> suggested Action`

## 与 APTSHIELD 的对齐点

- 标签与场景规则驱动的威胁分析
- 批量事件关联与攻击链摘要
- APTSHIELD 风格的轻量数据压缩统计

当前压缩层会输出与 APTSHIELD 原始代码同类的统计口径：
- `file_read_num`
- `file_write_num`
- `process_num`
- `network_num`
- `delete_read_num`
- `delete_write_num`
- `delete_process_num`
- `delete_network_num`
- `compression_ratio`

