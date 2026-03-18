# 集成清单


## 1. 复制文件

将以下文件复制到目标仓库：

- `drop_in/backend/api/analyzer/__init__.py` -> `backend/api/analyzer/__init__.py`
- `drop_in/backend/api/analyzer/schemas.py` -> `backend/api/analyzer/schemas.py`
- `drop_in/backend/api/analyzer/adapters.py` -> `backend/api/analyzer/adapters.py`
- `drop_in/backend/api/analyzer/rule_loader.py` -> `backend/api/analyzer/rule_loader.py`
- `drop_in/backend/api/analyzer/compressor.py` -> `backend/api/analyzer/compressor.py`
- `drop_in/backend/api/analyzer/engine.py` -> `backend/api/analyzer/engine.py`
- `drop_in/backend/api/analyzer/correlation.py` -> `backend/api/analyzer/correlation.py`
- `drop_in/backend/api/analyzer/graph.py` -> `backend/api/analyzer/graph.py`
- `drop_in/backend/api/analyzer/recommender.py` -> `backend/api/analyzer/recommender.py`
- `drop_in/backend/api/analyzer/explainer.py` -> `backend/api/analyzer/explainer.py`
- `drop_in/backend/api/analyzer/service.py` -> `backend/api/analyzer/service.py`
- `drop_in/backend/api/analyzer/rule_engine.py` -> `backend/api/analyzer/rule_engine.py`
- `drop_in/backend/api/analyzer/ai_agent.py` -> `backend/api/analyzer/ai_agent.py`
- `drop_in/backend/api/analyzer/data/*.json` -> `backend/api/analyzer/data/*.json`
- `drop_in/backend/api/integration_hooks.py` -> `backend/api/integration_hooks.py`
- `drop_in/backend/api/tests_rule_engine.py` -> `backend/api/tests_rule_engine.py`

## 2. 修改 `backend/api/views.py`

在 `create_event` 里：
- 先保存 `LogEvent`
- 保存后立刻调用 `analyze_log_event_and_create_alert(event)`
- 返回值中把分析摘要一起返回给前端或调用方

建议增加的导入：

```python
from .integration_hooks import analyze_log_event_and_create_alert
```

建议在 `event.save()` 之后增加：

```python
analysis = analyze_log_event_and_create_alert(event)
```

## 3. 修改 `backend/api/urls.py`

建议新增这些接口：
- `POST /api/analyze/`
- `POST /api/analyze/batch/`
- `GET /api/rules/`
- `POST /api/rules/reload/`
- `POST /api/explanations/generate/`

可以选择两种方式：
- 在 `views.py` 中直接代理到规则引擎
- 新增对应的 view 函数，再调用 `backend/api/analyzer/rule_engine.py`

## 4. 可选的模型层调整

当前模型已经能接入本模块，不做迁移也能先跑起来。后续可以按需要优化：
- 给 `Alert.created_at` 和 `Action.created_at` 增加索引
- 给 `Alert` 增加专门的 `scenario` 字段
- 如果要长期保存图谱结果，可增加独立 `graph_payload` 字段
- 如果前端要展示轻量化效果，可增加独立 `compression_summary` 字段

这些都不是第一版接入的硬要求。当前结构已经可以把结果存进：
- `Alert.ai_analysis`
- `Alert.rule_match_details`

建议把 `compression_summary` 一并写入 `Alert.rule_match_details`，这样可以直接展示压缩率。

## 5. 合入后测试

至少执行：

```bash
python manage.py test api.tests_rule_engine
```

然后确认以下事项：
- 创建可疑 `LogEvent` 后会生成 `Alert`
- 高风险场景会生成建议 `Action`
- `AuditLog` 会记录分析和动作生成过程
- 规则文件能够热重载
