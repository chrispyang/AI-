# AI 安全应急响应系统 — 项目报告

> 生成日期：2026-04-14  
> 后端：Django 4.x · Python 3.11 (bisai conda env)  
> 前端：Vue3 + Vite + TypeScript  
> 大模型：baronllm @ http://nps.ics2.cn:10034/v1

---

## 一、项目启动命令

### 1. 启动后端服务（必须使用 bisai 环境）

```powershell
# 进入后端目录
cd C:\Users\User\Desktop\Bisai\ai_response_system\System\backend

# 启动 Django（必须 --noreload，否则 langchain 依赖丢失）
C:\Users\User\.conda\envs\bisai\python.exe manage.py runserver 192.168.179.1:8000 --noreload
```

> **重要**：不能用 `conda activate bisai` 再 `python manage.py runserver`，必须使用绝对路径调用 bisai 解释器，否则 StatReloader 子进程会丢失 conda 环境导致 langchain 不可用。

### 2. 启动前端

```powershell
cd C:\Users\User\Desktop\Bisai\ai_response_system\System\frontend
pnpm install   # 首次安装依赖
pnpm dev       # 开发模式
# 或
pnpm build     # 构建生产版本
```

### 3. 查看后台 Django 进程 / 重启

```powershell
# 查找进程
Get-WmiObject Win32_Process -Filter "Name='python.exe'" | Select-Object ProcessId, CommandLine

# 停止旧进程（替换 PID）
Stop-Process -Id <PID> -Force

# 重启（新窗口后台运行）
Set-Location "C:\Users\User\Desktop\Bisai\ai_response_system\System\backend"
Start-Process "C:\Users\User\.conda\envs\bisai\python.exe" `
    -ArgumentList "manage.py","runserver","192.168.179.1:8000","--noreload" `
    -WindowStyle Normal
```

---

## 二、系统逻辑架构

```
┌──────────────────────────────────────────────────────────────────┐
│                         前端 Vue3                                 │
│  Dashboard / 告警列表 / 规则管理 / Pipeline 控制 / 统计大屏       │
└──────────────────────┬───────────────────────────────────────────┘
                       │ HTTP REST (192.168.179.1:8000)
┌──────────────────────▼───────────────────────────────────────────┐
│                    Django 后端 (api/)                             │
│                                                                   │
│  views.py ──► integration_hooks.py                               │
│                      │                                            │
│       ┌──────────────┼──────────────┐                            │
│       ▼              ▼              ▼                             │
│  rule_engine.py   engine.py    LLMBase/service.py                │
│  (适配层)        (推断引擎)    (大模型调用)                       │
│       │              │                                            │
│  adapters.py    rule_loader.py                                    │
│                 data/labels.json                                  │
│                 data/transitions.json                             │
│                 data/scenarios.json                               │
│                 + DetectionRule DB（专家规则）                    │
│                                                                   │
│  collector/kellect_collector.py                                   │
│  （Socket 监听 :9999 ← KellectAgent）                            │
│                                                                   │
│  数据库 SQLite:                                                   │
│    api_logevent / api_alert / api_action                         │
│    api_auditlog / api_detectionrule / api_threatlog               │
└──────────────────────────────────────────────────────────────────┘
                       ▲
                       │ TCP Socket :9999
┌──────────────────────┴───────────────────────────────────────────┐
│              KellectAgent-Windows-2.0                             │
│  ETW 内核事件采集 → JSON 推送至后端                               │
└──────────────────────────────────────────────────────────────────┘
```

### 核心数据流

```
KellectAgent
  └─ TCP :9999 推送原始 JSON 事件
       └─ kellect_collector.py 接收
            └─ LogEvent 保存至 DB
                 └─ analyze_log_event_and_create_alert()
                      ├─ [压缩过滤 Step 1] _is_exit_noise()
                      │    └─ process_exit / process_terminate 等噪声 → 丢弃
                      ├─ [压缩过滤 Step 2] _is_duplicate_in_window()
                      │    └─ 30s 滑动窗口内重复签名 → 跳过（compressed_duplicate）
                      ├─ rule_engine.py → engine.infer_direct_labels()
                      │    ├─ 硬编码规则（process/cmd/registry 检测）
                      │    └─ DetectionRule DB 专家规则（实时查询）
                      ├─ engine.apply_transitions()  标签传播
                      ├─ engine.match_scenario()     场景匹配
                      ├─ Alert 保存至 DB
                      ├─ _save_threat_logs()         危险日志写入 ThreatLog
                      └─ Thread → LLMBase.service    异步 LLM 深度分析
                                   └─ alert.ai_analysis 回写
```

### 压缩过滤机制

| 过滤阶段 | 实现位置 | 说明 |
|----------|----------|------|
| 退出噪声过滤 | `_is_exit_noise()` | `process_exit` / `process_terminate` / `process_stop` 等直接丢弃 |
| 30s 去重滑动窗口 | `_is_duplicate_in_window()` | 相同 (host, event_type, process, file, cmd, ip) 签名在 30s 内出现过则跳过 |
| 窗口大小 | `_COMPRESS_WINDOW = 50` | 每主机最多保留最近 50 条事件用于比对 |

### 规则引擎三层结构

| 层级 | 位置 | 说明 |
|------|------|------|
| Layer 1 | `engine.py` 硬编码 | Python 条件判断，覆盖已知 TTPs |
| Layer 2 | `data/*.json` + lru_cache | labels/transitions/scenarios，支持 `POST /api/rules/reload/` 热更新 |
| Layer 3 | `DetectionRule` DB | 专家自定义规则，每次分析实时查询，无需重启 |

### 威胁标签体系

| 标签组 | 代码 | 含义 |
|--------|------|------|
| 渗透初期 | PT1~PT11 | 网络连接、文件执行、Webshell 上传等 |
| 功能触发 | FT1, FT7 | 数据渗出工具、Webshell 指示器 |
| 文件特征 | FS3 | 凭据文件访问 |
| 攻击阶段 | PS1~PS5 | 持久化、提权、凭据窃取、信息收集、数据外泄 |

### 攻击场景

| 场景码 | 触发标签 | 语义 |
|--------|----------|------|
| `WEBSHELL_UPLOAD_EXEC` | FT7 + PT7/PT8/PT9 | Webshell 上传执行 |
| `WINDOWS_RECONNAISSANCE_PERSIST` | PT10 + PS4 + PS1 | 侦察 + 持久化 |
| `WINDOWS_CMD_RECON_SUSPECT` | PT10 + PS4 | 命令侦察 |
| `CREDENTIAL_THEFT_LATERAL_APT` | PS3 + (PT10\|PS4) + PS5 | APT 凭据窃取横向移动 |
| `LIVING_OFF_LAND_SUSPECT` | PT11 + PT10 + PS* | 离地攻击 |
| `RAT_GETSHELL_SUSPECT` | PT4 + PT10 + PS* | RAT 远程控制 |
| `RANSOMWARE_SUSPECT` | PS5 + PS2 | 勒索软件 |

---

## 三、全量 API 接口文档

**Base URL**：`http://192.168.179.1:8000`  
**认证**：无（AllowAny，内网部署）  
**统一响应格式**：

```json
// 成功
{ "success": true, "data": { ... } }

// 失败
{ "success": false, "error": "错误描述" }
```

---

### 3.1 日志事件

#### `GET /api/events/`

查询日志事件，支持分页和多维过滤。

| 参数 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `page` | int | 1 | 页码 |
| `page_size` | int | 20 | 每页条数 |
| `event_type` | string | - | 过滤事件类型 |
| `hostname` | string | - | 过滤主机名 |
| `start_time` | ISO8601 | - | 起始时间 |
| `end_time` | ISO8601 | - | 结束时间 |
| `search` | string | - | 全文搜索（user/process/file/command） |

响应示例：

```json
{
  "success": true,
  "data": {
    "events": [
      {
        "event_id": "uuid",
        "event_type": "process_execute",
        "hostname": "WIN-TARGET",
        "user": "SYSTEM",
        "process_name": "net.exe",
        "command": "net user hacker Abc123 /add",
        "file_path": "",
        "source_ip": null,
        "extra_data": { "ppname": "cmd.exe", "original_event": "ProcessStart" },
        "event_timestamp": "2026-04-14T05:00:00+00:00",
        "created_at": "2026-04-14T05:00:01+00:00"
      }
    ],
    "total": 25981,
    "page": 1,
    "page_size": 20,
    "total_pages": 1300
  }
}
```

#### `POST /api/events/create/`

手动推送单条事件，推送后立即触发规则引擎分析。

```json
{
  "event_type": "process_execute",
  "hostname": "WIN-TARGET",
  "user": "SYSTEM",
  "process_name": "mimikatz.exe",
  "command": "sekurlsa::logonpasswords",
  "event_timestamp": "2026-04-14T05:00:00Z",
  "extra_data": { "ppname": "cmd.exe", "original_event": "ProcessStart" }
}
```

---

### 3.2 采集器控制

#### `GET /api/collector/status/`

获取 Kellect 采集器当前状态。

```json
{
  "success": true,
  "data": {
    "is_running": true,
    "platform": "windows",
    "port": 9999,
    "events_received": 25981,
    "uptime_seconds": 3600
  }
}
```

#### `POST /api/collector/start/`

启动 Kellect Socket 监听。

```json
{
  "platforms": ["windows"],
  "configs": {
    "windows": { "host": "0.0.0.0", "port": 9999 }
  },
  "duration": 3600
}
```

#### `POST /api/collector/stop/`

停止采集（空 body）。

---

### 3.3 告警管理

#### `GET /api/alerts/`

查询告警列表。

| 参数 | 可选值 |
|------|--------|
| `page` / `page_size` | 分页 |
| `status` | `new` / `in_review` / `confirmed` / `resolved` / `false_positive` |
| `severity` | `critical` / `high` / `medium` / `low` / `info` |
| `threat_type` | 如 `WINDOWS_RECONNAISSANCE_PERSIST` |

响应（单条告警字段说明）：

```json
{
  "alert_id": "uuid",
  "threat_type": "WINDOWS_RECONNAISSANCE_PERSIST",
  "severity": "high",
  "status": "new",
  "confidence": 0.72,
  "description": "检测到Windows侦察和持久化行为...",
  "recommendation": "隔离主机\n检查启动项\n...",
  "matched_labels": ["PT10", "PS4", "PS1"],
  "matched_rules": ["net_user_add", "scheduled_task"],
  "llm_threat_analysis": "（LLM生成的中文分析，约200字）",
  "llm_response_plan": "（LLM生成的应急响应步骤）",
  "llm_used": true,
  "ai_analysis": {
    "threat_assessment": "...",
    "llm_threat_analysis": "...",
    "llm_response_plan": "...",
    "llm_used": true
  },
  "created_at": "2026-04-14T05:00:00+00:00",
  "log_event": {
    "event_id": "uuid",
    "event_type": "process_execute",
    "hostname": "WIN-TARGET",
    "process_name": "net.exe",
    "command": "net user hacker Abc123 /add",
    "ppname": "cmd.exe",
    "original_event": "ProcessStart",
    "event_timestamp": "2026-04-14T05:00:00+00:00"
  }
}
```

#### `PUT /api/alerts/<uuid>/`

更新告警处理状态。

```json
{ "status": "confirmed" }
```

可选状态值：`new` / `in_review` / `confirmed` / `resolved` / `false_positive`

---

### 3.4 全流程 Pipeline

#### `POST /api/pipeline/start/`

一键启动采集 + 规则分析 + LLM 全流程。

```json
{ "port": 9999, "duration": 3600 }
```

#### `GET /api/pipeline/status/`

实时查询 Pipeline 状态。

```json
{
  "success": true,
  "data": {
    "stage": "采集+分析中（3/227 条LLM分析完成）",
    "collector_running": true,
    "total_events": 25981,
    "total_alerts": 227,
    "llm_analyzed": 3,
    "llm_pending": 224
  }
}
```

#### `GET /api/pipeline/results/`

获取告警 + LLM 分析结果，供前端展示。

| 参数 | 默认 | 说明 |
|------|------|------|
| `limit` | 50 | 最多返回条数 |
| `with_llm` | false | `true` 仅返回已有 LLM 分析的告警 |

#### `POST /api/pipeline/reanalyze/`

对未做 LLM 分析的告警批量补充分析（LLM 恢复后可调用）。

```json
{ "limit": 20 }
```

响应：

```json
{
  "success": true,
  "data": { "total_pending": 20, "success": 20, "failed": 0 }
}
```

---

### 3.5 专家自定义规则（立即生效）

> 规则保存到数据库后，**无需重启服务**，对下一条被分析的事件立即生效。  
> 将 `status` 改为 `inactive` 即可快速禁用。

#### `GET /api/rules/custom/`

列出所有专家规则。

| 参数 | 说明 |
|------|------|
| `status` | `active` / `inactive` / `testing`（可选过滤） |

#### `POST /api/rules/custom/`

新增专家规则。

```json
{
  "name": "规则唯一名称（必填）",
  "description": "规则说明（可选）",
  "threat_type": "自定义威胁类型（可选，默认 expert_rule）",
  "severity": "critical | high | medium | low（默认 medium）",
  "conditions": {
    "match": {
      "process_name":          ["进程名，精确匹配，OR关系"],
      "command_contains":      ["命令行子串，OR关系"],
      "event_type":            ["事件类型，精确匹配，OR关系"],
      "file_path_contains":    ["文件路径子串，OR关系"],
      "original_event":        ["kellect原始事件名，OR关系"],
      "ppname":                ["父进程名，精确匹配，OR关系"],
      "registry_key_contains": ["注册表键路径子串，OR关系"]
    },
    "labels": ["PS3", "PT10"]
  }
}
```

**匹配逻辑**：`match` 各字段之间为 **AND**，同一字段内各值为 **OR**  
**labels 有效值**：`PT1`~`PT11`, `FT1`, `FT7`, `FS3`, `PS1`~`PS5`

响应：

```json
{
  "success": true,
  "message": "规则 \"xxx\" 已创建并立即生效",
  "data": {
    "rule_id": "uuid",
    "name": "...",
    "status": "active",
    "conditions": { ... },
    "created_at": "..."
  }
}
```

#### `GET /api/rules/custom/<uuid>/`

查看单条规则详情。

#### `PUT /api/rules/custom/<uuid>/`

更新规则（支持任意字段组合，修改 `conditions` 时版本号自动 +1）。

```json
{
  "status": "inactive",
  "severity": "high",
  "conditions": {
    "match": { "process_name": ["new_proc.exe"] },
    "labels": ["PS3"]
  }
}
```

可更新字段：`name` / `description` / `threat_type` / `severity` / `status` / `conditions`

#### `DELETE /api/rules/custom/<uuid>/`

删除规则（空 body）。

---

### 3.6 LLM 大模型

#### `GET /api/llm/health/`

检测大模型连通性。

```json
{ "healthy": true, "model": "baronllm", "base_url": "http://...", "latency_ms": 548 }
```

#### `GET /api/llm/config/`

查看当前 LLM 配置（脱敏）。

#### `POST /api/llm/explain/`

对指定场景调用 LLM 生成威胁解读。

```json
{
  "scenario": "WINDOWS_RECONNAISSANCE_PERSIST",
  "matched_labels": ["PT10", "PS4", "PS1"],
  "severity": "high",
  "confidence": 0.72,
  "normalized_events": []
}
```

#### `POST /api/llm/response-plan/`

生成应急响应方案（字段同上）。

#### `POST /api/llm/executive-summary/`

生成高管摘要报告。

#### `POST /api/llm/mitre-map/`

生成 ATT&CK 框架映射。

---

### 3.7 规则引擎

#### `GET /api/rules/`

查看内置规则概览（标签数/转换规则数/场景数及详细内容）。

#### `POST /api/rules/reload/`

热重载 JSON 规则文件（`labels.json` / `transitions.json` / `scenarios.json`），无需重启服务。

#### `POST /api/analyze/`

对单条已存储事件触发规则分析。

```json
{ "event_id": "uuid" }
```

#### `POST /api/analyze/batch/`

批量分析多条事件。

```json
{ "event_ids": ["uuid1", "uuid2"] }
```

---

### 3.8 统计 & 审计

#### `GET /api/statistics/`

系统统计信息。

```json
{
  "success": true,
  "data": {
    "event_stats": [{ "event_type": "process_execute", "count": 20000 }],
    "alert_stats": [{ "threat_type": "WINDOWS_RECONNAISSANCE_PERSIST", "severity": "high", "count": 225 }],
    "recent_events": 1200,
    "active_alerts": 227
  }
}
```

#### `GET /api/audit/`

操作审计日志。

| 参数 | 可选值 |
|------|--------|
| `log_type` | `alert_created` / `alert_status_changed` / `action_created` / `action_approved` / `action_executed` / `rule_updated` |
| `operator` | 操作者（IP 字符串或 `system`） |
| `page` / `page_size` | 分页 |

#### `GET /api/actions/`

查询响应行动列表。

| 参数 | 可选值 |
|------|--------|
| `status` | `pending` / `approved` / `executing` / `success` / `failed` / `cancelled` |

#### `POST /api/actions/create/`

创建响应行动。

```json
{
  "alert_id": "uuid",
  "action_type": "isolate_file | kill_process | block_ip | delete_file | increase_monitoring | quarantine | terminate_session | manual_review",
  "target": "/path/to/file 或 进程名 或 IP",
  "requires_approval": true
}
```

---

### 3.9 溯源图 & 威胁日志

#### `GET /api/alerts/<uuid>/graph/`

获取指定告警的事件溯源图，供前端 G6 / Cytoscape 等图库直接渲染。

响应示例：

```json
{
  "success": true,
  "data": {
    "alert_id": "uuid",
    "threat_type": "WINDOWS_CMD_RECON_SUSPECT",
    "severity": "high",
    "graph": {
      "nodes": [
        {
          "id": "scenario-WINDOWS_CMD_RECON_SUSPECT",
          "label": "WINDOWS_CMD_RECON_SUSPECT\n命令侦察",
          "style": { "shape": "diamond", "color": "#FF6B35", "size": 60 },
          "properties": { "type": "scenario", "description": "命令行侦察活动" }
        },
        {
          "id": "label-PT10",
          "label": "PT10\nDiscovery",
          "style": { "shape": "hexagon", "color": "#7B2FBE", "size": 40 },
          "properties": { "type": "label", "tactic": "Discovery" }
        },
        {
          "id": "process-net.exe-1234",
          "label": "net.exe\nPID:1234",
          "style": { "shape": "circle", "color": "#2196F3", "size": 45 },
          "properties": { "type": "process", "pid": 1234, "ppid": 800, "cmd": "net user" }
        }
      ],
      "edges": [
        { "source": "label-PT10", "target": "scenario-WINDOWS_CMD_RECON_SUSPECT", "label": "CONTRIBUTES_TO" },
        { "source": "process-net.exe-1234", "target": "label-PT10", "label": "MATCHES_LABEL" },
        { "source": "process-cmd.exe-800", "target": "process-net.exe-1234", "label": "SPAWNED_BY" }
      ],
      "meta": { "node_count": 5, "edge_count": 4, "has_threat_logs": true }
    },
    "threat_logs": [
      {
        "log_id": "uuid",
        "host": "WIN-TARGET",
        "event_type": "process_execute",
        "process_name": "net.exe",
        "process_pid": 1234,
        "parent_pid": 800,
        "ppname": "cmd.exe",
        "command_line": "net user",
        "contributed_labels": ["PT10", "PS4"],
        "event_timestamp": "2026-04-14T05:00:00+00:00"
      }
    ],
    "threat_logs_count": 1
  }
}
```

**节点类型说明：**

| 节点类型 | 形状 | 颜色 | 说明 |
|----------|------|------|------|
| `scenario` | diamond | #FF6B35（橙） | 攻击场景根节点 |
| `label` | hexagon | #7B2FBE（紫） | ATT&CK 战术标签 |
| `process` | circle | #2196F3（蓝） | 进程节点 |
| `file` | rect | #4CAF50（绿） | 文件节点 |
| `ip` | triangle | #F44336（红） | 网络 IP 节点 |
| `registry` | rect | #FF9800（黄） | 注册表键节点 |
| `user` | circle | #009688（青） | 用户节点 |

**边类型说明：**

| 边标签 | 含义 |
|--------|------|
| `CONTRIBUTES_TO` | label → scenario |
| `MATCHES_LABEL` | process → label |
| `SPAWNED_BY` | 子进程 → 父进程 |
| `TRIGGERS` | process → scenario（直接触发） |
| `READS_FILE` / `WRITES_FILE` / `EXECUTES_FILE` | 进程与文件操作 |
| `CONNECTS_TO` | 进程 → IP |
| `WRITES_REGISTRY` | 进程 → 注册表键 |
| `RUNS_PROCESS` | 用户 → 进程 |

---

#### `GET /api/threat-logs/`

查询危险日志记录（告警触发时自动写入）。

| 参数 | 说明 |
|------|------|
| `alert_id` | 过滤指定告警的危险日志 |
| `host` | 过滤指定主机 |
| `event_type` | 过滤事件类型 |
| `page` / `page_size` | 分页（默认 page_size=50） |

响应示例：

```json
{
  "success": true,
  "data": {
    "logs": [
      {
        "log_id": "uuid",
        "alert_id": "uuid",
        "host": "WIN-TARGET",
        "event_type": "process_execute",
        "process_name": "mimikatz.exe",
        "process_pid": 4096,
        "parent_pid": 1200,
        "ppname": "cmd.exe",
        "command_line": "sekurlsa::logonpasswords",
        "file_path": "",
        "src_ip": null,
        "dst_ip": null,
        "username": "SYSTEM",
        "contributed_labels": ["PS3", "PT10"],
        "event_timestamp": "2026-04-14T05:00:00+00:00",
        "created_at": "2026-04-14T05:00:01+00:00"
      }
    ],
    "total": 1,
    "page": 1,
    "page_size": 50
  }
}
```

---

## 四、数据模型速查

| 模型 | 表名 | 关键字段 |
|------|------|----------|
| `LogEvent` | `api_logevent` | event_id(UUID PK), event_type, hostname, user, process_name, command, file_path, extra_data(JSON), event_timestamp |
| `Alert` | `api_alert` | alert_id(UUID PK), log_event(FK), threat_type, severity, status, confidence, description, recommendation, ai_analysis(JSON), rule_match_details(JSON) |
| `Action` | `api_action` | action_id(UUID PK), alert(FK), action_type, target, status, requires_approval, result |
| `AuditLog` | `api_auditlog` | log_id(UUID PK), log_type, alert(FK), action(FK), operator, before_state(JSON), after_state(JSON), note |
| `DetectionRule` | `api_detectionrule` | rule_id(UUID PK), name(unique), conditions(JSON), threat_type, severity, status, version |
| `ThreatLog` | `api_threatlog` | log_id(UUID PK), alert(FK), log_event(FK nullable), host, event_type, process_name, process_pid, parent_pid, ppname, command_line, file_path, src_ip, dst_ip, username, contributed_labels(JSON), event_timestamp |

### Alert.ai_analysis 完整结构

```json
{
  "threat_assessment": "规则引擎初步分析文字摘要",
  "confidence": 0.72,
  "reasoning": "推理过程说明",
  "suggested_actions": ["建议动作1", "建议动作2"],
  "llm_threat_analysis": "LLM 生成的中文威胁深度分析（约200字）",
  "llm_response_plan": "LLM 生成的应急响应步骤建议",
  "llm_used": true,
  "llm_response_used": true
}
```

### ThreatLog 字段说明

`ThreatLog` 在每次告警触发时由 `_save_threat_logs()` 自动写入，每条触发事件对应一行记录。

| 字段 | 类型 | 说明 |
|------|------|------|
| `log_id` | UUID | 主键 |
| `alert` | FK(Alert) | 所属告警 |
| `log_event` | FK(LogEvent, nullable) | 原始日志事件（可为空） |
| `normalized_data` | JSON | log_event_to_payload 归一化后完整数据 |
| `host` | string | 主机名 |
| `event_type` | string | 事件类型 |
| `process_name` | string | 进程名 |
| `process_pid` | int | 进程 PID |
| `parent_pid` | int | 父进程 PID |
| `ppname` | string | 父进程名（来自 extra_data） |
| `command_line` | string | 命令行 |
| `file_path` | string | 文件路径 |
| `src_ip` / `dst_ip` | string | 源/目的 IP |
| `username` | string | 运行用户 |
| `contributed_labels` | JSON list | 该事件贡献的威胁标签，如 `["PT10", "PS4"]` |
| `event_timestamp` | datetime | 事件发生时间 |

索引：`(alert, event_timestamp)`，`(host, process_name)`

---

### DetectionRule.conditions 结构

```json
{
  "match": {
    "process_name":          ["mimikatz.exe"],
    "command_contains":      ["lsass", "-ma"],
    "event_type":            ["process_create"],
    "file_path_contains":    [".encrypted"],
    "original_event":        ["processstart"],
    "ppname":                ["cmd.exe"],
    "registry_key_contains": ["\\run\\"]
  },
  "labels": ["PS3", "PT10"]
}
```

---

## 五、前端对接建议

### 推荐页面与对应接口

| 页面 | 主要接口 |
|------|----------|
| 监控大屏 | `GET /api/statistics/` + `GET /api/pipeline/status/` |
| 告警列表 | `GET /api/alerts/` + `PUT /api/alerts/<uuid>/` |
| 告警详情 | 告警列表中的 `log_event` + `llm_threat_analysis` + `llm_response_plan` |
| Pipeline 控制 | `POST /api/pipeline/start/` + `GET /api/pipeline/status/` + `POST /api/pipeline/reanalyze/` |
| 规则管理 | `GET/POST /api/rules/custom/` + `GET/PUT/DELETE /api/rules/custom/<uuid>/` |
| 事件溯源 | `GET /api/events/` |
| 告警溯源图 | `GET /api/alerts/<uuid>/graph/`（节点/边直接传给 G6/Cytoscape） |
| 危险日志明细 | `GET /api/threat-logs/?alert_id=<uuid>` |
| 响应行动 | `GET /api/actions/` + `POST /api/actions/create/` |
| 审计日志 | `GET /api/audit/` |

### 轮询建议

- `GET /api/pipeline/status/` 建议每 **3~5 秒**轮询一次，展示实时进度
- `GET /api/alerts/` 建议每 **10 秒**刷新，或按需触发
- LLM 分析为异步写回，告警的 `llm_used: false` 表示分析尚未完成，可稍后重新拉取

### CORS 配置

前端开发时如遇跨域问题，在 `core/settings.py` 中添加：

```python
CORS_ALLOW_ALL_ORIGINS = True
# 或指定来源
# CORS_ALLOWED_ORIGINS = ["http://localhost:5173"]
```

需确保已安装 `django-cors-headers`：

```bash
C:\Users\User\.conda\envs\bisai\python.exe -m pip install django-cors-headers
```

并在 `settings.py` 的 `INSTALLED_APPS` 中添加 `'corsheaders'`，`MIDDLEWARE` 顶部添加 `'corsheaders.middleware.CorsMiddleware'`。
