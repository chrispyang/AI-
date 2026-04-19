# AI 安全应急响应系统 — 项目报告

> 最后更新：2026-04-15  
> 后端：Django 4.x · Python 3.12.7 (bisai conda env)  
> 前端：Vue3 + Vite + TypeScript (Pure Admin)  
> 大模型：baronllm @ http://nps.ics2.cn:10034/v1  
> 数据库：SQLite (db.sqlite3)

---

## 〇、当前系统运行成果（2026-04-15）

### 数据采集成果

| 指标 | 数值 |
|------|------|
| 总日志事件 | **52,799 条** |
| 总告警 | **432 条** |
| Kellect ETW 实时事件 | 50,543 |
| Forensic 取证事件 | 2,256 |

### 告警分类

| 威胁类型 | 严重度 | 数量 | 受害主机 |
|---------|--------|------|---------|
| `WINDOWS_CMD_RECON_SUSPECT` | HIGH | 262 | DESKTOP-05 |
| `WEBSHELL_UPLOAD_EXEC` | HIGH | 168 | server-2012 |
| `WINDOWS_RECONNAISSANCE_PERSIST` | HIGH | 2 | — |

### 还原的攻击链

```
阶段一 侦察 (08:18~08:23) DESKTOP-05
  ├── net.exe / net1.exe 用户/共享枚举
  ├── 加载 IPHLPAPI.DLL / netutils.dll / wkscli.dll / samcli.dll
  └── 大量注册表读取 (17,879 条)

阶段二 利用瑞友天翼漏洞 + 植入 WebShell (09:41~09:42) server-2012
  ├── file_write 写入 30+ 恶意 PHP → WebRoot/
  ├── EventID 7045 x42（新服务安装 → 持久化）
  ├── EventID 7040 x27（服务启动类型变更）
  └── EventID 7036 x1,401（服务状态大量变化）

阶段三 取证确认 WebShell 遗留文件 (11:14~11:17) server-2012
  ├── Public/ 下伪装 CSS 样式的 WebShell：servercss.php / loginfocss.php / licensecss.php ...
  ├── ThinkPHP/ 框架文件被篡改：convention.php / debug.php / functions.php / Lang/*.php
  ├── ThinkPHP/Library/Behavior/ 19+ 个 Behavior 类被注入
  └── casweb/Home/ 下 function.php / crypt.php / ntaccount.php 等被植入
```

### 取证事件分布（按 artifact_type / EventID）

| 痕迹类型 | EventID | 数量 | 安全含义 |
|---------|---------|------|---------|
| (none) | 7036 | 1,401 | 服务状态切换 |
| webshell_suspect | — | 324 | WebShell 文件痕迹 |
| (none) | 0 | 57 | 通用事件 |
| (none) | **7045** | **42** | **新服务安装（持久化指标）** |
| (none) | 100/1001 | 72 | 应用日志 |
| (none) | **7040** | **27** | **服务启动类型变更** |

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

---

## 六、后端架构改进记录（2026-04-14 ~ 04-15）

### 6.1 Forensic（取证）采集器

新增 `release/forensic_collector.py`（编译为 `forensic_collector.exe`），用于在目标主机上采集残留攻击痕迹（WebShell 文件、Windows 事件日志、IIS/Apache 日志等），通过 TCP Socket :9999 发送至后端。

**关键特性：**
- 单持久连接 + 2ms 逐条发送（~500 events/sec），避免 TCP buffer overflow
- TCP Keepalive：`SO_KEEPALIVE` + `SIO_KEEPALIVE_VALS(idle=5s, interval=3s)`
- 断点续传：发送失败后指数退避重试，从 breakpoint 继续
- `batch_size` 为 keyword arg，防止与旧 `--pause` 参数位置冲突

### 6.2 统一事件处理管线

`kellect_collector.py` 改为统一管线，Kellect ETW 事件和 Forensic 取证事件走同一条路径：

```
Socket :9999 接收
  → event_queue (maxsize=10000)
    → _event_consumer_thread
      → _process_and_save_event()
        → LogEvent 保存
          → analyze_log_event_and_create_alert()
```

**删除**了旧的 `_process_forensic_event()` 方法。

### 6.3 消费线程修复

```python
# 修复前（Bug：定时器到期后 is_running=False，立即退出，队列中事件被丢弃）
while self.is_running:
    event_data = self.event_queue.get(timeout=1)

# 修复后（排空队列后才退出）
while True:
    try:
        event_data = self.event_queue.get(timeout=1)
    except queue.Empty:
        if not self.is_running:
            break      # 仅在停止 + 队列空 时退出
        continue
```

### 6.4 已修复 Bug 汇总

| Bug | 根因 | 修复 |
|-----|------|------|
| WinError 10053 连接中断 | `time.sleep()` 导致 TCP 空闲超时 RST | 移除 pause，改用 2ms per-event rate limit |
| `max_retries=1.0` 导致只重试1次 | `args.pause` 误传为 `max_retries` 位置参数 | 改为 `batch_size=args.batch` keyword arg |
| 854 事件滞留队列 | 消费线程 `while self.is_running` 定时器到期后立即退出 | 改为 `while True` + 空队列检测后退出 |
| 9999 端口未监听 | 后端重启后未调用 collector/start | 每次重启必须 `POST /api/collector/start/` |

### 6.5 `forensic_converter.py` 新增

- `convert_single_forensic_event(raw, hostname)` — 只转换不保存/不分析，供统一管线使用

---

## 七、前端对接实施计划

> 前端基于 Pure Admin (Vue3 + TS + Vite + Element Plus)  
> 目标：完成全部核心交互页面的功能落地  

### 7.0 前端现状总结

| 模块 | 文件 | 当前状态 |
|------|------|----------|
| API 层 (`src/api/security.ts`) | 类型定义 + 7 个 API 函数 + Mock 降级 | ✅ 已完成 |
| 公共组件 (`MetricCard / SecurityCard / SeverityTag / StatusTag`) | — | ✅ 已有 |
| 路由模块 (`src/router/modules/security.ts`) | 全部路由 **被注释掉** `export default []` | ❌ 需启用 |
| Dashboard 仪表板 | 指标卡 + 饼图 + 告警流表格 + 采集状态面板 | ✅ 基本完成 |
| Alerts 告警页 | 告警表格 + 筛选 + AI 详情面板 | ✅ 基本完成 |
| Rules 规则页 | 仅只读表格展示 | ⚠️ 需大改 |
| Actions / Audit / Largescreen | 各有 index.vue | ❓ 待检查 |
| **Collector 控制** | 不存在 | ❌ 需新建 |
| **日志浏览器** | 不存在 | ❌ 需新建 |
| **LLM 对话窗口** | 不存在 | ❌ 需新建 |

---

### 7.1 一键开启 Collector 日志监听（Linux / Windows 分开）

#### 功能描述

在前端提供 Collector 控制面板，支持分别启停 Windows / Linux 采集器，实时查看采集状态。

#### 页面位置

`src/views/security/collector/index.vue`（新建）

#### UI 设计

```
┌──────────────────────────────────────────────────────────┐
│ 采集器控制中心                                           │
├──────────────────────────────────────────────────────────┤
│                                                          │
│  ┌─────────────────────┐  ┌─────────────────────┐       │
│  │ Windows 采集器       │  │ Linux 采集器         │       │
│  │ 状态: ● 运行中       │  │ 状态: ○ 已停止       │       │
│  │ 端口: 9999           │  │ 端口: 9998           │       │
│  │ 已接收: 50,543 条    │  │ 已接收: 0 条         │       │
│  │ 运行时间: 01:23:45   │  │                      │       │
│  │                      │  │                      │       │
│  │ [停止采集]           │  │ [启动采集]           │       │
│  └─────────────────────┘  └─────────────────────┘       │
│                                                          │
│  采集配置                                                │
│  ├─ 监听地址: [0.0.0.0    ]                             │
│  ├─ 端口:     [9999       ]                             │
│  ├─ 采集时长: [3600       ] 秒 (0=不限)                 │
│  └─ [应用配置]                                           │
│                                                          │
│  实时事件流（最近 20 条）                                │
│  ┌────────┬──────┬─────────┬──────────────────────┐     │
│  │ 时间   │ 主机 │ 类型    │ 摘要                  │     │
│  └────────┴──────┴─────────┴──────────────────────┘     │
└──────────────────────────────────────────────────────────┘
```

#### 对接后端 API

| 操作 | API | 请求体 |
|------|-----|--------|
| 查看状态 | `GET /api/collector/status/` | 轮询 3s |
| 启动 Windows | `POST /api/collector/start/` | `{"platforms":["windows"],"configs":{"windows":{"host":"0.0.0.0","port":9999}},"duration":3600}` |
| 启动 Linux | `POST /api/collector/start/` | `{"platforms":["linux"],"configs":{"linux":{"host":"0.0.0.0","port":9998}}}` |
| 停止 | `POST /api/collector/stop/` | 空 body |

#### 后端改造需求

- `kellect_collector.py` 支持多平台实例：`collectors = {"windows": ..., "linux": ...}`
- `collector/start` 接受 `platforms` 参数分别启停
- `collector/status` 返回各平台独立状态

#### 前端新增文件

| 文件 | 说明 |
|------|------|
| `src/views/security/collector/index.vue` | 采集器控制页 |
| `src/router/modules/collector.ts` | 路由注册 |
| `src/api/security.ts` 追加 | `fetchCollectorStatus()` / `startCollector()` / `stopCollector()` |

---

### 7.2 手工添加专家规则（立即生效）

#### 功能描述

完整的规则 CRUD 管理界面 + 可视化条件编辑器。规则保存后立即生效（后端 `DetectionRule` DB 实时查询），无需重启。

#### 页面位置

`src/views/security/rules/index.vue`（重构现有页面）

#### UI 设计

```
┌──────────────────────────────────────────────────────────────────┐
│ 专家检测规则管理                             [+ 新建规则] [刷新]  │
├──────────────────────────────────────────────────────────────────┤
│ 筛选: [状态▼ active/inactive/testing] [严重度▼] [搜索名称...]    │
│                                                                  │
│ ┌────┬──────────────┬────────┬────────┬──────┬────────┬───────┐ │
│ │ #  │ 规则名称     │ 威胁类型│ 严重度 │ 状态 │ 版本   │ 操作  │ │
│ ├────┼──────────────┼────────┼────────┼──────┼────────┼───────┤ │
│ │ 1  │ mimikatz检测 │ PS3    │ ● crit │ 启用 │ v3     │ ✏️ 🗑 │ │
│ │ 2  │ webshell上传 │ FT7    │ ● high │ 启用 │ v1     │ ✏️ 🗑 │ │
│ └────┴──────────────┴────────┴────────┴──────┴────────┴───────┘ │
└──────────────────────────────────────────────────────────────────┘

── 新建/编辑规则对话框 ──────────────────────────────────

┌───────────────────────────────────────────────────────┐
│ 新建检测规则                                          │
├───────────────────────────────────────────────────────┤
│ 规则名称*:  [                          ]              │
│ 描述:       [                          ]              │
│ 威胁类型:   [expert_rule         ▼]                   │
│ 严重度*:    ○ critical ○ high ● medium ○ low         │
│ 状态:       ● active ○ inactive ○ testing             │
│                                                       │
│ ── 匹配条件 (字段间 AND, 同字段值间 OR) ──            │
│                                                       │
│ 进程名:       [mimikatz.exe] [+]                      │
│ 命令行包含:   [sekurlsa] [lsass] [+]                  │
│ 事件类型:     [process_create ▼] [+]                  │
│ 文件路径包含: [              ] [+]                    │
│ 父进程名:     [cmd.exe] [+]                           │
│ 注册表键包含: [              ] [+]                    │
│ 原始事件:     [ProcessStart ▼] [+]                    │
│                                                       │
│ ── 触发标签 ──                                        │
│ ☑ PS3 ☑ PT10 ☐ PS1 ☐ PS2 ☐ FT7 ☐ PT7 ...         │
│                                                       │
│               [取消]  [保存并立即生效]                 │
└───────────────────────────────────────────────────────┘
```

#### 对接后端 API

| 操作 | API |
|------|-----|
| 列出规则 | `GET /api/rules/custom/?status=active` |
| 新建 | `POST /api/rules/custom/` |
| 编辑 | `PUT /api/rules/custom/<uuid>/` |
| 删除 | `DELETE /api/rules/custom/<uuid>/` |
| 热重载 JSON 规则 | `POST /api/rules/reload/` |
| 查看内置规则 | `GET /api/rules/` |

#### 条件数据结构

```typescript
interface RuleConditions {
  match: {
    process_name?: string[];
    command_contains?: string[];
    event_type?: string[];
    file_path_contains?: string[];
    original_event?: string[];
    ppname?: string[];
    registry_key_contains?: string[];
  };
  labels: string[];  // PT1~PT11, FT1, FT7, FS3, PS1~PS5
}
```

#### 前端改造文件

| 文件 | 说明 |
|------|------|
| `src/views/security/rules/index.vue` | 重构为完整 CRUD |
| `src/views/security/rules/RuleEditDialog.vue` | 新建：条件可视化编辑 + 标签多选 |
| `src/api/security.ts` 追加 | `fetchCustomRules()` / `createRule()` / `updateRule()` / `deleteRule()` / `reloadRules()` |

---

### 7.3 展示数据库中的告警日志（LogEvent 日志浏览器）

#### 功能描述

展示全部 `LogEvent` 事件日志，支持多维过滤、分页、全文搜索、数据来源筛选（Kellect/取证）。

#### 页面位置

`src/views/security/events/index.vue`（新建）

#### UI 设计

```
┌──────────────────────────────────────────────────────────────┐
│ 日志事件浏览器                     总计: 52,799 条  [导出CSV] │
├──────────────────────────────────────────────────────────────┤
│ [事件类型▼] [主机名▼] [起始📅] [结束📅] [搜索... 🔍]        │
│ [数据来源: ○全部 ○Kellect实时 ○取证数据]                    │
│                                                              │
│ ┌──────┬──────────┬───────────┬────────┬──────────┬───────┐ │
│ │ 时间 │ 主机     │ 事件类型   │ 进程   │ 关键信息 │ 详情  │ │
│ ├──────┼──────────┼───────────┼────────┼──────────┼───────┤ │
│ │09:42 │server-12 │file_write │w3wp.exe│hmrao.php │ [→]   │ │
│ │09:41 │server-12 │registry_w │svchost │Run\...   │ [→]   │ │
│ │08:22 │DESKTOP-05│module_load│net.exe │IPHLPAPI  │ [→]   │ │
│ └──────┴──────────┴───────────┴────────┴──────────┴───────┘ │
│                          [< 1 2 3 ... 2640 >]                │
└──────────────────────────────────────────────────────────────┘

── 事件详情抽屉 ─────────────────
│ Event ID: abc-def-...          │
│ 事件类型: file_write           │
│ 主机: server-2012              │
│ 进程: w3wp.exe (PID: 1234)    │
│ 文件路径: WebRoot/hmrao.php    │
│ extra_data:                    │
│   forensic_source: file_artif  │
│   artifact_type: webshell_sus  │
│ 关联告警: WEBSHELL_UPLOAD [→]  │
──────────────────────────────────
```

#### 对接后端 API

| 操作 | API |
|------|-----|
| 查询事件 | `GET /api/events/?page=1&page_size=20&event_type=file_write&hostname=server-2012&search=hmrao` |

#### 前端新增文件

| 文件 | 说明 |
|------|------|
| `src/views/security/events/index.vue` | 日志浏览器主页 |
| `src/views/security/events/EventDetailDrawer.vue` | 事件详情侧边抽屉 |
| `src/router/modules/events.ts` | 路由注册 |

---

### 7.4 展示告警（Alert 管理增强）

#### 现有功能（已完成）

- ✅ 告警表格 + 筛选器（时间/严重度/状态/关键字）
- ✅ AI 分析右侧面板
- ✅ 通过/驳回按钮

#### 需补全的功能

| 功能 | 说明 | 对接 API |
|------|------|----------|
| 溯源图 | 详情面板新增 Tab，G6/vis.js 渲染节点/边 | `GET /api/alerts/<uuid>/graph/` |
| ThreatLog 时间线 | 以时间线展示每条危险日志 | `GET /api/threat-logs/?alert_id=<uuid>` |
| 批量操作 | 多选 + 批量确认/解除 | `PUT /api/alerts/<uuid>/` |
| 来源标注 | 显示 "🟢 Kellect" 或 "🔵 取证"  | 读 `log_event.extra_data.forensic_source` |

#### 前端改造文件

| 文件 | 改动 |
|------|------|
| `src/views/security/alerts/index.vue` | 补全溯源图 Tab + 批量操作 + 来源标注 |
| `src/views/security/alerts/TraceGraph.vue` | **新建**：溯源图组件 |
| `src/views/security/alerts/ThreatTimeline.vue` | **新建**：ThreatLog 时间线 |

---

### 7.5 展示大模型对话窗口

#### 功能描述

独立 LLM 交互界面，支持对任意告警/场景发起威胁分析和自由对话。

#### 页面位置

`src/views/security/llm/index.vue`（新建）

#### UI 设计

```
┌─────────────────────────────────────────────────────────┐
│ AI 安全助手                              [LLM 状态: 🟢]  │
├──────────────────────┬──────────────────────────────────┤
│ 快捷分析入口         │ 对话区域                         │
│                      │                                  │
│ 最近告警:            │ 🤖 请选择告警或输入安全问题。     │
│ ▸ WEBSHELL_UPLOAD..  │                                  │
│ ▸ WINDOWS_CMD_RE..   │ 👤 请分析告警 #abc 的攻击手法    │
│                      │                                  │
│ 快捷指令:            │ 🤖 **威胁评估**                   │
│ [威胁解读]           │ 该事件为 Webshell 植入攻击...     │
│ [应急方案]           │                                  │
│ [高管摘要]           │ **应急措施**                      │
│ [ATT&CK映射]        │ 1. 立即隔离 server-2012          │
│                      │ 2. 删除 WebShell 文件            │
│ LLM: baronllm        │ 3. 检查 EventID 7045            │
│ 延迟: 548ms          │                                  │
│ [检测连通性]         │ ┌──────────────────┐ [发送]      │
│                      │ │输入问题...       │             │
│                      │ └──────────────────┘             │
└──────────────────────┴──────────────────────────────────┘
```

#### 对接后端 API

| 操作 | API |
|------|-----|
| LLM 状态 | `GET /api/llm/health/` |
| 威胁解读 | `POST /api/llm/explain/` |
| 应急方案 | `POST /api/llm/response-plan/` |
| 高管摘要 | `POST /api/llm/executive-summary/` |
| ATT&CK 映射 | `POST /api/llm/mitre-map/` |
| 批量补充分析 | `POST /api/pipeline/reanalyze/` |

#### 交互流程

```
用户点击告警 → 组装 { scenario, matched_labels, severity }
  → POST /api/llm/explain/ → 渲染 Markdown 响应
  → POST /api/llm/response-plan/ → 追加渲染
  → 用户追问 → 再次调用 LLM 接口
```

#### 前端新增文件

| 文件 | 说明 |
|------|------|
| `src/views/security/llm/index.vue` | LLM 对话主页面 |
| `src/views/security/llm/ChatMessage.vue` | 消息气泡（支持 Markdown） |
| `src/views/security/llm/QuickActions.vue` | 快捷指令侧边栏 |
| `src/router/modules/llm.ts` | 路由注册 |
| `src/api/security.ts` 追加 | `checkLLMHealth()` / `llmExplain()` / `llmResponsePlan()` / `llmExecutiveSummary()` / `llmMitreMap()` |

---

### 7.6 展示大模型对威胁的分析与处置意见

#### 功能描述

在告警详情面板中直接嵌入 LLM 分析结果展示，无需跳转到 AI 助手。

#### 数据来源

`Alert.ai_analysis` JSON 字段：

```json
{
  "threat_assessment": "规则引擎初步分析",
  "confidence": 0.72,
  "reasoning": "推理过程",
  "suggested_actions": ["建议动作1", "建议动作2"],
  "llm_threat_analysis": "LLM 中文威胁深度分析（~200字）",
  "llm_response_plan": "LLM 应急响应步骤",
  "llm_used": true
}
```

#### UI 设计（告警详情 AI 分析 Tab）

```
┌─ 规则引擎判定 ──────────────────────────────────────┐
│ 威胁类型: WEBSHELL_UPLOAD_EXEC                      │
│ 置信度: ██████████░░░░ 72%                          │
│ 匹配标签: [FT7] [PT7] [PT8] [PT9]                  │
│ 建议动作: ▸ 隔离文件 ▸ 封禁IP ▸ 检查父进程          │
└─────────────────────────────────────────────────────┘

┌─ LLM 深度分析 (baronllm) ──────────────────────────┐
│ ● LLM 已完成分析                                    │
│                                                     │
│ 📋 威胁评估                                         │
│ 该事件是典型的 Webshell 植入攻击，攻击者利用...      │
│                                                     │
│ 🛡️ 应急响应方案                                     │
│ 1. 立即隔离 server-2012                             │
│ 2. 删除 WebRoot/ 下可疑 .php 文件                   │
│ 3. 检查 EventID 7045 安装的恶意服务                  │
│ 4. 审查 IIS 访问日志追溯攻击入口                     │
│                                                     │
│         [在 AI 助手中继续分析 ↗]                    │
└─────────────────────────────────────────────────────┘

── llm_used: false 时降级展示 ──
│ ⏳ LLM 分析尚未完成  [立即请求分析]                  │
```

#### 对接后端 API

| 场景 | API |
|------|-----|
| 告警列表含 ai_analysis | `GET /api/alerts/` 已包含 |
| 手动触发 LLM 补充 | `POST /api/pipeline/reanalyze/` |
| 单告警请求分析 | `POST /api/llm/explain/` + `POST /api/llm/response-plan/` |

---

### 7.7 路由注册总览

需在 `src/router/modules/security.ts` 取消注释并更新：

```typescript
export default [
  {
    path: "/security",
    component: Layout,
    meta: { title: "安全中心", icon: "Shield" },
    children: [
      { path: "dashboard",  name: "Dashboard",  component: () => import("@/views/security/dashboard/index.vue"),  meta: { title: "监控大屏" } },
      { path: "collector",  name: "Collector",  component: () => import("@/views/security/collector/index.vue"),  meta: { title: "采集器控制" } },
      { path: "events",     name: "Events",     component: () => import("@/views/security/events/index.vue"),     meta: { title: "日志浏览器" } },
      { path: "alerts",     name: "Alerts",     component: () => import("@/views/security/alerts/index.vue"),     meta: { title: "告警管理" } },
      { path: "rules",      name: "Rules",      component: () => import("@/views/security/rules/index.vue"),      meta: { title: "规则管理" } },
      { path: "llm",        name: "LLMAssist",  component: () => import("@/views/security/llm/index.vue"),        meta: { title: "AI 助手" } },
      { path: "actions",    name: "Actions",    component: () => import("@/views/security/actions/index.vue"),    meta: { title: "响应行动" } },
      { path: "audit",      name: "AuditLog",   component: () => import("@/views/security/audit/index.vue"),      meta: { title: "审计日志" } },
    ]
  }
];
```

---

### 7.8 前端新增/改造文件清单

| 文件 | 操作 | 模块 |
|------|------|------|
| `src/router/modules/security.ts` | **启用** (取消注释) | 路由 |
| `src/api/security.ts` | **追加** 10+ API 函数 | API 层 |
| `src/views/security/collector/index.vue` | **新建** | 7.1 采集器 |
| `src/views/security/rules/index.vue` | **重构** | 7.2 规则管理 |
| `src/views/security/rules/RuleEditDialog.vue` | **新建** | 7.2 规则编辑对话框 |
| `src/views/security/events/index.vue` | **新建** | 7.3 日志浏览器 |
| `src/views/security/events/EventDetailDrawer.vue` | **新建** | 7.3 事件详情抽屉 |
| `src/views/security/alerts/index.vue` | **补全** | 7.4 告警增强 |
| `src/views/security/alerts/TraceGraph.vue` | **新建** | 7.4 溯源图 |
| `src/views/security/alerts/ThreatTimeline.vue` | **新建** | 7.4 ThreatLog 时间线 |
| `src/views/security/llm/index.vue` | **新建** | 7.5 LLM 对话 |
| `src/views/security/llm/ChatMessage.vue` | **新建** | 7.5 消息气泡 |
| `src/views/security/llm/QuickActions.vue` | **新建** | 7.5 快捷指令 |

---

### 7.9 后端配套改造需求

| 改动 | 说明 | 优先级 |
|------|------|--------|
| CORS 配置 | `django-cors-headers` + settings，允许前端 dev server 跨域 | **P0** |
| Collector 多平台 | `collector/start` 支持 `platforms` 参数，独立 Windows/Linux 实例 | **P1** |
| Events 来源过滤 | `GET /api/events/` 增加 `source=kellect|forensic` 参数 | **P1** |
| LLM 多轮对话 | 新增 `POST /api/llm/chat/` 支持上下文列表，实现追问 | **P2** |
| WebSocket 推送 | 可选：Django Channels 推送新告警/事件，替代前端轮询 | **P3** |

---

### 7.10 实施优先级

```
Phase 1 — 基础通路（Day 1）
  ├── 启用路由 (security.ts 取消注释)
  ├── CORS 配置 (django-cors-headers)
  ├── 验证所有现有 API 响应格式
  └── Dashboard + Alerts 页面联调

Phase 2 — 核心功能（Day 2~3）
  ├── 7.1 Collector 控制 + 后端多平台改造
  ├── 7.2 Rules CRUD 页面重构
  └── 7.3 Events 日志浏览器

Phase 3 — AI 增强（Day 3~4）
  ├── 7.4 告警详情增强（溯源图 + 时间线）
  ├── 7.6 告警详情嵌入 LLM 分析展示
  └── 7.5 LLM 对话窗口

Phase 4 — 体验优化（Day 5）
  ├── 大屏展示 (largescreen)
  ├── 响应行动页面补全
  └── 审计日志页面补全
```
