"""
告警数据 → LLM 对比分析脚本
- 从 SQLite 读取当前告警
- 构建结构化 Prompt（含旧版本基准数据）
- 调用 LM Studio LLM 进行对比分析
- 输出更新后的对比表格，可直接写入 COMPARISON_TABLES.md
"""

import json
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from collections import Counter

# ── 路径 ──────────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = SCRIPT_DIR.parent / "backend"
DB_PATH = BACKEND_DIR / "db.sqlite3"
DOCS_DIR = SCRIPT_DIR.parent / "docs"
OUTPUT_MD = DOCS_DIR / "COMPARISON_TABLES.md"

# ── LLM 配置 ──────────────────────────────────────────────────────────────
LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "http://nps.ics2.cn:10034/v1")
LLM_API_KEY  = os.environ.get("LLM_API_KEY",  "sk-lm-MUVfP7qV:ZLrmogT9jjCKxkUTs62n")
LLM_MODEL    = os.environ.get("LLM_MODEL_NAME", "")
LLM_TIMEOUT  = int(os.environ.get("LLM_TIMEOUT", "180"))


# ═══════════════════════════════════════════════════════════════════════════
# 1. 从 SQLite 提取告警统计
# ═══════════════════════════════════════════════════════════════════════════

def fetch_alert_stats(db_path: Path) -> dict:
    """读取 SQLite 并计算当前告警统计。"""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # 总告警数
    cur.execute("SELECT COUNT(*) as cnt FROM api_alert")
    total_alerts = cur.fetchone()["cnt"]

    # 按 threat_type 分组
    cur.execute("""
        SELECT threat_type, severity, COUNT(*) as cnt
        FROM api_alert
        GROUP BY threat_type, severity
        ORDER BY cnt DESC
    """)
    threat_breakdown = [dict(r) for r in cur.fetchall()]

    # 按 trigger 日志事件的 process_name 统计
    cur.execute("""
        SELECT le.process_name, COUNT(*) as cnt
        FROM api_alert a
        JOIN api_logevent le ON a.log_event_id = le.event_id
        GROUP BY le.process_name
        ORDER BY cnt DESC
        LIMIT 20
    """)
    proc_breakdown = [dict(r) for r in cur.fetchall()]

    # 所有命中告警的匹配标签（从 rule_match_details JSON）
    cur.execute("SELECT rule_match_details FROM api_alert LIMIT 500")
    label_counter: Counter = Counter()
    for row in cur.fetchall():
        try:
            details = json.loads(row["rule_match_details"] or "{}")
            for lbl in details.get("matched_labels", []):
                label_counter[lbl] += 1
        except Exception:
            pass

    # 总事件数 & 事件类型分布
    cur.execute("SELECT COUNT(*) as cnt FROM api_logevent")
    total_events = cur.fetchone()["cnt"]

    cur.execute("""
        SELECT event_type, COUNT(*) as cnt
        FROM api_logevent
        GROUP BY event_type
        ORDER BY cnt DESC
        LIMIT 15
    """)
    event_type_dist = [dict(r) for r in cur.fetchall()]

    # 进程有命令行的统计（反映采集质量）
    cur.execute("""
        SELECT process_name, COUNT(*) as cnt
        FROM api_logevent
        WHERE command IS NOT NULL AND command != ''
        GROUP BY process_name
        ORDER BY cnt DESC
        LIMIT 15
    """)
    procs_with_cmd = [dict(r) for r in cur.fetchall()]

    # 采集时间范围
    cur.execute("SELECT MIN(event_timestamp), MAX(event_timestamp) FROM api_logevent")
    row = cur.fetchone()
    time_range = (row[0] or "unknown", row[1] or "unknown")

    conn.close()

    return {
        "total_alerts": total_alerts,
        "total_events": total_events,
        "threat_breakdown": threat_breakdown,
        "proc_breakdown": proc_breakdown,
        "label_counter": dict(label_counter.most_common(15)),
        "event_type_dist": event_type_dist,
        "procs_with_cmd": procs_with_cmd,
        "time_range": time_range,
    }


# ═══════════════════════════════════════════════════════════════════════════
# 2. 构建对比 Prompt
# ═══════════════════════════════════════════════════════════════════════════

SYSTEM_PROMPT = """你是一位资深网络安全分析师，负责评估 AI 威胁检测系统在 APT/勒索软件攻击模拟场景中的检测效果。
请用中文回复，结构清晰，使用 Markdown 表格格式。"""

def build_comparison_prompt(stats: dict) -> str:
    threat_lines = "\n".join(
        f"  - {r['threat_type']} (severity={r['severity']}): {r['cnt']} 条"
        for r in stats["threat_breakdown"]
    )
    proc_lines = "\n".join(
        f"  - {r['process_name']}: {r['cnt']} 条告警"
        for r in stats["proc_breakdown"][:10]
    )
    label_lines = "\n".join(
        f"  - {lbl}: {cnt}" for lbl, cnt in stats["label_counter"].items()
    )
    event_lines = "\n".join(
        f"  - {r['event_type']}: {r['cnt']}" for r in stats["event_type_dist"]
    )
    cmd_lines = "\n".join(
        f"  - {r['process_name']}: {r['cnt']} 条 (有命令行)"
        for r in stats["procs_with_cmd"]
    )

    return f"""
## 背景

本次测试是针对 Solar_target Windows Server 2012 R2 靶机的攻击模拟。
攻击脚本共 8 个阶段：

1. WebShell 上传（shell.php/aspx/jsp → C:\\inetpub\\wwwroot）
2. 后门账户（net user backdoor P@ssw0rd123 /add + net localgroup administrators backdoor /add）
3. 系统侦察（ipconfig /all, systeminfo, tasklist, netstat -ano, whoami, hostname, dir）
4. 注册表持久化（reg add HKCU\\...\\Run /v SystemUpdate + RunOnce + Winlogon）
5. 计划任务（schtasks /create /tn SystemSync + /run + /query）
6. 数据外泄工具（C:\\Temp\\rclone\\rclone.exe + rclone.conf）
7. 勒索文件加密（C:\\Users\\Public\\Documents\\*.f910ba）
8. IIS/w3wp 检查

---

## 旧版本基准（修复前，已废弃）

- 总事件数: 25981
- 总告警数: **2**（仅 net user /add 和 net localgroup /add）
- 告警场景: WINDOWS_RECONNAISSANCE_PERSIST × 2
- 检测覆盖: 约 2/8 攻击阶段（后门账户可检测，其余全部漏报）
- 根本问题:
  * ProcessStart 映射为 `other` 类型，ProcessStart 事件的 suspicious_cmds 检测完全失效
  * rule_engine.py 中 extra_data 嵌套错误，engine.py 读取不到 original_event/ppname
  * transitions.json 不包含 `process_create` 事件类型

---

## 新版本当前数据（修复后）

**采集时间范围**: {stats["time_range"][0]} ~ {stats["time_range"][1]}
**总采集事件数**: {stats["total_events"]}
**生成告警总数**: {stats["total_alerts"]}

### 告警按场景分布：
{threat_lines}

### 告警按触发进程分布（Top 10）：
{proc_lines}

### 命中的标签分布：
{label_lines}

### 事件类型分布（Top 15）：
{event_lines}

### 有命令行数据的进程（采集质量）：
{cmd_lines}

---

## 你的任务

请对比旧版本基准和新版本数据，完成以下分析，每个分析点都需要给出量化数据：

### 1. 告警数量对比表格
展示旧版本 vs 新版本的告警数量变化（总数、按场景、检测率）

### 2. 攻击阶段覆盖率对比
针对 8 个攻击阶段，分别评估：
- 旧版本是否检测到（Yes/No/Partial）
- 新版本是否检测到（Yes/No/Partial）
- 改进幅度
- 未检测到的阶段，分析根本原因（数据采集缺失 vs 规则缺失）

### 3. 规则检测标签准确率对比
对比各标签（PT10/PS4/PS1/PS5/FT7 等）的检测状态变化

### 4. 当前系统残留问题清单
列出修复后仍未解决的检测盲区，按优先级排序，给出具体修复建议

### 5. MITRE ATT&CK 映射
将当前检测到的行为映射到 MITRE ATT&CK 框架（含技术编号和名称）

### 6. 修复效果总体评分
从 0-10 分评估修复前后的系统成熟度提升，并给出下一阶段优化路线图

请以 Markdown 格式输出，便于直接写入文档。
"""


# ═══════════════════════════════════════════════════════════════════════════
# 3. 调用 LLM
# ═══════════════════════════════════════════════════════════════════════════

def call_llm(prompt: str) -> str:
    """调用 LM Studio LLM，返回分析文本。"""
    try:
        from langchain_openai import ChatOpenAI
        from langchain_core.messages import HumanMessage, SystemMessage

        kwargs = {
            "base_url": LLM_BASE_URL,
            "api_key": LLM_API_KEY,
            "max_tokens": 4096,
            "temperature": 0.3,
            "timeout": LLM_TIMEOUT,
        }
        if LLM_MODEL:
            kwargs["model"] = LLM_MODEL

        llm = ChatOpenAI(**kwargs)
        messages = [
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=prompt),
        ]
        print("正在调用 LLM（可能需要 30-120 秒）...", flush=True)
        response = llm.invoke(messages)
        return response.content

    except Exception as exc:
        print(f"[ERROR] LLM 调用失败: {exc}", file=sys.stderr)
        return f"LLM 调用失败：{exc}"


# ═══════════════════════════════════════════════════════════════════════════
# 4. 更新 COMPARISON_TABLES.md
# ═══════════════════════════════════════════════════════════════════════════

SECTION_HEADER = "## 🔄 新版本对比分析（LLM 自动生成）"

def update_comparison_md(llm_output: str, stats: dict):
    """将 LLM 分析结果追加（或替换）到 COMPARISON_TABLES.md 的新版对比节。"""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    new_section = f"""
---

{SECTION_HEADER}

> 生成时间: {now} | 旧版告警: 2 → 新版告警: {stats['total_alerts']} | 总事件: {stats['total_events']}

{llm_output}
"""

    if OUTPUT_MD.exists():
        original = OUTPUT_MD.read_text(encoding="utf-8")
        # 替换已有的分析节
        if SECTION_HEADER in original:
            marker_pos = original.index(SECTION_HEADER)
            # 向前找到分隔线
            prev_sep = original.rfind("\n---\n", 0, marker_pos)
            if prev_sep != -1:
                original = original[:prev_sep] + new_section
            else:
                original = original[:marker_pos] + new_section
        else:
            original = original.rstrip() + "\n" + new_section
        OUTPUT_MD.write_text(original, encoding="utf-8")
    else:
        OUTPUT_MD.write_text(new_section, encoding="utf-8")

    print(f"\n已更新: {OUTPUT_MD}")


# ═══════════════════════════════════════════════════════════════════════════
# 主流程
# ═══════════════════════════════════════════════════════════════════════════

def main():
    print("=" * 60)
    print("  Solar靶机告警数据 → LLM 对比分析")
    print("=" * 60)

    # Step 1: 提取统计
    print(f"\n[1/3] 读取数据库: {DB_PATH}")
    if not DB_PATH.exists():
        print(f"[ERROR] 数据库文件不存在: {DB_PATH}")
        sys.exit(1)
    stats = fetch_alert_stats(DB_PATH)
    print(f"  总事件: {stats['total_events']}  总告警: {stats['total_alerts']}")
    print(f"  告警场景: {[r['threat_type'] for r in stats['threat_breakdown']]}")

    # Step 2: 构建 Prompt
    print("\n[2/3] 构建对比 Prompt...")
    prompt = build_comparison_prompt(stats)

    # Step 3: 调用 LLM
    print(f"\n[3/3] 调用 LLM ({LLM_BASE_URL})...")
    llm_output = call_llm(prompt)

    # 打印结果
    print("\n" + "=" * 60)
    print("  LLM 分析结果")
    print("=" * 60)
    print(llm_output)

    # Step 4: 写入 Markdown
    update_comparison_md(llm_output, stats)

    print("\n完成！")


if __name__ == "__main__":
    main()
