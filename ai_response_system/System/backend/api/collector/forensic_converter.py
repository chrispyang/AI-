"""
多源取证日志转换器
将不同来源的取证数据（Windows事件日志、文件痕迹、注册表、应用日志等）
转换为统一的 LogEvent 格式并触发规则分析。
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone as dt_timezone
from typing import Dict, List, Optional

from django.utils import timezone
from ..models import LogEvent

logger = logging.getLogger(__name__)


# ── Windows Event ID → 事件语义映射 ──────────────────────────────
_EVTID_MAP = {
    # 登录
    "4624": ("login_attempt", "登录成功"),
    "4625": ("login_attempt", "登录失败"),
    "4634": ("login_attempt", "登出"),
    "4648": ("login_attempt", "显式凭据登录"),
    "4672": ("privilege_change", "特殊权限分配"),
    # 进程
    "4688": ("process_execute", "进程创建"),
    "4689": ("process_execute", "进程终止"),
    # 服务
    "4697": ("command_execution", "服务安装"),
    "7045": ("command_execution", "服务安装"),
    "7034": ("other", "服务异常终止"),
    "7035": ("other", "服务控制"),
    "7036": ("other", "服务状态变更"),
    "7040": ("other", "服务启动类型变更"),
    # 计划任务
    "4698": ("command_execution", "计划任务创建"),
    "4699": ("command_execution", "计划任务删除"),
    "4700": ("command_execution", "计划任务启用"),
    "4701": ("command_execution", "计划任务禁用"),
    "4702": ("command_execution", "计划任务更新"),
    # 账户管理
    "4720": ("privilege_change", "用户账户创建"),
    "4722": ("privilege_change", "用户账户启用"),
    "4723": ("privilege_change", "密码修改尝试"),
    "4724": ("privilege_change", "密码重置"),
    "4725": ("privilege_change", "用户账户禁用"),
    "4726": ("privilege_change", "用户账户删除"),
    "4732": ("privilege_change", "用户添加到安全组"),
    "4733": ("privilege_change", "用户从安全组移除"),
    # Kerberos
    "4768": ("login_attempt", "Kerberos TGT请求"),
    "4769": ("login_attempt", "Kerberos服务票据"),
    "4771": ("login_attempt", "Kerberos预认证失败"),
    "4776": ("login_attempt", "NTLM认证"),
    # 网络共享
    "5140": ("network_connection", "网络共享访问"),
    "5145": ("network_connection", "网络共享对象访问"),
}


def convert_single_forensic_event(raw: Dict, hostname: str):
    """仅转换单条取证事件为 LogEvent，不执行保存和分析（供消费者线程调用）。"""
    source = raw.get("_source", "unknown")
    if source == "windows_event_log":
        return _convert_windows_event(raw, hostname)
    elif source == "file_artifact":
        return _convert_file_artifact(raw, hostname)
    elif source == "registry_artifact":
        return _convert_registry_artifact(raw, hostname)
    elif source == "application_log":
        return _convert_application_log(raw, hostname)
    elif source == "network_info":
        return _convert_network_info(raw, hostname)
    elif source == "system_info":
        return _convert_system_info(raw, hostname)
    else:
        return _convert_generic(raw, hostname)


def convert_forensic_events(raw_events: List[Dict], hostname: str) -> List[Dict]:
    """
    将取证采集器上传的数据转换为 LogEvent 并保存+分析。
    返回处理统计。
    """
    from ..integration_hooks import analyze_log_event_and_create_alert

    created = 0
    alerts_created = 0
    errors = 0

    for raw in raw_events:
        try:
            source = raw.get("_source", "unknown")
            log_event = None

            if source == "windows_event_log":
                log_event = _convert_windows_event(raw, hostname)
            elif source == "file_artifact":
                log_event = _convert_file_artifact(raw, hostname)
            elif source == "registry_artifact":
                log_event = _convert_registry_artifact(raw, hostname)
            elif source == "application_log":
                log_event = _convert_application_log(raw, hostname)
            elif source == "network_info":
                log_event = _convert_network_info(raw, hostname)
            elif source == "system_info":
                log_event = _convert_system_info(raw, hostname)
            else:
                log_event = _convert_generic(raw, hostname)

            if log_event:
                log_event.save()
                created += 1

                try:
                    result = analyze_log_event_and_create_alert(
                        log_event, create_actions=False
                    )
                    if result.get("created"):
                        alerts_created += 1
                except Exception as ae:
                    logger.debug(f"取证事件分析跳过: {ae}")

        except Exception as e:
            logger.error(f"转换取证事件失败: {e}")
            errors += 1

    return {"created": created, "alerts_created": alerts_created, "errors": errors}


# ── 各源转换器 ────────────────────────────────────────────────────

def _parse_timestamp(ts_str: str) -> datetime:
    """尝试多种格式解析时间戳"""
    if not ts_str:
        return timezone.now()
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
    ):
        try:
            dt = datetime.strptime(ts_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=dt_timezone.utc)
            return dt
        except ValueError:
            continue
    return timezone.now()


def _convert_windows_event(raw: Dict, hostname: str) -> Optional[LogEvent]:
    """Windows 事件日志 → LogEvent"""
    event_id = raw.get("Event ID", raw.get("Id", "")).strip()
    mapping = _EVTID_MAP.get(event_id, ("other", ""))

    ts = _parse_timestamp(raw.get("Date", raw.get("TimeCreated", "")))
    user_field = raw.get("User", raw.get("Security UserId", "SYSTEM"))
    channel = raw.get("_channel", "")
    description = raw.get("Description", raw.get("Message", ""))

    # 从描述中提取关键信息
    process_name = ""
    command_line = ""
    source_ip = None

    if event_id in ("4688", "4689"):
        # 进程创建/终止 → 提取进程名和命令行
        m = re.search(r'New Process Name:\s*(.+)', description)
        if m:
            process_name = m.group(1).strip()
        m = re.search(r'Process Command Line:\s*(.+)', description)
        if m:
            command_line = m.group(1).strip()

    if event_id in ("4624", "4625"):
        # 登录 → 提取源IP
        m = re.search(r'Source Network Address:\s*([\d.]+)', description)
        if m:
            source_ip = m.group(1)

    if event_id == "4720":
        # 账户创建 → 提取账户名
        m = re.search(r'Account Name:\s*(\S+)', description)
        if m:
            command_line = f"net user {m.group(1)} /add"

    return LogEvent(
        event_type=mapping[0],
        hostname=hostname,
        user=user_field,
        source_ip=source_ip,
        file_path=None,
        command=command_line or None,
        process_name=process_name or None,
        process_id=None,
        extra_data={
            "forensic_source": "windows_event_log",
            "event_id": event_id,
            "channel": channel,
            "description": description[:2000],
            "original_event": f"WinEventLog_{event_id}",
            "semantic": mapping[1],
        },
        event_timestamp=ts,
    )


def _convert_file_artifact(raw: Dict, hostname: str) -> Optional[LogEvent]:
    """文件痕迹 → LogEvent"""
    artifact_type = raw.get("_artifact_type", "unknown")
    file_path = raw.get("file_path", "")
    ts = _parse_timestamp(raw.get("modified_time") or raw.get("created_time", ""))

    # 根据痕迹类型映射事件
    event_type_map = {
        "webshell_suspect": "file_write",
        "ransomware_encrypted": "file_write",
        "rclone_tool": "file_write",
        "scheduled_task": "command_execution",
        "startup_item": "file_write",
    }
    event_type = event_type_map.get(artifact_type, "other")

    # 计划任务特殊处理
    command = None
    if artifact_type == "scheduled_task":
        command = raw.get("Task To Run", raw.get("Actions", ""))
        file_path = raw.get("TaskName", "")

    return LogEvent(
        event_type=event_type,
        hostname=hostname,
        user="forensic_scan",
        source_ip=None,
        file_path=file_path or None,
        command=command,
        process_name=None,
        process_id=None,
        extra_data={
            "forensic_source": "file_artifact",
            "artifact_type": artifact_type,
            "file_name": raw.get("file_name", ""),
            "file_size": raw.get("file_size", 0),
            "content_preview": raw.get("content_preview", "")[:2000],
            "original_event": f"FileArtifact_{artifact_type}",
        },
        event_timestamp=ts,
    )


def _convert_registry_artifact(raw: Dict, hostname: str) -> Optional[LogEvent]:
    """注册表持久化条目 → LogEvent"""
    return LogEvent(
        event_type="privilege_change",
        hostname=hostname,
        user="forensic_scan",
        source_ip=None,
        file_path=None,
        command=raw.get("value_data", ""),
        process_name=None,
        process_id=None,
        extra_data={
            "forensic_source": "registry_artifact",
            "artifact_type": raw.get("_artifact_type", ""),
            "registry_key": raw.get("registry_key", ""),
            "value_name": raw.get("value_name", ""),
            "value_type": raw.get("value_type", ""),
            "value_data": raw.get("value_data", ""),
            "original_event": "RegistryArtifact_persistence",
        },
        event_timestamp=timezone.now(),
    )


def _convert_application_log(raw: Dict, hostname: str) -> Optional[LogEvent]:
    """应用日志行 → LogEvent"""
    raw_line = raw.get("raw_line", "")
    log_file = raw.get("_log_file", "")
    ts = _parse_timestamp(raw.get("file_modified", ""))

    # 尝试从日志行提取时间
    m = re.match(r'(\d{4}[-/]\d{2}[-/]\d{2}\s+\d{2}:\d{2}:\d{2})', raw_line)
    if m:
        ts = _parse_timestamp(m.group(1))

    # 检测SQL注入痕迹
    event_type = "other"
    sql_patterns = [
        r"(?:union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table|"
        r"exec\s*\(|xp_cmdshell|waitfor\s+delay|benchmark\s*\(|"
        r"load_file\s*\(|into\s+outfile|into\s+dumpfile)",
        # 瑞友天翼 SQL注入特征（URL编码 / Rap Server 路径）
        r"(?:%27|%22|%3d|%3c|%3e|'--|\"--|;select|;drop|;insert|;update)",
        r"(?:/casweb/|/rapserver/|RapServer).*(?:'|%27|union|select)",
    ]
    line_lower = raw_line.lower()
    is_sql_injection = any(re.search(p, line_lower) for p in sql_patterns)
    if is_sql_injection:
        event_type = "command_execution"

    # 检测Webshell访问
    webshell_indicators = [".php", ".asp", ".aspx", ".jsp"]
    has_webshell = any(ext in line_lower for ext in webshell_indicators)

    # HTTP方法 + 状态码
    source_ip = None
    m_ip = re.match(r'([\d.]+)', raw_line)
    if m_ip:
        source_ip = m_ip.group(1)

    return LogEvent(
        event_type=event_type,
        hostname=hostname,
        user="application",
        source_ip=source_ip,
        file_path=log_file,
        command=raw_line[:2000] if is_sql_injection else None,
        process_name=None,
        process_id=None,
        extra_data={
            "forensic_source": "application_log",
            "log_file": log_file,
            "raw_line": raw_line[:2000],
            "is_sql_injection": is_sql_injection,
            "has_webshell_access": has_webshell,
            "original_event": "AppLog_sql_injection" if is_sql_injection
                             else "AppLog_webshell" if has_webshell
                             else "AppLog_normal",
        },
        event_timestamp=ts,
    )


def _convert_network_info(raw: Dict, hostname: str) -> Optional[LogEvent]:
    """网络连接信息 → LogEvent"""
    local = raw.get("local_address", "")
    foreign = raw.get("foreign_address", "")
    src_ip = None
    if ":" in foreign:
        ip_part = foreign.rsplit(":", 1)[0]
        if ip_part and ip_part not in ("0.0.0.0", "*", "[::]"):
            src_ip = ip_part

    return LogEvent(
        event_type="network_connection",
        hostname=hostname,
        user="forensic_scan",
        source_ip=src_ip,
        file_path=None,
        command=None,
        process_name=None,
        process_id=int(raw.get("pid", 0)) if raw.get("pid", "").isdigit() else None,
        extra_data={
            "forensic_source": "network_info",
            "protocol": raw.get("protocol", ""),
            "local_address": local,
            "foreign_address": foreign,
            "state": raw.get("state", ""),
            "original_event": "NetworkInfo_connection",
        },
        event_timestamp=timezone.now(),
    )


def _convert_system_info(raw: Dict, hostname: str) -> Optional[LogEvent]:
    """系统信息 → LogEvent"""
    info_type = raw.get("_info_type", "")
    command = raw.get("raw_output", "")[:2000]

    event_type = "other"
    if info_type == "suspicious_user_detail":
        event_type = "privilege_change"

    return LogEvent(
        event_type=event_type,
        hostname=hostname,
        user=raw.get("username", "forensic_scan"),
        source_ip=None,
        file_path=None,
        command=command,
        process_name=None,
        process_id=None,
        extra_data={
            "forensic_source": "system_info",
            "info_type": info_type,
            "original_event": f"SystemInfo_{info_type}",
        },
        event_timestamp=timezone.now(),
    )


def _convert_generic(raw: Dict, hostname: str) -> Optional[LogEvent]:
    """通用转换"""
    return LogEvent(
        event_type="other",
        hostname=hostname,
        user="forensic_scan",
        source_ip=None,
        file_path=None,
        command=None,
        process_name=None,
        process_id=None,
        extra_data={
            "forensic_source": raw.get("_source", "unknown"),
            "raw_data": {k: v for k, v in raw.items() if not k.startswith("_")},
            "original_event": "Generic_forensic",
        },
        event_timestamp=timezone.now(),
    )
