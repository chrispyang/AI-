from __future__ import annotations

from .schemas import SecurityEvent


def normalize_generic(payload: dict) -> SecurityEvent:
    return SecurityEvent(
        source=payload.get("source", "generic"),
        platform=payload.get("platform", "unknown"),
        event_type=payload.get("event_type", "unknown"),
        timestamp=payload.get("timestamp"),
        host=payload.get("host", "unknown-host"),
        process_name=payload.get("process_name", ""),
        process_pid=payload.get("process_pid"),
        parent_pid=payload.get("parent_pid"),
        command_line=payload.get("command_line", ""),
        file_path=payload.get("file_path", ""),
        src_ip=payload.get("src_ip", ""),
        dst_ip=payload.get("dst_ip", ""),
        username=payload.get("username", ""),
        severity_hint=payload.get("severity_hint", ""),
        raw=payload,
    )


def normalize_auditd(payload: dict) -> SecurityEvent:
    return SecurityEvent(
        source="auditd",
        platform="linux",
        event_type=payload.get("event_type", payload.get("syscall", "unknown")),
        timestamp=payload.get("timestamp"),
        host=payload.get("host", "linux-host"),
        process_name=payload.get("process_name", payload.get("comm", "")),
        process_pid=payload.get("process_pid", payload.get("pid")),
        parent_pid=payload.get("parent_pid", payload.get("ppid")),
        command_line=payload.get("command_line", payload.get("cmdline", "")),
        file_path=payload.get("file_path", payload.get("path", "")),
        src_ip=payload.get("src_ip", payload.get("saddr", "")),
        dst_ip=payload.get("dst_ip", payload.get("daddr", "")),
        username=payload.get("username", payload.get("uid_name", "")),
        severity_hint=payload.get("severity_hint", ""),
        raw=payload,
    )


def normalize_sysmon(payload: dict) -> SecurityEvent:
    return SecurityEvent(
        source="sysmon",
        platform="windows",
        event_type=payload.get("event_type", payload.get("EventType", "unknown")),
        timestamp=payload.get("timestamp", payload.get("UtcTime")),
        host=payload.get("host", payload.get("Computer", "windows-host")),
        process_name=payload.get("process_name", payload.get("Image", "")),
        process_pid=payload.get("process_pid", payload.get("ProcessId")),
        parent_pid=payload.get("parent_pid", payload.get("ParentProcessId")),
        command_line=payload.get("command_line", payload.get("CommandLine", "")),
        file_path=payload.get("file_path", payload.get("TargetFilename", "")),
        src_ip=payload.get("src_ip", payload.get("SourceIp", "")),
        dst_ip=payload.get("dst_ip", payload.get("DestinationIp", "")),
        username=payload.get("username", payload.get("User", "")),
        severity_hint=payload.get("severity_hint", ""),
        raw=payload,
    )


def normalize_payload(payload: dict) -> SecurityEvent:
    source = str(payload.get("source", "")).lower()
    if source == "auditd":
        return normalize_auditd(payload)
    if source == "sysmon":
        return normalize_sysmon(payload)
    return normalize_generic(payload)
