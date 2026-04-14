from __future__ import annotations

from typing import Any

from .service import DetectionService


_SERVICE = DetectionService.default()


def get_detection_service() -> DetectionService:
    return _SERVICE


def log_event_to_payload(log_event: Any) -> dict[str, Any]:
    extra_data = getattr(log_event, "extra_data", {}) or {}
    event_type = getattr(log_event, "event_type", "unknown")
    mapped_event_type = _map_log_event_type(event_type, extra_data)

    payload = {
        "source": extra_data.get("source", "kellect"),
        "platform": extra_data.get("platform", _infer_platform(extra_data)),
        "event_type": mapped_event_type,
        "timestamp": _to_iso(getattr(log_event, "event_timestamp", None)),
        "host": getattr(log_event, "hostname", "unknown-host"),
        "process_name": getattr(log_event, "process_name", "") or "",
        "process_pid": getattr(log_event, "process_id", None),
        "parent_pid": extra_data.get("ppid"),
        "command_line": getattr(log_event, "command", "") or extra_data.get("command_line", ""),
        "file_path": getattr(log_event, "file_path", "") or extra_data.get("file_path", ""),
        "src_ip": getattr(log_event, "source_ip", "") or extra_data.get("source_ip", ""),
        "dst_ip": extra_data.get("dest_ip", ""),
        "username": getattr(log_event, "user", "") or "",
        "severity_hint": extra_data.get("severity_hint", ""),
        # expose extra_data at top level so engine.py can access original_event, ppname, registry_key etc.
        "extra_data": extra_data,
        "raw": {
            "event_id": str(getattr(log_event, "event_id", "")),
            "extra_data": extra_data,
        },
    }
    return payload


def analyze_log_event(log_event: Any):
    return _SERVICE.analyze([log_event_to_payload(log_event)])


def analyze_payload(payload: dict[str, Any]):
    return _SERVICE.analyze([payload])


def analyze_payload_batch(payloads: list[dict[str, Any]]):
    return _SERVICE.analyze(payloads)


def rules_overview() -> dict[str, Any]:
    return _SERVICE.rules_overview()


def reload_detection_rules() -> dict[str, Any]:
    return _SERVICE.reload_rules()


def build_graph_for_payloads(payloads: list[dict[str, Any]]) -> dict[str, Any]:
    return _SERVICE.build_graph(payloads)


def generate_explanation_for_result(result: dict[str, Any]) -> dict[str, Any]:
    return _SERVICE.generate_explanation(
        scenario=result.get("scenario", "UNKNOWN"),
        matched_labels=result.get("matched_labels", []),
        normalized_events=result.get("normalized_events", []),
    )


def _infer_platform(extra_data: dict[str, Any]) -> str:
    original_event = str(extra_data.get("original_event", "")).lower()
    if "registry" in original_event or "tcpip" in original_event:
        return "windows"
    return "linux"


def _to_iso(value: Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _map_log_event_type(event_type: str, extra_data: dict[str, Any]) -> str:
    original_event = str(extra_data.get("original_event", "")).lower()

    if event_type in {"network_send", "network_receive", "network_connection"}:
        return "network_connect"
    if event_type in {"command_execution"}:
        return "shell_command"
    if event_type in {"process_execute", "process_create"}:
        return "command_exec"
    if event_type in {"file_write"} and "upload" in str(extra_data.get("file_path", "")).lower():
        return "webshell_file_upload"
    if event_type in {"file_read"} and "shell" in str(extra_data.get("file_path", "")).lower():
        return "webshell_read"
    if original_event == "tcpipsendipv4" or original_event == "tcpiprecvipv4":
        return "network_connect"
    return event_type
