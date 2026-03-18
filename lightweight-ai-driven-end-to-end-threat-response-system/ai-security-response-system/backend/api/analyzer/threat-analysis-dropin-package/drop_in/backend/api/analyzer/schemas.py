from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class SecurityEvent:
    source: str
    platform: str
    event_type: str
    timestamp: str | None = None
    host: str = "unknown-host"
    process_name: str = ""
    process_pid: int | None = None
    parent_pid: int | None = None
    command_line: str = ""
    file_path: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    username: str = ""
    severity_hint: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DetectionResult:
    detection_id: str
    api_version: str
    analyzed_at: str
    normalized_events: list[dict[str, Any]]
    compression_summary: dict[str, Any]
    matched_labels: list[str]
    matched_rules: list[str]
    scenario: str
    severity: str
    confidence: float
    correlation_summary: dict[str, Any]
    attack_timeline: list[dict[str, Any]]
    graph_payload: dict[str, Any]
    recommended_actions: list[str]
    llm_summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
