from __future__ import annotations

from collections import defaultdict

from .schemas import SecurityEvent


def correlate_events(events: list[SecurityEvent], labels: set[str]) -> tuple[dict, list[dict]]:
    processes: set[str] = set()
    files: set[str] = set()
    ips: set[str] = set()
    sources: set[str] = set()
    event_type_counts: dict[str, int] = defaultdict(int)
    timeline: list[dict] = []

    for index, event in enumerate(events, start=1):
        if event.process_name:
            processes.add(event.process_name)
        if event.file_path:
            files.add(event.file_path)
        if event.src_ip:
            ips.add(event.src_ip)
        if event.dst_ip:
            ips.add(event.dst_ip)
        sources.add(event.source)
        event_type_counts[event.event_type] += 1
        timeline.append(
            {
                "step": index,
                "timestamp": event.timestamp,
                "event_type": event.event_type,
                "process_name": event.process_name,
                "file_path": event.file_path,
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
            }
        )

    phase_markers = []
    if "PT1" in labels or "PT3" in labels:
        phase_markers.append("initial_access_or_network_context")
    if "PT4" in labels or "PT9" in labels or "PT10" in labels:
        phase_markers.append("execution")
    if "PS2" in labels:
        phase_markers.append("privilege_escalation")
    if "PS3" in labels:
        phase_markers.append("credential_access")
    if "PS4" in labels:
        phase_markers.append("collection")
    if "PS5" in labels:
        phase_markers.append("exfiltration")

    summary = {
        "event_count": len(events),
        "sources": sorted(sources),
        "processes": sorted(processes),
        "files": sorted(files),
        "ips": sorted(ip for ip in ips if ip),
        "event_type_counts": dict(sorted(event_type_counts.items())),
        "phase_markers": phase_markers,
    }
    return summary, timeline
