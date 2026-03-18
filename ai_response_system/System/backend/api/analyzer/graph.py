from __future__ import annotations

from typing import Any

from .schemas import SecurityEvent


def build_graph_payload(events: list[SecurityEvent], labels: set[str], scenario: str) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    def add_node(node_id: str, node_type: str, properties: dict[str, Any]) -> None:
        if node_id in seen_nodes:
            return
        seen_nodes.add(node_id)
        nodes.append({"id": node_id, "type": node_type, "properties": properties})

    add_node(
        f"scenario:{scenario}",
        "scenario",
        {"scenario": scenario, "matched_labels": sorted(labels)},
    )

    for event in events:
        process_name = event.process_name or "unknown-process"
        process_id = f"process:{event.host}:{process_name}:{event.process_pid or 'na'}"
        add_node(
            process_id,
            "process",
            {
                "host": event.host,
                "platform": event.platform,
                "process_name": process_name,
                "process_pid": event.process_pid,
                "command_line": event.command_line,
            },
        )
        edges.append(
            {
                "source": process_id,
                "target": f"scenario:{scenario}",
                "type": "TRIGGERS",
                "properties": {"event_type": event.event_type},
            }
        )

        if event.file_path:
            file_id = f"file:{event.host}:{event.file_path}"
            add_node(file_id, "file", {"host": event.host, "path": event.file_path})
            relation = "TOUCHES_FILE"
            if "exec" in event.event_type:
                relation = "EXECUTES_FILE"
            elif "read" in event.event_type:
                relation = "READS_FILE"
            elif "write" in event.event_type or "upload" in event.event_type:
                relation = "WRITES_FILE"
            edges.append(
                {
                    "source": process_id,
                    "target": file_id,
                    "type": relation,
                    "properties": {"event_type": event.event_type},
                }
            )

        if event.dst_ip or event.src_ip:
            ip_value = event.dst_ip or event.src_ip
            ip_id = f"ip:{ip_value}"
            add_node(ip_id, "ip", {"address": ip_value})
            edges.append(
                {
                    "source": process_id,
                    "target": ip_id,
                    "type": "CONNECTS_TO",
                    "properties": {"event_type": event.event_type},
                }
            )

    return {"nodes": nodes, "edges": edges}
