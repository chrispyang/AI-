from __future__ import annotations

from typing import Any

from .schemas import SecurityEvent

# 前端渲染颜色配置（与节点类型对应）
_NODE_STYLE: dict[str, dict] = {
    "scenario": {"color": "#ff6b35", "shape": "diamond", "size": 40},
    "label":    {"color": "#9b59b6", "shape": "hexagon",  "size": 24},
    "process":  {"color": "#3498db", "shape": "circle",   "size": 28},
    "file":     {"color": "#27ae60", "shape": "rect",     "size": 22},
    "ip":       {"color": "#e74c3c", "shape": "triangle", "size": 22},
    "registry": {"color": "#f39c12", "shape": "rect",     "size": 20},
    "user":     {"color": "#1abc9c", "shape": "circle",   "size": 20},
}

# ATT&CK 标签 → MITRE Tactic 映射（供前端使用）
_LABEL_TACTIC: dict[str, str] = {
    "PT1": "Command and Control", "PT3": "Initial Access",
    "PT4": "Execution",           "PT7": "Collection",
    "PT8": "Collection",          "PT9": "Execution",
    "PT10": "Execution",          "PT11": "Defense Evasion",
    "PT2": "Credential Access",   "FT1": "Exfiltration",
    "FT7": "Persistence",         "FS3": "Credential Access",
    "PS1": "Persistence",         "PS2": "Privilege Escalation",
    "PS3": "Credential Access",   "PS4": "Discovery",
    "PS5": "Exfiltration",
}


def build_graph_payload(
    events: list[SecurityEvent], labels: set[str], scenario: str
) -> dict[str, Any]:
    """
    构建溯源图数据（节点 + 边），兼容前端图可视化库（如 G6、Cytoscape、vis.js）。

    节点类型：
      - scenario  攻击场景（根节点）
      - label     ATT&CK 标签节点
      - process   进程节点（含父进程）
      - file      文件节点
      - ip        网络 IP 节点
      - registry  注册表键节点
      - user      用户节点
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()
    edge_set: set[tuple] = set()

    def _add_node(node_id: str, node_type: str, properties: dict[str, Any]) -> None:
        if node_id in seen_nodes:
            return
        seen_nodes.add(node_id)
        style = _NODE_STYLE.get(node_type, {"color": "#95a5a6", "shape": "circle", "size": 20})
        nodes.append({
            "id": node_id,
            "type": node_type,
            "label": _make_display_label(node_type, properties),
            "style": style,
            "properties": properties,
        })

    def _add_edge(src: str, tgt: str, etype: str, props: dict | None = None) -> None:
        key = (src, tgt, etype)
        if key in edge_set:
            return
        edge_set.add(key)
        edges.append({
            "source": src,
            "target": tgt,
            "type": etype,
            "label": etype.replace("_", " ").title(),
            "properties": props or {},
        })

    # ── 场景根节点 ─────────────────────────────────────────────────
    scenario_id = f"scenario:{scenario}"
    _add_node(scenario_id, "scenario", {
        "scenario": scenario,
        "matched_labels": sorted(labels),
        "description": _scenario_description(scenario),
    })

    # ── 标签节点（连接到场景）──────────────────────────────────────
    for label in sorted(labels):
        label_id = f"label:{label}"
        _add_node(label_id, "label", {
            "code": label,
            "tactic": _LABEL_TACTIC.get(label, "Unknown"),
        })
        _add_edge(label_id, scenario_id, "CONTRIBUTES_TO")

    # ── 遍历事件，构建进程/文件/IP/注册表/用户节点及边 ──────────────
    for event in events:
        process_name = event.process_name or "unknown"
        pid_str = str(event.process_pid or "na")
        process_id = f"process:{event.host}:{process_name}:{pid_str}"

        raw = event.raw or {}
        extra = raw.get("extra_data", raw) or {}
        ppname = (extra.get("ppname", "") or "").strip()
        parent_pid_str = str(event.parent_pid or "na")
        original_event = (extra.get("original_event", "") or "").lower()
        registry_key = (extra.get("registry_key", "") or "").strip()

        _add_node(process_id, "process", {
            "host": event.host,
            "process_name": process_name,
            "process_pid": event.process_pid,
            "command_line": event.command_line,
            "platform": event.platform,
        })

        # 父进程节点 + SPAWNED_BY 边
        if ppname:
            parent_id = f"process:{event.host}:{ppname}:{parent_pid_str}"
            _add_node(parent_id, "process", {
                "host": event.host,
                "process_name": ppname,
                "process_pid": event.parent_pid,
                "command_line": "",
                "platform": event.platform,
                "is_parent": True,
            })
            _add_edge(process_id, parent_id, "SPAWNED_BY",
                      {"original_event": original_event})

        # 进程 → 场景
        _add_edge(process_id, scenario_id, "TRIGGERS",
                  {"event_type": event.event_type})

        # 进程 → 标签（仅连接直接相关标签）
        for label in sorted(labels):
            label_id = f"label:{label}"
            _add_edge(process_id, label_id, "MATCHES_LABEL",
                      {"event_type": event.event_type})

        # 文件节点
        if event.file_path:
            file_id = f"file:{event.host}:{event.file_path}"
            _add_node(file_id, "file", {
                "host": event.host,
                "path": event.file_path,
            })
            relation = "TOUCHES_FILE"
            et = event.event_type.lower()
            if "exec" in et:
                relation = "EXECUTES_FILE"
            elif "read" in et:
                relation = "READS_FILE"
            elif "write" in et or "upload" in et or "create" in et:
                relation = "WRITES_FILE"
            _add_edge(process_id, file_id, relation,
                      {"event_type": event.event_type})

        # IP 节点
        ip_val = event.dst_ip or event.src_ip
        if ip_val:
            ip_id = f"ip:{ip_val}"
            _add_node(ip_id, "ip", {
                "address": ip_val,
                "direction": "dst" if event.dst_ip else "src",
            })
            _add_edge(process_id, ip_id, "CONNECTS_TO",
                      {"event_type": event.event_type})

        # 注册表节点
        if registry_key:
            reg_id = f"registry:{event.host}:{registry_key[:120]}"
            _add_node(reg_id, "registry", {
                "host": event.host,
                "key": registry_key,
            })
            _add_edge(process_id, reg_id, "WRITES_REGISTRY",
                      {"event_type": event.event_type})

        # 用户节点
        if event.username:
            user_id = f"user:{event.host}:{event.username}"
            _add_node(user_id, "user", {
                "host": event.host,
                "username": event.username,
            })
            _add_edge(user_id, process_id, "RUNS_PROCESS")

    return {
        "nodes": nodes,
        "edges": edges,
        "meta": {
            "scenario": scenario,
            "matched_labels": sorted(labels),
            "node_count": len(nodes),
            "edge_count": len(edges),
        },
    }


def build_graph_from_threat_logs(alert_data: dict, threat_logs: list[dict]) -> dict[str, Any]:
    """
    从数据库 ThreatLog 记录重建溯源图（用于前端 API 响应）。
    threat_logs: ThreatLog 数据列表（已序列化为 dict）
    """
    from .schemas import SecurityEvent

    events: list[SecurityEvent] = []
    for tl in threat_logs:
        nd = tl.get("normalized_data") or {}
        raw = nd.get("raw") or {}
        events.append(SecurityEvent(
            source=nd.get("source", "db"),
            platform=nd.get("platform", "windows"),
            event_type=tl.get("event_type") or nd.get("event_type", "unknown"),
            timestamp=tl.get("event_timestamp"),
            host=tl.get("host") or nd.get("host", "unknown"),
            process_name=tl.get("process_name") or nd.get("process_name", ""),
            process_pid=tl.get("process_pid"),
            parent_pid=tl.get("parent_pid"),
            command_line=tl.get("command_line") or nd.get("command_line", ""),
            file_path=tl.get("file_path") or nd.get("file_path", ""),
            src_ip=tl.get("src_ip") or nd.get("src_ip", ""),
            dst_ip=tl.get("dst_ip") or nd.get("dst_ip", ""),
            username=tl.get("username") or nd.get("username", ""),
            raw={
                "extra_data": {
                    "ppname": tl.get("ppname", ""),
                    "original_event": nd.get("extra_data", {}).get("original_event", ""),
                    "registry_key": nd.get("extra_data", {}).get("registry_key", ""),
                }
            },
        ))

    labels = set(alert_data.get("matched_labels", []))
    scenario = alert_data.get("threat_type", "UNKNOWN")
    return build_graph_payload(events, labels, scenario)


def _make_display_label(node_type: str, properties: dict) -> str:
    if node_type == "scenario":
        return properties.get("scenario", "UNKNOWN").replace("_", " ")
    if node_type == "label":
        code = properties.get("code", "")
        tactic = properties.get("tactic", "")
        return f"{code}\n{tactic}"
    if node_type == "process":
        name = properties.get("process_name", "unknown")
        pid = properties.get("process_pid", "")
        return f"{name}[{pid}]" if pid else name
    if node_type == "file":
        path = properties.get("path", "")
        return path.split("\\")[-1] or path.split("/")[-1] or path
    if node_type == "ip":
        return properties.get("address", "")
    if node_type == "registry":
        key = properties.get("key", "")
        return "..." + key[-40:] if len(key) > 40 else key
    if node_type == "user":
        return properties.get("username", "unknown")
    return node_type


def _scenario_description(scenario: str) -> str:
    descriptions = {
        "WEBSHELL_UPLOAD_EXEC": "Webshell 上传与命令执行",
        "WINDOWS_RECONNAISSANCE_PERSIST": "Windows 系统侦察与持久化",
        "WINDOWS_CMD_RECON_SUSPECT": "Windows 命令侦察（可疑）",
        "CREDENTIAL_THEFT_LATERAL_APT": "APT 凭据窃取与横向移动",
        "LIVING_OFF_LAND_SUSPECT": "离地攻击（LOLBin）",
        "RAT_GETSHELL_SUSPECT": "RAT 远程控制 Shell",
        "RANSOMWARE_SUSPECT": "勒索软件行为",
    }
    return descriptions.get(scenario, scenario.replace("_", " "))
