from __future__ import annotations

import logging
import threading
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .analyzer.ai_agent import build_ai_analysis
from .analyzer.compressor import compress_events, EXIT_NOISE_EVENTS
from .analyzer.rule_engine import (
    analyze_log_event, analyze_payload_batch, rules_overview, log_event_to_payload,
)
from .analyzer.schemas import SecurityEvent
from .models import Action, Alert, AuditLog, DetectionRule

logger = logging.getLogger(__name__)

RULE_NAME = "builtin-threat-analysis-v1"

# 滑动窗口：同主机最近 N 条事件用于压缩去重
_COMPRESS_WINDOW = 50
# 去重窗口时间范围（秒）：同一主机同一事件特征在此时间内只分析一次
_DEDUP_WINDOW_SEC = 30


def _is_exit_noise(log_event) -> bool:
    """判断事件是否属于无用退出噪声"""
    mapped = (log_event.extra_data or {}).get("original_event", "").lower()
    return (
        log_event.event_type.lower() in EXIT_NOISE_EVENTS
        or mapped in EXIT_NOISE_EVENTS
    )


def _build_event_signature(payload: dict) -> tuple:
    """构造用于去重判断的事件特征元组"""
    return (
        payload.get("host", ""),
        payload.get("event_type", ""),
        payload.get("process_name", ""),
        (payload.get("file_path") or "").lower(),
        (payload.get("command_line") or "").lower(),
        payload.get("dst_ip") or payload.get("src_ip") or "",
    )


def _is_duplicate_in_window(log_event, current_payload: dict) -> bool:
    """
    检查近 _DEDUP_WINDOW_SEC 秒内是否已有相同特征事件触发过告警。
    这是压缩功能在实时流中的等价实现：去除重复事件，避免重复告警。
    """
    from .models import LogEvent
    sig = _build_event_signature(current_payload)
    threshold = timezone.now() - timedelta(seconds=_DEDUP_WINDOW_SEC)

    recent = (
        LogEvent.objects.filter(
            hostname=log_event.hostname,
            event_type=log_event.event_type,
            process_name=log_event.process_name or "",
            created_at__gte=threshold,
        )
        .exclude(event_id=log_event.event_id)
        .order_by("-created_at")[:_COMPRESS_WINDOW]
    )

    for ev in recent:
        p = log_event_to_payload(ev)
        if _build_event_signature(p) == sig:
            return True
    return False


@transaction.atomic
def analyze_log_event_and_create_alert(log_event, create_actions: bool = True) -> dict:
    # ── Step 1: 噪声过滤（退出事件直接丢弃）──────────────────────────
    if _is_exit_noise(log_event):
        return {"created": False, "reason": "exit_noise", "result": {}}

    # ── Step 2: 规范化当前事件 ───────────────────────────────────────
    current_payload = log_event_to_payload(log_event)

    # ── Step 3: 滑动窗口去重（压缩核心逻辑）───────────────────────────
    if _is_duplicate_in_window(log_event, current_payload):
        return {"created": False, "reason": "compressed_duplicate", "result": {}}

    # ── Step 4: 规则检测分析 ─────────────────────────────────────────
    result = analyze_log_event(log_event).to_dict()
    if result["scenario"] == "BENIGN_OR_UNCLASSIFIED":
        return {"created": False, "reason": "benign", "result": result}

    rule = _upsert_builtin_rule_stub(result)
    ai_analysis = build_ai_analysis(result)

    alert = Alert.objects.create(
        log_event=log_event,
        rule=rule,
        threat_type=result["scenario"],
        severity=result["severity"],
        confidence=result["confidence"],
        description=_build_description(result),
        recommendation="\n".join(result["recommended_actions"]),
        ai_analysis=ai_analysis,
        rule_match_details={
            "compression_summary": result["compression_summary"],
            "matched_labels": result["matched_labels"],
            "matched_rules": result["matched_rules"],
            "correlation_summary": result["correlation_summary"],
            "attack_timeline": result["attack_timeline"],
            "graph_payload": result["graph_payload"],
            "detection_id": result["detection_id"],
            "api_version": result["api_version"],
        },
    )

    AuditLog.objects.create(
        log_type="alert_created",
        alert=alert,
        rule=rule,
        operator="system_rule_engine",
        after_state={
            "scenario": result["scenario"],
            "severity": result["severity"],
            "confidence": result["confidence"],
        },
        note=f"Alert created from log event {log_event.event_id}",
    )

    # ── Step 5: 保存危险日志到 ThreatLog（供溯源图使用）──────────────
    _save_threat_logs(alert, log_event, result)

    actions = []
    if create_actions:
        actions = _create_suggested_actions(alert, result["recommended_actions"])

    # 异步调用 LLM 深度分析并回写
    threading.Thread(
        target=_async_llm_enrich,
        args=(alert, result),
        daemon=True,
    ).start()

    return {
        "created": True,
        "alert_id": str(alert.alert_id),
        "action_count": len(actions),
        "compression_ratio": result["compression_summary"].get("compression_ratio", 0.0),
        "result": result,
    }


def _async_llm_enrich(alert: Alert, result: dict):
    """后台线程：调用 LLM 生成深度威胁分析并写回 alert.ai_analysis"""
    try:
        from .LLMBase.service import get_llm_service
        service = get_llm_service()

        llm_result = service.explain_threat(
            scenario=result["scenario"],
            matched_labels=result["matched_labels"],
            severity=result["severity"],
            confidence=result["confidence"],
            normalized_events=result.get("normalized_events", []),
        )

        # 将 LLM 分析合并到 ai_analysis
        ai_data = alert.ai_analysis or {}
        ai_data["llm_threat_analysis"] = llm_result.get("analysis", "")
        ai_data["llm_used"] = llm_result.get("llm_used", False)

        # 也生成应急响应建议
        resp_result = service.recommend_response(
            scenario=result["scenario"],
            severity=result["severity"],
            normalized_events=result.get("normalized_events", []),
            recommended_actions=result.get("recommended_actions", []),
        )
        ai_data["llm_response_plan"] = resp_result.get("response_plan", "")
        ai_data["llm_response_used"] = resp_result.get("llm_used", False)

        alert.ai_analysis = ai_data
        alert.save(update_fields=["ai_analysis"])
        logger.info("LLM 深度分析完成: alert=%s, llm_used=%s", alert.alert_id, llm_result.get("llm_used"))

    except Exception as exc:
        logger.warning("LLM 异步分析失败 (alert=%s): %s", alert.alert_id, exc)


def analyze_log_events_batch(log_events) -> dict:
    payloads = []
    for log_event in log_events:
        payloads.append(
            {
                "source": "generic",
                "event_type": log_event.event_type,
                "timestamp": log_event.event_timestamp.isoformat() if log_event.event_timestamp else None,
                "host": log_event.hostname,
                "process_name": log_event.process_name or "",
                "process_pid": log_event.process_id,
                "command_line": log_event.command or "",
                "file_path": log_event.file_path or "",
                "src_ip": log_event.source_ip or "",
                "username": log_event.user or "",
                "raw": {"event_id": str(log_event.event_id), "extra_data": log_event.extra_data},
            }
        )
    return analyze_payload_batch(payloads).to_dict()


def builtin_rules_overview() -> dict:
    return rules_overview()


def _create_suggested_actions(alert, action_names: list[str]) -> list[Action]:
    created_actions: list[Action] = []
    for action_name in action_names:
        action = Action.objects.create(
            alert=alert,
            action_type=_map_action_type(action_name),
            target=_infer_action_target(alert),
            requires_approval=True,
        )
        created_actions.append(action)
        AuditLog.objects.create(
            log_type="action_created",
            alert=alert,
            action=action,
            operator="system_rule_engine",
            after_state={"action_type": action.action_type, "target": action.target},
            note=f"Suggested action generated from alert {alert.alert_id}",
        )
    return created_actions


def _build_description(result: dict) -> str:
    return (
        f"Detected scenario {result['scenario']} with severity {result['severity']} "
        f"and confidence {result['confidence']}."
    )


def _infer_action_target(alert) -> str:
    if alert.log_event.file_path:
        return alert.log_event.file_path
    if alert.log_event.source_ip:
        return alert.log_event.source_ip
    if alert.log_event.process_name:
        return alert.log_event.process_name
    return alert.log_event.hostname


def _map_action_type(action_name: str) -> str:
    mapping = {
        "terminate_suspicious_process": "kill_process",
        "terminate_suspicious_shell": "kill_process",
        "terminate_web_child_process": "kill_process",
        "quarantine_downloaded_file": "quarantine",
        "quarantine_uploaded_file": "quarantine",
        "block_remote_ip": "block_ip",
        "block_attacker_ip": "block_ip",
        "isolate_host_network": "quarantine",
        "request_human_review": "manual_review",
        "collect_memory_and_process_artifacts": "manual_review",
        "collect_command_history": "manual_review",
        "lock_sensitive_account": "manual_review",
        "preserve_forensic_artifacts": "manual_review",
        "log_event": "manual_review",
        "keep_monitoring": "increase_monitoring",
    }
    return mapping.get(action_name, "manual_review")


def _upsert_builtin_rule_stub(result: dict):
    defaults = {
        "description": "Built-in threat analysis rule bundle for scenario matching.",
        "conditions": {
            "scenario": result["scenario"],
            "matched_labels": result["matched_labels"],
            "matched_rules": result["matched_rules"],
        },
        "threat_type": result["scenario"],
        "severity": result["severity"],
        "status": "active",
    }
    rule, _created = DetectionRule.objects.update_or_create(name=RULE_NAME, defaults=defaults)
    return rule


def _save_threat_logs(alert: Alert, log_event, result: dict) -> None:
    """
    将参与检测的规范化事件保存为 ThreatLog 记录，供溯源图查询使用。
    normalized_events 中的每条事件对应一条 ThreatLog。
    """
    from .models import ThreatLog
    from django.utils.dateparse import parse_datetime

    normalized_events: list[dict] = result.get("normalized_events", [])
    matched_labels: list[str] = result.get("matched_labels", [])

    if not normalized_events:
        # 即使没有 normalized_events 也至少保存当前触发事件
        normalized_events = [log_event_to_payload(log_event)]

    for evt in normalized_events:
        raw = evt.get("raw", {}) or {}
        extra = raw.get("extra_data", {}) or {}

        # 尝试将事件 event_id 匹配回原始 LogEvent
        linked_event = log_event
        raw_event_id = raw.get("event_id", "")
        if raw_event_id and raw_event_id != str(log_event.event_id):
            from .models import LogEvent
            try:
                linked_event = LogEvent.objects.get(event_id=raw_event_id)
            except Exception:
                linked_event = log_event

        # 解析时间戳
        ts_raw = evt.get("timestamp")
        ts = None
        if ts_raw:
            try:
                ts = parse_datetime(ts_raw)
            except Exception:
                ts = None

        try:
            ThreatLog.objects.create(
                alert=alert,
                log_event=linked_event,
                normalized_data=evt,
                host=evt.get("host", ""),
                event_type=evt.get("event_type", ""),
                process_name=evt.get("process_name", ""),
                process_pid=evt.get("process_pid"),
                parent_pid=evt.get("parent_pid"),
                ppname=extra.get("ppname", ""),
                command_line=evt.get("command_line", ""),
                file_path=evt.get("file_path", ""),
                src_ip=evt.get("src_ip", ""),
                dst_ip=evt.get("dst_ip", ""),
                username=evt.get("username", ""),
                contributed_labels=matched_labels,
                event_timestamp=ts,
            )
        except Exception as exc:
            logger.warning("保存 ThreatLog 失败: %s", exc)
