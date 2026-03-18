from __future__ import annotations

from django.db import transaction

from .analyzer.ai_agent import build_ai_analysis
from .analyzer.rule_engine import analyze_log_event, analyze_payload_batch, rules_overview
from .models import Action, Alert, AuditLog, DetectionRule


RULE_NAME = "builtin-threat-analysis-v1"


@transaction.atomic
def analyze_log_event_and_create_alert(log_event, create_actions: bool = True) -> dict:
    result = analyze_log_event(log_event).to_dict()
    if result["scenario"] == "BENIGN_OR_UNCLASSIFIED":
        return {"created": False, "result": result}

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

    actions = []
    if create_actions:
        actions = _create_suggested_actions(alert, result["recommended_actions"])

    return {
        "created": True,
        "alert_id": str(alert.alert_id),
        "action_count": len(actions),
        "compression_ratio": result["compression_summary"].get("compression_ratio", 0.0),
        "result": result,
    }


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
