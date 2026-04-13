from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def generate_explanation(scenario: str, matched_labels: list[str], normalized_events: list[dict]) -> dict:
    """
    生成威胁解读。

    优先调用 LLMBase 离线大模型获取智能分析；
    LLM 不可用时自动降级为规则引擎静态描述，保证系统不中断。
    """
    labels = ", ".join(sorted(matched_labels)) if matched_labels else "none"
    event_types = ", ".join(sorted({item.get("event_type", "unknown") for item in normalized_events}))

    # 构建静态 prompt（供 LLM 调用和降级使用）
    prompt = (
        "You are the threat explanation component.\n"
        f"Scenario: {scenario}\n"
        f"Labels: {labels}\n"
        f"Event types: {event_types}\n"
        "Explain the likely attack path, the impact, and why human approval may be required."
    )

    # 尝试调用离线大模型
    try:
        from api.LLMBase.service import get_llm_service

        service = get_llm_service()
        # 仅在检测到真实威胁时才调用 LLM（节省资源）
        if scenario != "BENIGN_OR_UNCLASSIFIED":
            result = service.explain_threat(
                scenario=scenario,
                matched_labels=matched_labels,
                severity="unknown",          # 此处 severity 由 engine.score() 计算，暂传 unknown
                confidence=0.0,              # 同上，由调用方补充
                normalized_events=normalized_events,
            )
            summary = result["analysis"]
            logger.info("LLM 威胁解读成功 (llm_used=%s)", result["llm_used"])
        else:
            summary = (
                f"Threat analysis matched scenario {scenario}. "
                f"Observed labels: {labels}. "
                f"Observed event types: {event_types}. "
                "No significant threat indicators detected."
            )
    except Exception as exc:
        logger.warning("LLMBase 调用异常，回退至静态摘要: %s", exc)
        summary = (
            f"Threat analysis matched scenario {scenario}. "
            f"Observed labels: {labels}. "
            f"Observed event types: {event_types}. "
            "This output is deterministic and can be replaced by an external LLM later."
        )

    return {"summary": summary, "prompt": prompt}
