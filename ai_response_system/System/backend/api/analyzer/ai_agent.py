from __future__ import annotations

from typing import Any

from .rule_engine import generate_explanation_for_result


def build_ai_analysis(result: dict[str, Any]) -> dict[str, Any]:
    explanation = generate_explanation_for_result(result)
    return {
        "threat_assessment": result.get("scenario", "BENIGN_OR_UNCLASSIFIED"),
        "confidence": result.get("confidence", 0.0),
        "reasoning": explanation.get("summary", ""),
        "suggested_actions": result.get("recommended_actions", []),
        "matched_labels": result.get("matched_labels", []),
        "matched_rules": result.get("matched_rules", []),
        "prompt": explanation.get("prompt", ""),
    }
