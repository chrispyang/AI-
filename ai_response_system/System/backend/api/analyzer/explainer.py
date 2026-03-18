from __future__ import annotations


def generate_explanation(scenario: str, matched_labels: list[str], normalized_events: list[dict]) -> dict:
    labels = ", ".join(sorted(matched_labels)) if matched_labels else "none"
    event_types = ", ".join(sorted({item.get("event_type", "unknown") for item in normalized_events}))
    summary = (
        f"Threat analysis matched scenario {scenario}. "
        f"Observed labels: {labels}. "
        f"Observed event types: {event_types}. "
        "This output is deterministic and can be replaced by an external LLM later."
    )
    prompt = (
        "You are the threat explanation component.\n"
        f"Scenario: {scenario}\n"
        f"Labels: {labels}\n"
        f"Event types: {event_types}\n"
        "Explain the likely attack path, the impact, and why human approval may be required."
    )
    return {"summary": summary, "prompt": prompt}
