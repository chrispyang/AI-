from __future__ import annotations

from datetime import datetime
from hashlib import sha256

from .adapters import normalize_payload
from .compressor import compress_events
from .correlation import correlate_events
from .engine import ThreatAnalysisEngine
from .explainer import generate_explanation
from .graph import build_graph_payload
from .recommender import recommend_actions
from .rule_loader import load_labels, load_scenarios, load_transitions, reload_all_rules
from .schemas import DetectionResult, SecurityEvent


class DetectionService:
    def __init__(self) -> None:
        self.engine = ThreatAnalysisEngine()

    @classmethod
    def default(cls) -> "DetectionService":
        return cls()

    def normalize(self, payload: dict) -> SecurityEvent:
        return normalize_payload(payload)

    def analyze(self, raw_events: list[dict]) -> DetectionResult:
        normalized = [self.normalize(item) for item in raw_events]
        compressed_events, compression_summary = compress_events(normalized)
        analysis_events = compressed_events if compressed_events else normalized
        labels: set[str] = set()
        for event in analysis_events:
            direct = self.engine.infer_direct_labels(event)
            expanded = self.engine.apply_transitions(event, direct)
            labels.update(expanded)

        scenario = self.engine.match_scenario(labels)
        severity, confidence, matched_rules = self.engine.score(labels, scenario)
        correlation_summary, attack_timeline = correlate_events(analysis_events, labels)
        graph_payload = build_graph_payload(analysis_events, labels, scenario)
        recommended_actions = recommend_actions(scenario)
        explanation = generate_explanation(
            scenario=scenario,
            matched_labels=sorted(labels),
            normalized_events=[item.to_dict() for item in analysis_events],
        )
        normalized_dicts = [item.to_dict() for item in analysis_events]
        detection_id = self._build_detection_id(normalized_dicts, scenario)
        return DetectionResult(
            detection_id=detection_id,
            api_version="v1",
            analyzed_at=datetime.now().astimezone().isoformat(),
            normalized_events=normalized_dicts,
            compression_summary=compression_summary,
            matched_labels=sorted(labels),
            matched_rules=matched_rules,
            scenario=scenario,
            severity=severity,
            confidence=confidence,
            correlation_summary=correlation_summary,
            attack_timeline=attack_timeline,
            graph_payload=graph_payload,
            recommended_actions=recommended_actions,
            llm_summary=explanation["summary"],
        )

    def generate_explanation(
        self,
        scenario: str,
        matched_labels: list[str],
        normalized_events: list[dict],
    ) -> dict:
        return generate_explanation(scenario, matched_labels, normalized_events)

    def rules_overview(self) -> dict:
        return {
            "label_count": len(load_labels()),
            "transition_count": len(load_transitions()),
            "scenario_count": len(load_scenarios()),
            "labels": load_labels(),
            "transitions": load_transitions(),
            "scenarios": load_scenarios(),
        }

    def reload_rules(self) -> dict:
        reload_all_rules()
        self.engine = ThreatAnalysisEngine()
        return self.rules_overview()

    def build_graph(self, raw_events: list[dict]) -> dict:
        normalized = [self.normalize(item) for item in raw_events]
        compressed_events, _compression_summary = compress_events(normalized)
        analysis_events = compressed_events if compressed_events else normalized
        labels: set[str] = set()
        for event in analysis_events:
            direct = self.engine.infer_direct_labels(event)
            expanded = self.engine.apply_transitions(event, direct)
            labels.update(expanded)
        scenario = self.engine.match_scenario(labels)
        return build_graph_payload(analysis_events, labels, scenario)

    @staticmethod
    def _build_detection_id(normalized_events: list[dict], scenario: str) -> str:
        parts = [scenario]
        for event in normalized_events:
            parts.extend(
                [
                    str(event.get("host", "")),
                    str(event.get("event_type", "")),
                    str(event.get("process_name", "")),
                    str(event.get("process_pid", "")),
                    str(event.get("file_path", "")),
                    str(event.get("dst_ip", "")),
                ]
            )
        payload = "|".join(parts)
        return sha256(payload.encode("utf-8")).hexdigest()[:16]
