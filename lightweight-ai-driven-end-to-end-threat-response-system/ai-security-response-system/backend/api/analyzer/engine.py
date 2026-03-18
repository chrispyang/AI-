from __future__ import annotations

from collections import defaultdict

from .rule_loader import load_labels, load_scenarios, load_transitions
from .schemas import SecurityEvent


class ThreatAnalysisEngine:
    def __init__(self) -> None:
        self.labels = load_labels()
        self.transitions = load_transitions()
        self.scenarios = load_scenarios()
        self.label_index = {item["code"]: item for item in self.labels}

    def infer_direct_labels(self, event: SecurityEvent) -> set[str]:
        labels: set[str] = set()
        event_type = event.event_type.lower()
        cmd = event.command_line.lower()
        path = event.file_path.lower()

        if event_type in {"network_connect", "event_recvmsg", "recv", "recvmsg", "socket_connect"}:
            labels.add("PT1")
            labels.add("PT3")

        if event_type in {"file_exec_from_network", "load_elf_from_network", "network_file_execute"}:
            labels.add("PT4")

        if event_type in {"sensitive_file_read", "credential_file_read"} or path.endswith("/etc/passwd"):
            labels.add("PT2")
            labels.add("PS3")

        if event_type in {"shell_command", "command_exec"} or any(
            token in cmd for token in ["bash -c", "sh -c", "curl ", "wget "]
        ):
            labels.add("PT10")

        if event_type in {"nonexistent_file_touch", "suspicious_nonexistent_file"}:
            labels.add("PT11")

        if event_type in {"webshell_file_upload"}:
            labels.add("FT7")

        if event_type in {"webshell_mmap"}:
            labels.add("PT7")

        if event_type in {"webshell_read"}:
            labels.add("PT8")

        if event_type in {"webshell_command_exec"}:
            labels.add("PT9")

        if event_type in {"information_collection"}:
            labels.add("PS4")

        if event_type in {"data_exfiltration"}:
            labels.add("PS5")

        if event_type in {"privilege_escalation"}:
            labels.add("PS2")

        if event_type in {"persistence_change"}:
            labels.add("PS1")

        return labels

    def apply_transitions(self, event: SecurityEvent, labels: set[str]) -> set[str]:
        expanded = set(labels)
        changed = True
        while changed:
            changed = False
            for rule in self.transitions:
                if event.event_type not in rule["event_types"]:
                    continue
                if rule["source"] in expanded and rule["target"] not in expanded:
                    expanded.add(rule["target"])
                    changed = True
        return expanded

    def match_scenario(self, labels: set[str]) -> str:
        for scenario in self.scenarios:
            matched = True
            for group in scenario["match_all"]:
                if not any(item in labels for item in group["any_of"]):
                    matched = False
                    break
            if matched:
                return scenario["code"]
        return "BENIGN_OR_UNCLASSIFIED"

    def score(self, labels: set[str], scenario: str) -> tuple[str, float, list[str]]:
        label_types = defaultdict(int)
        confidence = 0.15
        matched_rules: list[str] = []

        for label in sorted(labels):
            definition = self.label_index.get(label)
            if not definition:
                continue
            label_types[definition["category"]] += 1
            confidence += definition["confidence_score"]
            matched_rules.append(f"{label}:{definition['description']}")

        confidence = min(round(confidence / 4, 2), 0.99)

        if scenario.endswith("APT") or "APT" in scenario:
            severity = "critical"
        elif scenario != "BENIGN_OR_UNCLASSIFIED":
            severity = "high"
        elif label_types["process"] >= 2:
            severity = "medium"
        else:
            severity = "low"

        return severity, confidence, matched_rules
