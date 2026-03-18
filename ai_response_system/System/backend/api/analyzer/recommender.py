from __future__ import annotations


DEFAULT_ACTIONS = {
    "RAT_GETSHELL_SUSPECT": [
        "terminate_suspicious_process",
        "quarantine_downloaded_file",
        "block_remote_ip",
        "request_human_review",
    ],
    "RAT_GETSHELL_SUSPECT_APT": [
        "isolate_host_network",
        "terminate_suspicious_process",
        "collect_memory_and_process_artifacts",
        "block_remote_ip",
        "request_human_review",
    ],
    "LIVING_OFF_LAND_SUSPECT": [
        "collect_command_history",
        "terminate_suspicious_shell",
        "lock_sensitive_account",
        "request_human_review",
    ],
    "LIVING_OFF_LAND_SUSPECT_APT": [
        "isolate_host_network",
        "terminate_suspicious_shell",
        "collect_command_history",
        "preserve_forensic_artifacts",
        "request_human_review",
    ],
    "WEBSHELL_UPLOAD_EXEC": [
        "quarantine_uploaded_file",
        "terminate_web_child_process",
        "block_attacker_ip",
        "request_human_review",
    ],
}


def recommend_actions(scenario: str) -> list[str]:
    return DEFAULT_ACTIONS.get(
        scenario,
        ["log_event", "keep_monitoring", "request_human_review"],
    )
