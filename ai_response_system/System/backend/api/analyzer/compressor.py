from __future__ import annotations

from dataclasses import dataclass

from .schemas import SecurityEvent


PROCESS_EVENTS = {
    "fork",
    "clone",
    "command_exec",
    "process_create",
    "process_execute",
    "file_exec_from_network",
    "load_elf_from_network",
}

READ_EVENTS = {
    "file_read",
    "sensitive_file_read",
    "credential_file_read",
    "webshell_read",
    "accept",
    "loadelf",
}

WRITE_EVENTS = {
    "file_write",
    "file_create",
    "webshell_file_upload",
    "update",
    "unlink",
    "create_object",
    "modify_file_attributes",
}

NETWORK_EVENTS = {
    "network_connect",
    "network_send",
    "network_receive",
    "send",
    "recv",
    "recvmsg",
    "socket_connect",
}

EXIT_NOISE_EVENTS = {"process_exit", "process_terminate", "event_exit", "exit"}


@dataclass(slots=True)
class CompressionStats:
    file_read_num: int = 0
    file_write_num: int = 0
    process_num: int = 0
    network_num: int = 0
    delete_read_num: int = 0
    delete_write_num: int = 0
    delete_process_num: int = 0
    delete_network_num: int = 0

    def to_dict(self) -> dict[str, int | float]:
        original_total = self.file_read_num + self.file_write_num + self.process_num + self.network_num
        deleted_total = (
            self.delete_read_num
            + self.delete_write_num
            + self.delete_process_num
            + self.delete_network_num
        )
        kept_total = original_total - deleted_total
        compression_ratio = round((deleted_total / original_total), 4) if original_total else 0.0
        return {
            "file_read_num": self.file_read_num,
            "file_write_num": self.file_write_num,
            "process_num": self.process_num,
            "network_num": self.network_num,
            "delete_read_num": self.delete_read_num,
            "delete_write_num": self.delete_write_num,
            "delete_process_num": self.delete_process_num,
            "delete_network_num": self.delete_network_num,
            "original_total": original_total,
            "kept_total": kept_total,
            "deleted_total": deleted_total,
            "compression_ratio": compression_ratio,
        }


def compress_events(events: list[SecurityEvent]) -> tuple[list[SecurityEvent], dict]:
    stats = CompressionStats()
    kept: list[SecurityEvent] = []
    latest_by_subject: dict[str, tuple[str, str, str]] = {}

    for event in events:
        category = _categorize_event(event.event_type)
        if category is None:
            kept.append(event)
            continue

        _increase_total(stats, category)

        if event.event_type.lower() in EXIT_NOISE_EVENTS:
            _increase_delete(stats, category)
            continue

        subject_key = _subject_key(event)
        signature = _signature(event)
        previous = latest_by_subject.get(subject_key)

        if previous == signature:
            _increase_delete(stats, category)
            continue

        latest_by_subject[subject_key] = signature
        kept.append(event)

    return kept, stats.to_dict()


def _subject_key(event: SecurityEvent) -> str:
    return f"{event.host}|{event.process_name}|{event.process_pid}|{event.parent_pid}"


def _signature(event: SecurityEvent) -> tuple[str, str, str]:
    primary_target = event.file_path or event.dst_ip or event.src_ip or ""
    secondary_target = event.command_line or ""
    return (event.event_type.lower(), primary_target.lower(), secondary_target.lower())


def _categorize_event(event_type: str) -> str | None:
    normalized = event_type.lower()
    if normalized in PROCESS_EVENTS or normalized in EXIT_NOISE_EVENTS:
        return "process"
    if normalized in READ_EVENTS:
        return "read"
    if normalized in WRITE_EVENTS:
        return "write"
    if normalized in NETWORK_EVENTS:
        return "network"
    return None


def _increase_total(stats: CompressionStats, category: str) -> None:
    if category == "read":
        stats.file_read_num += 1
    elif category == "write":
        stats.file_write_num += 1
    elif category == "process":
        stats.process_num += 1
    elif category == "network":
        stats.network_num += 1


def _increase_delete(stats: CompressionStats, category: str) -> None:
    if category == "read":
        stats.delete_read_num += 1
    elif category == "write":
        stats.delete_write_num += 1
    elif category == "process":
        stats.delete_process_num += 1
    elif category == "network":
        stats.delete_network_num += 1
