from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any


DATA_DIR = Path(__file__).resolve().parent / "data"


def _load_json_file(name: str) -> dict[str, Any]:
    path = DATA_DIR / name
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


@lru_cache(maxsize=1)
def load_labels() -> list[dict[str, Any]]:
    return _load_json_file("labels.json")["labels"]


@lru_cache(maxsize=1)
def load_transitions() -> list[dict[str, Any]]:
    return _load_json_file("transitions.json")["transitions"]


@lru_cache(maxsize=1)
def load_scenarios() -> list[dict[str, Any]]:
    return _load_json_file("scenarios.json")["scenarios"]


def reload_all_rules() -> None:
    load_labels.cache_clear()
    load_transitions.cache_clear()
    load_scenarios.cache_clear()
