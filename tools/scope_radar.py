"""Scope Drift Radar: compare successive HAMIRDA observations locally."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


def compare_and_store(
    scope: str,
    hosts: Iterable[str],
    ports: Iterable[str],
    storage_dir: Path | None = None,
) -> dict[str, list[str] | bool]:
    """Compare the current host/port set with the previous saved snapshot.

    The first report establishes a baseline. Later reports show additions and
    removals. Only normalized hostnames and host:port labels are persisted.
    """
    base = storage_dir or (Path.home() / ".local" / "share" / "hamirda" / "baselines")
    base.mkdir(parents=True, exist_ok=True)
    safe_scope = re.sub(r"[^a-zA-Z0-9.-]+", "_", scope.lower()).strip("._") or "scope"
    path = base / f"{safe_scope}.json"

    current_hosts = sorted({str(x).strip().lower().rstrip(".") for x in hosts if str(x).strip()})
    current_ports = sorted({str(x).strip().lower() for x in ports if str(x).strip()})

    previous: dict = {}
    if path.exists():
        try:
            previous = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            previous = {}

    previous_hosts = set(previous.get("hosts", []))
    previous_ports = set(previous.get("ports", []))
    now_hosts = set(current_hosts)
    now_ports = set(current_ports)
    has_baseline = bool(previous)

    result = {
        "has_baseline": has_baseline,
        "new_hosts": sorted(now_hosts - previous_hosts) if has_baseline else [],
        "missing_hosts": sorted(previous_hosts - now_hosts) if has_baseline else [],
        "new_ports": sorted(now_ports - previous_ports) if has_baseline else [],
        "missing_ports": sorted(previous_ports - now_ports) if has_baseline else [],
    }

    payload = {
        "scope": scope,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "hosts": current_hosts,
        "ports": current_ports,
    }
    temp_path = path.with_suffix(".json.tmp")
    temp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    temp_path.replace(path)
    return result
