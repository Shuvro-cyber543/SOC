"""Group alerts into incidents and remember the analyst's decisions."""

import hashlib
import json
import os
from datetime import datetime

import pandas as pd

from .constants import SEVERITY_RANK, STATE_FILE, STATUSES

INCIDENT_COLUMNS = [
    "incident_id", "key", "title", "severity", "status", "entity", "first_seen", "last_seen",
    "alert_count", "event_count", "description", "note", "origin", "alert_ids", "reopened",
]


def load_state(path=STATE_FILE) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state: dict, path=STATE_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(temp, path)


def set_status(key: str, status: str, note: str, event_count: int, path=STATE_FILE) -> None:
    if status not in STATUSES:
        raise ValueError(f"Unknown status: {status}")
    state = load_state(path)
    state[key] = {"status": status, "note": note, "event_count": int(event_count),
                  "updated": datetime.now().isoformat(timespec="seconds")}
    save_state(state, path)


def build_incidents(alerts: pd.DataFrame, dataset: str, history: pd.DataFrame | None = None,
                    state: dict | None = None) -> pd.DataFrame:
    """One incident per attacking IP / host / account that has a Medium+ alert."""
    state = load_state() if state is None else state
    records = []
    for entity, group in alerts.groupby("entity", sort=False):
        group = group.assign(rank=group["severity"].map(SEVERITY_RANK))
        group = group.sort_values(["rank", "first_seen"], ascending=[False, True])
        top = group.iloc[0]
        if top["rank"] < SEVERITY_RANK["Medium"]:
            continue
        # Prefer a behaviour-based title over the generic "known IP" match
        named = group[group["rule"] != "threat_intel"]
        lead = named.iloc[0] if len(named) else top
        label = entity.split(":", 1)[1] if entity.startswith(("host:", "account:")) else entity
        story = group.sort_values("first_seen")
        records.append(dict(
            incident_id="INC-" + hashlib.sha1(f"{dataset}|{entity}".encode()).hexdigest()[:6].upper(),
            key=f"{dataset}:{entity}", title=f"{lead['title']} - {label}", severity=top["severity"],
            status="Open", entity=entity, first_seen=group["first_seen"].min(),
            last_seen=group["last_seen"].max(), alert_count=len(group),
            event_count=len(set().union(*group["event_ids"])),
            description="\n".join(f"{r.first_seen:%d %b %H:%M} - {r.description}"
                                  for r in story.itertuples()),
            note="", origin="Detected", alert_ids=group["alert_id"].tolist(), reopened=False,
        ))

    if history is not None:
        for row in history.itertuples():
            records.append(dict(
                incident_id=row.incident_id, key=f"{dataset}:{row.incident_id}", title=row.title,
                severity=row.severity, status=row.status, entity=row.source_ip or "n/a",
                first_seen=row.created, last_seen=row.created, alert_count=0, event_count=0,
                description=row.description, note="", origin="Historical record",
                alert_ids=[], reopened=False,
            ))

    for record in records:
        saved = state.get(record["key"])
        if not saved:
            continue
        record["note"] = saved.get("note", "")
        if saved.get("status") in STATUSES:
            record["status"] = saved["status"]
        # New activity after "Resolved" puts the incident back in the queue
        if record["status"] == "Resolved" and record["event_count"] > saved.get("event_count", 0):
            record["status"], record["reopened"] = "Open", True

    table = pd.DataFrame(records, columns=INCIDENT_COLUMNS)
    if len(table):
        table["rank"] = table["severity"].map(SEVERITY_RANK).fillna(0)
        table = table.sort_values(["rank", "last_seen"], ascending=False).drop(columns="rank")
    return table.reset_index(drop=True)
