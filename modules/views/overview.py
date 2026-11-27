"""Dashboard Overview page."""

import time

import streamlit as st

from .. import charts
from ..components import alert_table, badge, cards, esc, header, html, section, table, timeline
from ..constants import SEVERITY_COLORS
from ..threat_detector import RULES
from ..utils import is_external


@st.fragment(run_every=2)
def live_feed(events):
    """Replays recent events, newest on top, so the screen looks alive."""
    paused = st.toggle("Pause feed", key="pause_feed")
    recent = events.tail(150).reset_index(drop=True)
    if recent.empty:
        st.info("No events match the filters.")
        return
    total = len(recent)
    if not paused or "feed_position" not in st.session_state:
        st.session_state.feed_position = int(time.time() / 2)
    position = st.session_state.feed_position
    rows = []
    for offset in range(min(13, total)):
        e = recent.iloc[(position - offset) % total]
        rows.append(f'<div class="row" style="--c:{SEVERITY_COLORS[e.severity]}">'
                    f'<span class="time">{e.timestamp:%d/%m %H:%M:%S}</span>'
                    f'<span class="sev">{e.severity.upper()}</span>'
                    f'<span class="msg">{esc(e.message or e.event_type)}</span></div>')
    html(f'<div class="feed">{"".join(rows)}</div>')
    st.caption("Replay of stored events (not live network traffic).")


def system_status(data, events):
    wave = int(time.time() / 7)
    sources = data["events"]["log_type"].value_counts()
    rows = [("Detection engine", f"{len(RULES)} rules loaded", "#34d399"),
            ("Authentication logs", f"{sources.get('auth', 0):,} events",
             "#34d399" if sources.get("auth") else "#64748b"),
            ("System logs", f"{sources.get('system', 0):,} events",
             "#34d399" if sources.get("system") else "#64748b"),
            ("Network logs", f"{sources.get('network', 0):,} events",
             "#34d399" if sources.get("network") else "#64748b"),
            ("Threat intelligence", f"{len(data['intel'])} indicators", "#34d399"),
            ("Sensor CPU (simulated)", f"{28 + wave * 7 % 23}%", "#22d3ee"),
            ("Sensor memory (simulated)", f"{46 + wave * 3 % 11}%", "#22d3ee")]
    html('<div class="status">' + "".join(
        f'<div class="row"><span class="dot" style="--c:{c}"></span><span class="name">{esc(n)}</span>'
        f'<span class="state">{esc(v)}</span></div>' for n, v, c in rows) + "</div>")


def render(data, events, alerts, found):
    header("Security Operations Center", "MiniSOC monitoring and threat detection overview", data["label"])
    count = alerts["severity"].value_counts()
    cards([("Total security events", len(events), "#22d3ee", "all log sources", False)]
          + [(f"{level} alerts", int(count.get(level, 0)), SEVERITY_COLORS[level], "detected by rules",
              level == "Critical" and count.get(level, 0) > 0)
             for level in ("Critical", "High", "Medium", "Low")])
    failed = events[events["event_type"] == "login_failed"]
    suspicious = {ip for ip in alerts["source_ip"] if is_external(ip)}
    blocked = int(events["status"].isin(["blocked", "denied", "dropped"]).sum())
    cards([("Failed logins", len(failed), "#ff8a3d", f"{failed['source_ip'].nunique()} source IPs", False),
           ("Successful logins", int((events["event_type"] == "login_success").sum()), "#34d399",
            "authentication log", False),
           ("Suspicious IPs", len(suspicious), "#ff3b5c", "external, linked to alerts", False),
           ("Blocked connections", blocked, "#a78bfa", "network log", False),
           ("Active incidents", int((found["status"] != "Resolved").sum()), "#ffd23f",
            "open or investigating", False)])
    if events.empty:
        st.warning("No events match the current filters.")
        return

    left, right = st.columns([2, 1])
    with left:
        section("Security events over time", "stacked by severity")
        charts.show(charts.events_over_time(events), "ov_time")
    with right:
        section("Alert severity")
        if alerts.empty:
            st.success("No alerts in this selection.")
        else:
            charts.show(charts.severity_donut(alerts), "ov_donut")

    section("Global threat map", "simulated locations; marker colour shows highest severity")
    charts.show(charts.threat_map(events), "ov_map")

    left, middle, right = st.columns(3)
    with left:
        section("Attacks by country", "non-informational events")
        bad = events[(events["severity"] != "Info") & ~events["country"].isin(["Internal"])]
        if len(bad):
            charts.show(charts.ranked_bar(bad["country"].value_counts(), "#ff8a3d", unit="events"), "ov_country")
        else:
            st.info("No external threats found.")
    with middle:
        section("Threat detection statistics", "alerts per rule")
        if len(alerts):
            charts.show(charts.ranked_bar(alerts["title"].value_counts(), "#22d3ee", unit="alerts"), "ov_rules")
        else:
            st.info("No alerts.")
    with right:
        section("Network traffic", "megabytes")
        net = events[events["log_type"] == "network"]
        if len(net):
            charts.show(charts.traffic(net), "ov_traffic")
        else:
            st.info("No network records in this selection.")

    left, right = st.columns([3, 2])
    with left:
        section("Recent security alerts")
        alert_table(alerts.sort_values("last_seen", ascending=False))
    with right:
        section("Incident timeline", "newest first")
        timeline(alerts)

    section("Incident management panel", "unresolved incidents, most severe first")
    waiting = found[found["status"] != "Resolved"]
    table(["ID", "Severity", "Status", "Incident", "Alerts"],
          [[esc(i.incident_id), badge(i.severity), esc(i.status), esc(i.title), str(i.alert_count)]
           for i in waiting.head(6).itertuples()])
    st.caption("Open the Incident Management page to investigate, add notes and resolve.")

    left, middle, right = st.columns([5, 3, 3])
    with left:
        section("Security event feed")
        live_feed(events)
    with middle:
        section("Suspicious IP monitor")
        rows = []
        for ip in dict.fromkeys(alerts["source_ip"]):  # already sorted by severity
            if is_external(ip):
                own = alerts[alerts["source_ip"] == ip]
                rows.append([esc(ip), f'<span class="badge" style="--c:{SEVERITY_COLORS[own.severity.iloc[0]]}">'
                                      f"{own.severity.iloc[0]}</span>", str(len(own))])
        table(["IP address", "Risk", "Alerts"], rows[:10])
    with right:
        section("System monitoring status")
        system_status(data, events)
