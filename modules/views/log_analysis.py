"""Log Analyzer page: upload files, tune the rules and inspect events."""

import hashlib
from dataclasses import asdict

import streamlit as st

from .. import charts, log_analyzer, state
from ..components import cards, header, section, event_table
from ..constants import DATA_DIR
from ..threat_detector import Settings
from ..utils import csv_safe

SETTING_LABELS = {
    "brute_force_threshold": ("Failed logins that count as brute force", 3, 30),
    "window_minutes": ("Time window (minutes)", 1, 60),
    "spray_users": ("Accounts tried = password spraying", 3, 20),
    "distributed_ips": ("IPs on one account = distributed attack", 3, 20),
    "port_scan_ports": ("Ports probed = port scan", 5, 100),
    "exfil_mb": ("Outbound MB per hour = possible data theft", 5, 1000),
    "off_hours_end": ("Off-hours: midnight until (hour)", 0, 8),
}


def upload_box():
    section("Analyse your own CSV log", "the file stays on your computer")
    file = st.file_uploader("Choose a CSV file (maximum 25 MB)", type=["csv", "txt", "log"])
    if file is not None and st.button("▶ Analyse this file", type="primary"):
        try:
            content = file.getvalue()
            events, notes = log_analyzer.parse_upload(content)
        except log_analyzer.LogFormatError as error:
            st.error(str(error))
        except Exception as error:  # never crash the app on a strange file
            st.error(f"The file could not be analysed: {error}")
        else:
            digest = hashlib.sha1(content).hexdigest()[:10]
            st.session_state.upload = {"events": events, "name": file.name, "id": f"upload-{digest}",
                                       "notes": notes}
            st.session_state.reset_filters = True  # applied before the next redraw
            state.changed()
            st.rerun()
    if st.session_state.upload:
        info = st.session_state.upload
        st.success(f"The whole dashboard now shows '{info['name']}' ({len(info['events']):,} events).")
        for note in info["notes"]:
            st.caption(f"• {note}")
        st.button("Return to sample data", on_click=state.reset_sample)

    with st.expander("File format help and example files"):
        st.markdown(
            "Required: a **timestamp** column, plus at least one of **source_ip, username, event_type, "
            "message**. Optional: status, host, dest_ip, dest_port, bytes, direction (inbound / outbound), "
            "country. Common alternative names such as `time`, `src_ip`, `user` and `result` also work.\n\n"
            "Login results: set `status` to `success` or `failed`.")
        example = DATA_DIR.parent / "sample_uploads" / "test_auth_log.csv"
        c1, c2, c3 = st.columns(3)
        if example.exists():
            c1.download_button("Example upload file", example.read_bytes(), "test_auth_log.csv", "text/csv")
        c2.download_button("Sample authentication log", (DATA_DIR / "authentication_logs.csv").read_bytes(),
                           "authentication_logs.csv", "text/csv")
        c3.download_button("Sample network log", (DATA_DIR / "network_logs.csv").read_bytes(),
                           "network_logs.csv", "text/csv")


def rule_settings():
    current = asdict(st.session_state.settings)
    with st.expander("⚙ Detection rule settings"):
        with st.form("rules"):
            columns = st.columns(2)
            chosen = {}
            for i, (name, (label, low, high)) in enumerate(SETTING_LABELS.items()):
                chosen[name] = columns[i % 2].slider(label, low, high, current[name])
            if st.form_submit_button("Apply settings"):
                st.session_state.settings = Settings(**chosen)
                state.changed()
                st.rerun()


def render(data, events, alerts, found):
    header("Log Analyzer", "Upload logs, adjust detection rules and search events", data["label"])
    upload_box()
    rule_settings()
    failed = events[events["event_type"] == "login_failed"]
    ok = events[events["event_type"] == "login_success"]
    cards([("Events analysed", len(events), "#22d3ee", "after filters", False),
           ("Failed logins", len(failed), "#ff8a3d", "authentication", False),
           ("Successful logins", len(ok), "#34d399", "authentication", False),
           ("Alerts raised", len(alerts), "#ff3b5c", "from these rules", False)])
    if events.empty:
        st.warning("No events match the current filters.")
        return
    if len(failed):
        left, right = st.columns(2)
        with left:
            section("Failed logins by source IP", "top 10")
            by_ip = failed[failed["source_ip"] != ""]["source_ip"].value_counts()
            charts.show(charts.ranked_bar(by_ip, "#ff8a3d", unit="failures"), "la_ip")
        with right:
            section("Most targeted accounts", "top 10")
            by_user = failed[failed["username"] != ""]["username"].value_counts()
            charts.show(charts.ranked_bar(by_user, "#a78bfa", unit="failures"), "la_user")
        section("Login success compared with failure per IP")
        logins = events[events["event_type"].isin(["login_failed", "login_success"])]
        summary = logins.pivot_table(index="source_ip", columns="event_type", values="event_id",
                                     aggfunc="count", fill_value=0)
        summary = summary.reindex(columns=["login_failed", "login_success"], fill_value=0)
        summary.columns = ["Failed", "Successful"]
        st.dataframe(summary.sort_values("Failed", ascending=False).reset_index()
                     .rename(columns={"source_ip": "Source IP"}), hide_index=True, height=260)
    section("Event explorer", "use the sidebar filters to narrow the list")
    event_table(events)
    st.download_button("⬇ Download filtered events (CSV)",
                       csv_safe(events.drop(columns="event_id")).to_csv(index=False),
                       "minisoc_events.csv", "text/csv")
