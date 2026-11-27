"""Security Alerts page."""

import streamlit as st

from ..components import alert_table, cards, header, section
from ..constants import SEVERITY_COLORS
from ..utils import csv_safe


def render(data, events, alerts, found):
    header("Security Alerts", "Everything the detection rules have flagged", data["label"])
    count = alerts["severity"].value_counts()
    cards([(level, int(count.get(level, 0)), SEVERITY_COLORS[level], "alerts", False)
           for level in ("Critical", "High", "Medium", "Low")])
    if alerts.empty:
        st.success("No alerts match the current filters.")
        return
    section("Alert queue", "sorted by severity, then time")
    alert_table(alerts, limit=100)
    if len(alerts) > 100:
        st.caption(f"Showing 100 of {len(alerts)}. Download the CSV to see all.")

    section("Investigate an alert")
    labels = {a.alert_id: f"{a.severity} | {a.title} | {a.source_ip or a.target} | {a.alert_id}"
              for a in alerts.itertuples()}
    chosen = st.selectbox("Alert", list(labels), format_func=labels.get, label_visibility="collapsed")
    alert = alerts[alerts["alert_id"] == chosen].iloc[0]
    with st.container(border=True):
        left, right = st.columns(2)
        with left:
            st.markdown("**What happened**")
            st.text(alert["description"])
            st.markdown("**Recommended response**")
            st.info(alert["recommendation"])
        with right:
            st.markdown("**Details**")
            st.text(f"Severity      : {alert['severity']}\n"
                    f"First seen    : {alert['first_seen']:%Y-%m-%d %H:%M:%S}\n"
                    f"Last seen     : {alert['last_seen']:%Y-%m-%d %H:%M:%S}\n"
                    f"Source IP     : {alert['source_ip'] or '-'}\n"
                    f"Target        : {alert['target'] or '-'}\n"
                    f"MITRE ATT&CK  : {alert['mitre']}\n"
                    f"Evidence      : {alert['event_count']} event(s)")
        st.markdown("**Evidence (matching log events)**")
        evidence = data["events"][data["events"]["event_id"].isin(alert["event_ids"])]
        st.dataframe(evidence[["timestamp", "event_type", "username", "source_ip", "dest_ip",
                               "dest_port", "host", "message"]], hide_index=True)

    export = alerts.drop(columns=["event_ids", "entity"])
    st.download_button("⬇ Download alerts (CSV)", csv_safe(export).to_csv(index=False),
                       "minisoc_alerts.csv", "text/csv")
