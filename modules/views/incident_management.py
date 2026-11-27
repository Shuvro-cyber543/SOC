"""Incident Management page."""

import streamlit as st

from .. import incident_manager
from ..components import badge, cards, esc, header, section, table
from ..constants import SEVERITY_COLORS, STATUSES
from ..utils import csv_safe


def render(data, events, alerts, found):
    header("Incident Management", "Triage incidents and record your decisions", data["label"])
    count = found["status"].value_counts()
    cards([("Open", int(count.get("Open", 0)), SEVERITY_COLORS["Critical"], "waiting for an analyst", False),
           ("Investigating", int(count.get("Investigating", 0)), SEVERITY_COLORS["Medium"], "in progress", False),
           ("Resolved", int(count.get("Resolved", 0)), "#34d399", "closed", False)])
    if st.session_state.get("saved_message"):
        st.success(st.session_state.pop("saved_message"))
    wanted = st.segmented_control("Show status", ["All"] + STATUSES, default="All") or "All"
    view = found if wanted == "All" else found[found["status"] == wanted]
    if view.empty:
        st.info("No incidents match the current filters.")
        return
    section("Incident register", "alerts about the same attacker, host or account are grouped")
    table(["ID", "Severity", "Status", "Title", "First seen", "Last seen", "Alerts"],
          [[esc(i.incident_id), badge(i.severity),
            esc(i.status + (" (reopened)" if i.reopened else "")), esc(i.title),
            f"{i.first_seen:%d %b %H:%M}", f"{i.last_seen:%d %b %H:%M}", str(i.alert_count)]
           for i in view.itertuples()])

    section("Work on an incident")
    ids = view["incident_id"].tolist()
    titles = {i.incident_id: f"{i.incident_id} | {i.severity} | {i.title}" for i in view.itertuples()}
    chosen = st.selectbox("Incident", ids, format_func=titles.get, key="incident_pick",
                          label_visibility="collapsed")
    row = found[found["incident_id"] == chosen].iloc[0]
    with st.container(border=True):
        left, right = st.columns([3, 2])
        with left:
            st.markdown("**Description and activity**")
            st.text(f"Source: {row['origin']}\nFirst seen: {row['first_seen']:%Y-%m-%d %H:%M:%S}\n"
                    f"Last seen : {row['last_seen']:%Y-%m-%d %H:%M:%S}")
            st.text(row["description"])
            related = data["alerts"][data["alerts"]["alert_id"].isin(row["alert_ids"])]
            if len(related):
                st.markdown("**Recommended actions**")
                for advice in dict.fromkeys(related["recommendation"]):
                    st.markdown(f"- {advice}")
        with right:
            if row["reopened"]:
                st.warning("Reopened: new events arrived after it was resolved.")
            with st.form(f"form_{row['key']}"):
                status = st.radio("Status", STATUSES, index=STATUSES.index(row["status"])
                                  if row["status"] in STATUSES else 0, horizontal=True,
                                  key=f"status_{row['key']}")
                note = st.text_area("Analyst notes", value=row["note"], height=150, max_chars=2000,
                                    key=f"note_{row['key']}")
                if st.form_submit_button("💾 Save incident", type="primary"):
                    try:
                        incident_manager.set_status(row["key"], status, note, row["event_count"])
                    except OSError as error:
                        st.error(f"Could not save. Is the folder read-only? ({error})")
                    else:
                        st.session_state.saved_message = f"{row['incident_id']} saved as {status}."
                        st.rerun()
    export = found.drop(columns=["key", "alert_ids"])
    st.download_button("⬇ Download incident report (CSV)", csv_safe(export).to_csv(index=False),
                       "minisoc_incidents.csv", "text/csv")
