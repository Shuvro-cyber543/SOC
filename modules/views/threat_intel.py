"""Threat Intelligence page."""

import streamlit as st

from .. import charts
from ..components import alert_table, badge, cards, esc, event_table, header, section, table
from ..utils import is_external, parse_ip


def render(data, events, alerts, found):
    header("Threat Intelligence", "Compare your logs with a list of suspicious IP addresses", data["label"])
    intel = data["intel"].copy()
    seen = {ip: int(((events["source_ip"] == ip) | (events["dest_ip"] == ip)).sum()) for ip in intel["ip"]}
    intel["events_seen"] = intel["ip"].map(seen)
    matched = intel[intel["events_seen"] > 0]
    unlisted = {ip for ip in alerts["source_ip"] if is_external(ip)} - set(intel["ip"])
    cards([("Indicators loaded", len(intel), "#22d3ee", "simulated feed", False),
           ("Matched in logs", len(matched), "#ff3b5c", "after filters", False),
           ("Not listed but suspicious", len(unlisted), "#ffd23f", "found by behaviour rules", False)])
    st.caption("The feed is invented for training. IP addresses come from ranges reserved for "
               "documentation, and the countries assigned to them are fictional.")

    section("Detected suspicious addresses", "indicators that appear in the logs")
    table(["IP address", "Country (simulated)", "Threat type", "Confidence", "Events", "Verdict"],
          [[esc(r.ip), esc(r.country), esc(r.threat_type), f"{r.confidence}%", str(r.events_seen),
            badge("High" if r.confidence >= 90 else "Medium" if r.confidence >= 70 else "Low")]
           for r in matched.sort_values("confidence", ascending=False).itertuples()])
    if len(matched):
        left, right = st.columns([2, 1])
        with left:
            section("Threat map")
            charts.show(charts.threat_map(events, 380), "ti_map")
        with right:
            section("Events per indicator")
            charts.show(charts.ranked_bar(matched.set_index("ip")["events_seen"], "#ff3b5c", 380, "events"),
                        "ti_bar")

    section("IP address lookup")
    known = sorted({ip for ip in set(data["events"]["source_ip"]) | set(data["events"]["dest_ip"])
                    if is_external(ip)} | set(intel["ip"]))
    left, right = st.columns(2)
    picked = left.selectbox("Pick an external IP", [""] + known,
                            format_func=lambda v: v or "Select an address")
    typed = right.text_input("...or type any IP address").strip()
    ip = typed or picked
    if ip:
        if parse_ip(ip) is None:
            st.error("That is not a valid IP address.")
        else:
            entry = intel[intel["ip"] == ip]
            if len(entry):
                r = entry.iloc[0]
                st.error(f"LISTED: {r.threat_type} | {r.confidence}% confidence | {r.country} (simulated)")
            else:
                st.info("Not in the local threat list. That alone does not prove the address is safe.")
            related = data["events"][(data["events"]["source_ip"] == ip) | (data["events"]["dest_ip"] == ip)]
            st.write(f"{len(related):,} event(s) involve this address (sidebar filters not applied).")
            if len(related):
                own = data["alerts"][data["alerts"]["source_ip"] == ip]
                if len(own):
                    alert_table(own)
                event_table(related, 280)

    section("Full indicator list")
    st.dataframe(intel, hide_index=True)
