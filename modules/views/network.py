"""Network Monitoring page."""

import streamlit as st

from .. import charts, network_monitor
from ..components import alert_table, cards, header, section
from ..network_monitor import NETWORK_RULES
from ..utils import human_bytes

def render(data, events, alerts, found):
    header("Network Monitoring", "Traffic statistics and suspicious connections", data["label"])
    net = events[events["log_type"] == "network"]
    if net.empty:
        st.info("There are no network records for this data source or filter selection.")
        return
    stats = network_monitor.summary(net)
    suspicious = network_monitor.suspicious_connections(net)
    cards([("Connections", stats["connections"], "#22d3ee", "network records", False),
           ("Incoming traffic", human_bytes(stats["incoming"]), "#22d3ee", "inbound", False),
           ("Outgoing traffic", human_bytes(stats["outgoing"]), "#a78bfa", "outbound", False),
           ("Blocked", stats["blocked"], "#ffd23f", "stopped by firewall", False),
           ("Suspicious connections", len(suspicious), "#ff3b5c", "Medium severity or higher", False)])
    section("Traffic volume", "incoming, outgoing and internal")
    charts.show(charts.traffic(net, 340), "net_traffic")
    left, middle, right = st.columns(3)
    with left:
        section("Top destination ports")
        ports = net[net["dest_port"] > 0]["dest_port"].value_counts()
        ports.index = [f"Port {p}" for p in ports.index]
        charts.show(charts.ranked_bar(ports, unit="connections"), "net_ports")
    with middle:
        section("Top talkers (MB sent)")
        charts.show(charts.ranked_bar(network_monitor.top_talkers(net), "#a78bfa", unit="MB"), "net_talk")
    with right:
        section("Protocols")
        protocols = net["protocol"].replace("", "Unknown").value_counts()
        charts.show(charts.ranked_bar(protocols, "#34d399", unit="connections"), "net_proto")
    section("Network alerts")
    alert_table(alerts[alerts["rule"].isin(NETWORK_RULES)
                       & alerts["event_ids"].map(lambda ids: bool(set(ids) & set(net["event_id"]))).astype(bool)], 30)
    section("Suspicious connections")
    columns = ["timestamp", "severity", "source_ip", "dest_ip", "dest_port", "protocol", "direction",
               "bytes", "status"]
    st.dataframe(suspicious[columns], hide_index=True, height=360)
