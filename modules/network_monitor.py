"""Network statistics used by the Network Monitoring page and the charts."""

import pandas as pd

BLOCKED = ["blocked", "denied", "dropped"]
NETWORK_RULES = ["port_scan", "data_exfiltration", "suspicious_port", "risky_inbound", "threat_intel"]


def time_step(times: pd.Series) -> str:
    """Pick a sensible time step for the length of the data."""
    span = times.max() - times.min()
    if span <= pd.Timedelta(hours=3):
        return "5min"
    if span <= pd.Timedelta(days=7):
        return "1h"
    return "1D" if span <= pd.Timedelta(days=370) else "7D"


def summary(net: pd.DataFrame) -> dict:
    volume = net.groupby("direction")["bytes"].sum()
    return dict(connections=len(net), incoming=volume.get("inbound", 0),
                outgoing=volume.get("outbound", 0), blocked=int(net["status"].isin(BLOCKED).sum()))


def traffic_over_time(net: pd.DataFrame) -> pd.DataFrame:
    """Megabytes per time step, one column per direction."""
    step = time_step(net["timestamp"])
    return (net.groupby([net["timestamp"].dt.floor(step), "direction"])["bytes"].sum()
            .unstack(fill_value=0).asfreq(step, fill_value=0) / 1_048_576)


def suspicious_connections(net: pd.DataFrame) -> pd.DataFrame:
    found = net[net["severity"].isin(["Critical", "High", "Medium"])]
    return found.sort_values("timestamp", ascending=False)


def top_talkers(net: pd.DataFrame) -> pd.Series:
    """Megabytes sent per source address."""
    talk = (net.groupby("source_ip")["bytes"].sum() / 1_048_576).round(1)
    return talk[talk.index != ""]
