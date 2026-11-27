"""The detection engine: simple, readable rules that turn events into alerts.

Every rule looks at the event table and calls `add(...)` when something matches.
Change the numbers in Settings to make the rules stricter or more relaxed.
"""

import hashlib
from collections import Counter
from dataclasses import dataclass

import pandas as pd

from .constants import SEVERITY_RANK
from .utils import human_bytes, is_external, is_internal


@dataclass(frozen=True)
class Settings:
    brute_force_threshold: int = 5      # failed logins from one IP ...
    window_minutes: int = 5             # ... within this many minutes
    spray_users: int = 4                # different accounts tried by one IP
    distributed_ips: int = 4            # different IPs attacking one account (30 min)
    port_scan_ports: int = 15           # different ports from one IP (5 min)
    exfil_mb: int = 50                  # outbound MB to one external IP (60 min)
    off_hours_end: int = 5              # logins between 00:00 and this hour are unusual


ALERT_COLUMNS = [
    "alert_id", "rule", "title", "severity", "entity", "source_ip", "target", "first_seen",
    "last_seen", "event_count", "description", "recommendation", "mitre", "event_ids",
]

# Rule catalogue: name -> (title, MITRE ATT&CK technique, recommended response)
RULES = {
    "brute_force": ("Brute-force attack", "T1110.001",
                    "Block the IP at the firewall, enforce account lockout and check for any successful login."),
    "password_spray": ("Password spraying", "T1110.003",
                       "Block the IP, reset weak passwords and require multi-factor authentication."),
    "account_compromise": ("Successful login after password attack", "T1078",
                           "Treat the account as compromised: disable it, end sessions, reset the password and investigate the host."),
    "repeated_failures": ("Repeated login failures", "T1110",
                          "Confirm with the user. Monitor the source for further attempts."),
    "distributed_attack": ("Account targeted from many IPs", "T1110",
                           "Protect the account with multi-factor authentication and rate limiting."),
    "off_hours_login": ("Unusual off-hours login", "T1078",
                        "Verify with the account owner that this login was expected."),
    "threat_intel": ("Known suspicious IP observed", "TA0043",
                     "Check all activity from this IP and block it if there is no business need."),
    "audit_log_cleared": ("Audit log cleared", "T1070",
                          "Find out who cleared the log. Recover copies from central logging."),
    "malware_detected": ("Malware detected", "T1204",
                         "Isolate the host from the network and run a full malware investigation."),
    "privilege_escalation": ("Privilege escalation", "T1548",
                             "Confirm the change was approved. Remove unexpected admin rights."),
    "user_created": ("New user account created", "T1136",
                     "Confirm the account was requested. Disable it if unknown."),
    "firewall_change": ("Firewall configuration changed", "T1562.004",
                        "Compare with change tickets and revert unapproved changes."),
    "security_service_stopped": ("Security service stopped", "T1562.001",
                                 "Restart the service and investigate who stopped it."),
    "data_exfiltration": ("Large outbound data transfer", "T1048",
                          "Identify the data and the process involved. Block the destination."),
    "port_scan": ("Port scan", "T1046",
                  "Block the scanner and make sure only required ports are open."),
    "suspicious_port": ("Connection on a suspicious port", "T1571",
                        "Inspect the internal host for malware and block the connection."),
    "risky_inbound": ("External access to a sensitive service", "T1133",
                      "Restrict remote administration ports to a VPN."),
}

SYSTEM_RULES = {
    "audit_log_cleared": "Critical",
    "malware_detected": "Critical",
    "privilege_escalation": "High",
    "user_created": "Medium",
    "firewall_change": "Medium",
    "security_service_stopped": "Medium",
}

C2_PORTS = {1337, 4444, 6667, 31337}
SENSITIVE_PORTS = {23: "Telnet", 445: "SMB", 3389: "Remote Desktop"}


def sliding_bursts(group: pd.DataFrame, minutes: int, threshold: int, distinct: str | None = None):
    """Find periods where `threshold` events (or distinct values) occur within `minutes`.

    Overlapping matching windows are merged. Returns a list of DataFrames.
    """
    group = group.sort_values("timestamp")
    times = group["timestamp"].tolist()
    values = group[distinct].tolist() if distinct else None
    window = pd.Timedelta(minutes=minutes)
    spans, counts, start = [], Counter(), 0
    for end in range(len(times)):
        if distinct:
            counts[values[end]] += 1
        while times[end] - times[start] > window:
            if distinct:
                counts[values[start]] -= 1
                if not counts[values[start]]:
                    del counts[values[start]]
            start += 1
        size = len(counts) if distinct else end - start + 1
        if size >= threshold:
            if spans and start <= spans[-1][1]:
                spans[-1][1] = end
            else:
                spans.append([start, end])
    return [group.iloc[a:b + 1] for a, b in spans]


def analyse(events: pd.DataFrame, intel: pd.DataFrame, ip_countries: dict | None = None,
            settings: Settings | None = None):
    """Run all rules. Returns (events_with_severity, alerts)."""
    settings = settings or Settings()
    ip_countries = ip_countries or {}
    ev = events.sort_values("timestamp", kind="stable").reset_index(drop=True)
    ev["event_id"] = ev.index
    alerts = []

    def add(rule, severity, rows, description, source_ip="", target="", entity=""):
        title, mitre, advice = RULES[rule]
        first, last = rows["timestamp"].min(), rows["timestamp"].max()
        entity = entity or source_ip or target or "unknown"
        digest = hashlib.sha1(f"{rule}|{entity}|{target}|{first}".encode()).hexdigest()[:8].upper()
        alerts.append(dict(
            alert_id=f"ALT-{digest}", rule=rule, title=title, severity=severity, entity=entity,
            source_ip=source_ip, target=target, first_seen=first, last_seen=last,
            event_count=len(rows), description=description, recommendation=advice,
            mitre=mitre, event_ids=rows["event_id"].tolist(),
        ))

    def names(series, limit=4):
        found = [v for v in dict.fromkeys(series) if v]
        extra = f" and {len(found) - limit} more" if len(found) > limit else ""
        return ", ".join(found[:limit]) + extra if found else "unknown"

    # ---------------- Authentication rules ----------------
    failed = ev[(ev["event_type"] == "login_failed") & (ev["source_ip"] != "")]
    success = ev[ev["event_type"] == "login_success"]
    compromised_ips = set()

    for ip, group in failed.groupby("source_ip", sort=False):
        attack_ids = set()
        bursts = sliding_bursts(group, settings.window_minutes, settings.brute_force_threshold)
        sprays = sliding_bursts(group[group["username"] != ""], settings.window_minutes * 2,
                                settings.spray_users, distinct="username")
        for rows in sprays:
            attack_ids.update(rows["event_id"])
            add("password_spray", "High", rows,
                f"{ip} failed to log in to {rows['username'].nunique()} different accounts "
                f"({names(rows['username'])}).", ip, names(rows["username"]))
        for rows in bursts:
            if set(rows["event_id"]) <= attack_ids:
                continue  # already reported as password spraying
            attack_ids.update(rows["event_id"])
            add("brute_force", "High", rows,
                f"{len(rows)} failed logins from {ip} against {names(rows['username'])} "
                f"(rule: {settings.brute_force_threshold}+ within {settings.window_minutes} min).",
                ip, names(rows["username"]))

        # A success from the same IP during, or shortly after, an attack
        for rows in bursts + sprays:
            hits = success[(success["source_ip"] == ip)
                           & (success["timestamp"] >= rows["timestamp"].min())
                           & (success["timestamp"] <= rows["timestamp"].max() + pd.Timedelta(minutes=15))]
            if len(hits) and ip not in compromised_ips:
                compromised_ips.add(ip)
                add("account_compromise", "Critical", hits,
                    f"{ip} logged in successfully as {names(hits['username'])} right after "
                    f"{len(rows)} failed attempts.", ip, names(hits["username"]))

        remaining = group[~group["event_id"].isin(attack_ids)]
        smaller = max(2, min(3, settings.brute_force_threshold - 1))
        for rows in sliding_bursts(remaining, settings.window_minutes, smaller):
            add("repeated_failures", "Medium" if is_external(ip) else "Low", rows,
                f"{len(rows)} failed logins from {ip} for {names(rows['username'])}, "
                "below the brute-force threshold.", ip, names(rows["username"]))

    for user, group in failed[failed["username"] != ""].groupby("username", sort=False):
        for rows in sliding_bursts(group, 30, settings.distributed_ips, distinct="source_ip"):
            add("distributed_attack", "Medium", rows,
                f"Account '{user}' had failed logins from {rows['source_ip'].nunique()} different IPs.",
                target=user, entity=f"account:{user}")

    odd = success[(success["timestamp"].dt.hour < settings.off_hours_end)
                  & success["source_ip"].map(is_external).astype(bool)
                  & ~success["source_ip"].isin(compromised_ips)]
    for (ip, user), rows in odd.groupby(["source_ip", "username"], sort=False):
        add("off_hours_login", "Medium", rows,
            f"'{user or 'unknown'}' logged in from external IP {ip} at "
            f"{rows['timestamp'].iloc[0]:%H:%M}.", ip, user)

    # ---------------- System rules ----------------
    for rule, severity in SYSTEM_RULES.items():
        matched = ev[ev["event_type"] == rule]
        for (host, ip), group in matched.groupby(["host", "source_ip"], sort=False):
            gaps = group["timestamp"].diff() > pd.Timedelta(hours=1)
            for _, rows in group.groupby(gaps.cumsum()):
                detail = names(rows["message"], 2)
                add(rule, severity, rows,
                    f"{RULES[rule][0]} on {host or 'unknown host'}: {detail}",
                    ip, host, entity=ip or (f"host:{host}" if host else "host:unknown"))

    # ---------------- Network rules ----------------
    net = ev[ev["log_type"] == "network"]
    if len(net):
        external_dest = net["dest_ip"].map(is_external).astype(bool)
        external_src = net["source_ip"].map(is_external).astype(bool)
        allowed = ~net["status"].isin(["blocked", "denied", "dropped"])
        outbound = net[external_dest & ~external_src & allowed]

        limit = settings.exfil_mb * 1024 * 1024
        for (src, dst), group in outbound.groupby(["source_ip", "dest_ip"], sort=False):
            hour = group.set_index("timestamp")["bytes"].rolling("60min").sum()
            if hour.max() >= limit:
                peak = hour.idxmax()
                rows = group[(group["timestamp"] <= peak)
                             & (group["timestamp"] > peak - pd.Timedelta(hours=1))]
                add("data_exfiltration", "High", rows,
                    f"{src} sent {human_bytes(rows['bytes'].sum())} to external IP {dst} within one hour.",
                    dst, src)

        for (src, dst, port), rows in outbound[outbound["dest_port"].isin(C2_PORTS)].groupby(
                ["source_ip", "dest_ip", "dest_port"], sort=False):
            add("suspicious_port", "High", rows,
                f"Internal host {src} connected to {dst} on port {port}, "
                "often used by remote-control malware.", dst, src)

        for ip, group in net[net["source_ip"] != ""].groupby("source_ip", sort=False):
            for rows in sliding_bursts(group[group["dest_port"] > 0], 5,
                                       settings.port_scan_ports, distinct="dest_port"):
                add("port_scan", "Medium", rows,
                    f"{ip} probed {rows['dest_port'].nunique()} different ports within minutes.",
                    ip, names(rows["dest_ip"]))

        risky = net[external_src & allowed & net["dest_port"].isin(SENSITIVE_PORTS)
                    & net["dest_ip"].map(is_internal).astype(bool)]
        for (ip, port), rows in risky.groupby(["source_ip", "dest_port"], sort=False):
            add("risky_inbound", "Medium", rows,
                f"External IP {ip} reached {SENSITIVE_PORTS[port]} (port {port}) on "
                f"{names(rows['dest_ip'])}.", ip, names(rows["dest_ip"]))

    # ---------------- Threat intelligence ----------------
    for entry in intel.drop_duplicates("ip").itertuples():
        rows = ev[(ev["source_ip"] == entry.ip) | (ev["dest_ip"] == entry.ip)]
        if rows.empty:
            continue
        severity = "High" if entry.confidence >= 90 else "Medium" if entry.confidence >= 70 else "Low"
        add("threat_intel", severity, rows,
            f"{entry.ip} is listed as '{entry.threat_type}' ({entry.confidence}% confidence) "
            f"and appears in {len(rows)} event(s).", entry.ip)

    # ---------------- Severity and country of every event ----------------
    rank = pd.Series(0, index=ev.index)
    rank[ev["event_type"] == "login_failed"] = 1
    rank[ev["status"].isin(["blocked", "denied", "dropped"])] = 1
    for kind, severity in SYSTEM_RULES.items():
        rank[ev["event_type"] == kind] = SEVERITY_RANK[severity]
    for alert in alerts:
        ids = alert["event_ids"]
        rank.loc[ids] = rank.loc[ids].clip(lower=SEVERITY_RANK[alert["severity"]])
    by_rank = {v: k for k, v in SEVERITY_RANK.items()}
    ev["severity"] = rank.map(by_rank).astype("object")

    known = dict(ip_countries)
    known.update({r.ip: r.country for r in intel.itertuples() if r.country})

    def country_of(row_country, src, dst):
        if row_country:
            return row_country
        for ip in (src, dst):
            if is_external(ip):
                return known.get(ip, "Unknown")
        return "Internal" if is_internal(src) or is_internal(dst) else "Unknown"

    ev["country"] = pd.Series(
        [country_of(c, s, d) for c, s, d in zip(ev["country"], ev["source_ip"], ev["dest_ip"])],
        index=ev.index, dtype="object")

    table = pd.DataFrame(alerts, columns=ALERT_COLUMNS)
    if len(table):
        table["rank"] = table["severity"].map(SEVERITY_RANK)
        table = table.sort_values(["rank", "last_seen"], ascending=False).drop(columns="rank")
    else:
        table["first_seen"] = pd.to_datetime(table["first_seen"])
        table["last_seen"] = pd.to_datetime(table["last_seen"])
    return ev, table.reset_index(drop=True)
