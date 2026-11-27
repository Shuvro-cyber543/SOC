"""Create SIMULATED security events.

Used by the "Generate sample events" button and by tools that rebuild the CSV files.
Only reserved documentation IP ranges (192.0.2.x, 198.51.100.x, 203.0.113.x) are used
for "external" addresses, so no real system is ever referenced.
"""

import random
from datetime import datetime, timedelta

import pandas as pd

from .log_analyzer import empty_events, normalise

USERS = ["a.rahman", "n.akter", "s.hossain", "r.karim", "f.ahmed", "m.islam", "t.chowdhury", "j.smith"]
SERVERS = {"DC-01": "10.0.1.10", "WEB-01": "10.0.1.20", "DB-01": "10.0.1.30", "FILE-01": "10.0.1.40",
           "VPN-01": "10.0.1.50"}
ATTACKERS = ["203.0.113.45", "198.51.100.23", "192.0.2.77", "203.0.113.99", "192.0.2.200",
             "198.51.100.88", "203.0.113.150"]

SCENARIOS = {
    "random": "Random mix",
    "brute_force": "Brute-force attack",
    "compromise": "Account compromise",
    "password_spray": "Password spraying",
    "port_scan": "Port scan",
    "malware": "Malware outbreak",
    "normal": "Normal activity only",
}


def auth(ts, user, ip, host, ok, service="ssh"):
    result = "Accepted" if ok else "Failed"
    return dict(timestamp=ts, log_type="auth", event_type="login_success" if ok else "login_failed",
                username=user, source_ip=ip, host=host, protocol=service,
                status="success" if ok else "failed",
                message=f"{result} password for {user} from {ip} via {service}")


def system(ts, host, event_type, user, message, ip=""):
    return dict(timestamp=ts, log_type="system", event_type=event_type, username=user,
                source_ip=ip, host=host, message=message)


def network(ts, src, dst, port, size, direction, blocked=False, protocol="TCP"):
    if port == 53:
        protocol = "UDP"
    return dict(timestamp=ts, log_type="network", source_ip=src, dest_ip=dst, dest_port=port,
                protocol=protocol, direction=direction, bytes=size,
                event_type="connection_blocked" if blocked else "connection",
                status="blocked" if blocked else "allowed",
                message=f"{direction} {protocol} {src} -> {dst}:{port} "
                        f"{'blocked' if blocked else 'allowed'}")


def normal_activity(start, seconds, count, rng):
    rows = []
    for _ in range(count):
        ts = start + timedelta(seconds=rng.uniform(0, seconds))
        user = rng.choice(USERS)
        host, host_ip = rng.choice(list(SERVERS.items()))
        client = f"10.0.2.{10 + USERS.index(user)}"
        pick = rng.random()
        if pick < 0.30:
            rows.append(auth(ts, user, client, host, rng.random() > 0.05, rng.choice(["ssh", "rdp", "web"])))
        elif pick < 0.36:
            kind, text = rng.choice([("service_start", "Scheduled backup service started"),
                                     ("software_update", "Security updates installed"),
                                     ("system_error", "Disk latency warning"),
                                     ("logout", "User session closed")])
            rows.append(system(ts, host, kind, user, text))
        elif pick < 0.62:
            rows.append(network(ts, f"198.51.100.{rng.randint(1, 9)}", host_ip if host == "WEB-01" else "10.0.1.20",
                                443, rng.randint(2_000, 400_000), "inbound"))
        elif pick < 0.88:
            rows.append(network(ts, client, f"192.0.2.{rng.randint(1, 20)}", rng.choice([443, 443, 80, 53]),
                                rng.randint(1_000, 900_000), "outbound"))
        elif pick < 0.97:
            rows.append(network(ts, client, host_ip, rng.choice([445, 389, 22, 3306]),
                                rng.randint(500, 200_000), "internal"))
        else:
            rows.append(network(ts, f"203.0.113.{rng.randint(200, 240)}", "10.0.1.20",
                                rng.choice([22, 23, 445, 3389]), rng.randint(60, 400), "inbound", True))
    return rows


def brute_force(start, rng, ip, host="VPN-01", user="admin", attempts=14):
    return [auth(start + timedelta(seconds=9 * i + rng.randint(0, 5)), user, ip, host, False)
            for i in range(attempts)]


def compromise(start, rng, ip):
    rows = brute_force(start, rng, ip, "FILE-01", "admin", 18)
    t = start + timedelta(minutes=3, seconds=20)
    rows.append(auth(t, "admin", ip, "FILE-01", True))
    rows.append(system(t + timedelta(seconds=40), "FILE-01", "privilege_escalation", "admin",
                       "User admin added to the Administrators group", ip))
    rows.append(system(t + timedelta(seconds=70), "FILE-01", "user_created", "admin",
                       "New local account 'helpdesk2' created", ip))
    rows.append(system(t + timedelta(seconds=150), "FILE-01", "audit_log_cleared", "admin",
                       "Security audit log was cleared", ip))
    rows += [network(t + timedelta(seconds=160 + 25 * i), SERVERS["FILE-01"], ip, 443,
                     rng.randint(14_000_000, 22_000_000), "outbound") for i in range(5)]
    return rows


def password_spray(start, rng, ip):
    return [auth(start + timedelta(seconds=20 * i + rng.randint(0, 8)), user, ip, "VPN-01", False, "web")
            for i, user in enumerate(USERS)]


def port_scan(start, rng, ip):
    ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 1521, 3306, 3389,
             5432, 5900, 8080, 8443]
    return [network(start + timedelta(seconds=3 * i), ip, "10.0.1.20", port, rng.randint(60, 120),
                    "inbound", blocked=port not in (80, 443)) for i, port in enumerate(ports)]


def malware(start, rng, ip, host="WS-07", client="10.0.2.17"):
    rows = [system(start, host, "malware_detected", "t.chowdhury",
                   "Antivirus flagged Trojan.SimulatedSample in a downloaded file"),
            system(start + timedelta(seconds=45), host, "security_service_stopped", "SYSTEM",
                   "Endpoint protection service stopped unexpectedly")]
    rows += [network(start + timedelta(minutes=1, seconds=40 * i), client, ip, 4444,
                     rng.randint(1_500, 9_000), "outbound") for i in range(6)]
    return rows


def generate(scenario: str = "random", now: datetime | None = None, seed: int | None = None) -> pd.DataFrame:
    """Return new simulated events that happened during the last few minutes."""
    rng = random.Random(seed)
    now = (now or datetime.now()).replace(microsecond=0)
    if scenario == "random":
        scenario = rng.choice([s for s in SCENARIOS if s != "random"])
    start = now - timedelta(minutes=6)
    ip = rng.choice(ATTACKERS)
    rows = normal_activity(start, 355, rng.randint(25, 45), rng)
    builder = {"brute_force": brute_force, "compromise": compromise, "password_spray": password_spray,
               "port_scan": port_scan, "malware": malware}.get(scenario)
    if builder:
        rows += builder(start, rng, ip)
    if not rows:
        return empty_events()
    frame = pd.DataFrame(rows)
    frame["timestamp"] = frame["timestamp"].map(lambda t: min(t.replace(microsecond=0), now))
    return normalise(frame, "system")
