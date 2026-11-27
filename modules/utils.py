"""Small helper functions."""

import ipaddress

INTERNAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
              "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")
]


def parse_ip(value):
    """Return an ip_address object, or None if the text is not a valid IP."""
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def is_internal(value) -> bool:
    """True for private/loopback addresses (your own network)."""
    ip = parse_ip(value)
    if ip is None:
        return False
    return any(ip.version == net.version and ip in net for net in INTERNAL_NETWORKS)


def is_external(value) -> bool:
    """True for a valid IP address that is not part of the internal network."""
    return parse_ip(value) is not None and not is_internal(value)


def human_bytes(num: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(num) < 1024:
            return f"{num:,.0f} {unit}" if unit == "B" else f"{num:,.1f} {unit}"
        num /= 1024
    return f"{num:,.2f} TB"


def csv_safe(df):
    """Neutralise spreadsheet formulas before a table is exported to CSV."""
    out = df.copy()
    for column in out.columns:
        out[column] = out[column].map(
            lambda v: "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v
        )
    return out
