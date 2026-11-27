"""Reusable HTML building blocks. All data is escaped before it is displayed."""

from html import escape

import streamlit as st

from .constants import SEVERITY_COLORS


def html(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def esc(value) -> str:
    """Escape text for HTML and stop Markdown from interpreting it."""
    text = escape(" ".join(str(value).split()))
    for char in "\\`*_[]~$|":
        text = text.replace(char, f"&#{ord(char)};")
    return text.replace("://", "&#58;//").replace("www.", "www&#46;")


def header(title: str, subtitle: str, dataset: str) -> None:
    html('<div class="soc-head"><div class="radar"></div>'
         f'<div><h1>{esc(title)}</h1><p>{esc(subtitle)}</p></div>'
         '<div class="right"><span class="pill"><span class="dot"></span>ENGINE ACTIVE</span>'
         f'<span class="pill sim">{esc(dataset)}</span></div></div>')


def section(title: str, note: str = "") -> None:
    html(f'<div class="section">{esc(title)} <small>{esc(note)}</small></div>')


def cards(items) -> None:
    """items: list of (label, value, colour, note, alarm)."""
    parts = []
    for label, value, colour, note, alarm in items:
        shown = f"{value:,}" if isinstance(value, int) else esc(value)
        parts.append(f'<div class="card{" alarm" if alarm else ""}" style="--c:{colour}">'
                     f'<div class="label">{esc(label)}</div><div class="value">{shown}</div>'
                     f'<div class="note">{esc(note)}</div></div>')
    html(f'<div class="cards">{"".join(parts)}</div>')


def badge(severity: str) -> str:
    colour = SEVERITY_COLORS.get(severity, "#64748b")
    return f'<span class="badge" style="--c:{colour}">{esc(severity)}</span>'


def table(headers, rows) -> None:
    """rows contain ready-made HTML cells (use esc() or badge())."""
    if not rows:
        st.info("Nothing to show for the current filters.")
        return
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    html(f'<div class="table-wrap"><table class="soc"><thead><tr>{head}</tr></thead>'
         f"<tbody>{body}</tbody></table></div>")


def alert_table(alerts, limit: int = 12) -> None:
    table(["Severity", "Last seen", "Alert", "Source / entity", "Events"],
          [[badge(a.severity), esc(f"{a.last_seen:%d %b %H:%M}"), esc(a.title),
            esc(a.source_ip or a.target), str(a.event_count)]
           for a in alerts.head(limit).itertuples()])


def timeline(alerts, limit: int = 15) -> None:
    if alerts.empty:
        st.info("No incidents in the current selection.")
        return
    items = []
    for a in alerts.sort_values("first_seen", ascending=False).head(limit).itertuples():
        items.append(f'<div class="item" style="--c:{SEVERITY_COLORS[a.severity]}">'
                     f'<div class="when">{a.first_seen:%d %b %Y, %H:%M:%S}</div>'
                     f'<div class="what">{badge(a.severity)} {esc(a.title)} &middot; '
                     f"{esc(a.source_ip or a.target)}</div></div>")
    html(f'<div class="timeline">{"".join(items)}</div>')


def event_table(events, height: int = 420) -> None:
    columns = ["timestamp", "severity", "log_type", "event_type", "username", "source_ip", "dest_ip",
               "dest_port", "host", "country", "message"]
    view = events.sort_values("timestamp", ascending=False)[columns]
    if len(view) > 2000:
        st.caption(f"Showing the newest 2,000 of {len(view):,} matching events.")
        view = view.head(2000)
    st.dataframe(view, hide_index=True, height=height, column_config={
        "timestamp": st.column_config.DatetimeColumn("Time", format="YYYY-MM-DD HH:mm:ss")})
