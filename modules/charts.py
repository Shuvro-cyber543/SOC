"""Plotly charts with a consistent dark style."""

import json
from functools import lru_cache

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from .constants import COUNTRY_COORDS, DATA_DIR, HQ_COORDS, HQ_NAME, SEVERITIES, SEVERITY_COLORS, SEVERITY_RANK
from .network_monitor import time_step, traffic_over_time

TEXT, GRID = "#a9bcd6", "rgba(120,150,190,.14)"


def style(fig: go.Figure, height: int = 320) -> go.Figure:
    fig.update_layout(height=height, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color=TEXT, size=12), margin=dict(l=8, r=8, t=28, b=8),
                      legend=dict(orientation="h", y=1.12, x=0, title_text=""),
                      hoverlabel=dict(bgcolor="#0f1a2b", font_color="#eaf3ff"))
    fig.update_xaxes(gridcolor=GRID, zeroline=False, title_text="", automargin=True)
    fig.update_yaxes(gridcolor=GRID, zeroline=False, automargin=True)
    return fig


def show(fig: go.Figure, key: str) -> None:
    st.plotly_chart(fig, theme=None, key=key, config={"displaylogo": False})


def events_over_time(events: pd.DataFrame) -> go.Figure:
    step = time_step(events["timestamp"])
    counts = (events.groupby([events["timestamp"].dt.floor(step), "severity"]).size()
              .unstack(fill_value=0))
    fig = go.Figure()
    for severity in reversed(SEVERITIES):
        if severity in counts:
            fig.add_bar(x=counts.index, y=counts[severity], name=severity,
                        marker_color=SEVERITY_COLORS[severity])
    fig.update_layout(barmode="stack", bargap=0.15)
    return style(fig)


def severity_donut(alerts: pd.DataFrame) -> go.Figure:
    counts = alerts["severity"].value_counts()
    labels = [s for s in SEVERITIES if s in counts]
    fig = go.Figure(go.Pie(labels=labels, values=[counts[s] for s in labels], hole=0.68, sort=False,
                           marker=dict(colors=[SEVERITY_COLORS[s] for s in labels],
                                       line=dict(color="#0a1120", width=3)),
                           textinfo="value"))
    fig.add_annotation(text=f"<b>{len(alerts)}</b><br>alerts", showarrow=False,
                       font=dict(size=18, color="#eaf3ff"))
    return style(fig)


def ranked_bar(series: pd.Series, colour: str = "#22d3ee", height: int = 320, unit: str = "") -> go.Figure:
    series = series.sort_values().tail(10)
    fig = go.Figure(go.Bar(x=series.values, y=[str(i) for i in series.index], orientation="h",
                           marker_color=colour, text=series.values, textposition="auto", textangle=0,
                           hovertemplate="%{y}: %{x} " + unit + "<extra></extra>"))
    fig.update_yaxes(type="category")
    return style(fig, height)


def traffic(net: pd.DataFrame, height: int = 320) -> go.Figure:
    data = traffic_over_time(net)
    fig = go.Figure()
    for column, label, colour in (("inbound", "Incoming", "#22d3ee"), ("outbound", "Outgoing", "#a78bfa"),
                                  ("internal", "Internal", "#34d399")):
        if column in data:
            fig.add_scatter(x=data.index, y=data[column].round(2), name=label, mode="lines",
                            line=dict(color=colour, width=2), fill="tozeroy")
    fig.update_yaxes(title_text="MB", type="linear")
    return style(fig, height)


@lru_cache(maxsize=1)
def _land():
    rings = json.loads((DATA_DIR / "world_land.json").read_text(encoding="utf-8"))
    xs, ys = [], []
    for ring in rings:
        xs += [p[0] for p in ring] + [None]
        ys += [p[1] for p in ring] + [None]
    return xs, ys


def _arc(lat1, lon1, lat2, lon2, steps=30):
    """A curved line between two points (decorative, not a real network route)."""
    lift = min(28, abs(lon2 - lon1) * 0.18 + 4)
    points = [i / steps for i in range(steps + 1)]
    return ([lon1 + (lon2 - lon1) * t for t in points],
            [lat1 + (lat2 - lat1) * t + lift * 4 * t * (1 - t) for t in points])


def threat_map(events: pd.DataFrame, height: int = 460) -> go.Figure:
    """World map of countries that produced events rated Low or worse."""
    xs, ys = _land()
    fig = go.Figure(go.Scatter(x=xs, y=ys, mode="lines", fill="toself", fillcolor="#142844",
                               line=dict(color="#2b4a75", width=0.7), hoverinfo="skip"))
    bad = events[(events["severity"] != "Info") & events["country"].isin(COUNTRY_COORDS)]
    if len(bad):
        grouped = bad.assign(rank=bad["severity"].map(SEVERITY_RANK)).groupby("country").agg(
            events=("rank", "size"), rank=("rank", "max"), ips=("source_ip", "nunique"))
        names = {v: k for k, v in SEVERITY_RANK.items()}
        hq_lat, hq_lon = HQ_COORDS
        for country, row in grouped.iterrows():
            lat, lon = COUNTRY_COORDS[country]
            if row["rank"] >= 2 and (lat, lon) != HQ_COORDS:
                ax, ay = _arc(lat, lon, hq_lat, hq_lon)
                fig.add_scatter(x=ax, y=ay, mode="lines", hoverinfo="skip", opacity=0.55,
                                line=dict(color=SEVERITY_COLORS[names[row["rank"]]], width=1.4, dash="dot"))
        lats = [COUNTRY_COORDS[c][0] for c in grouped.index]
        lons = [COUNTRY_COORDS[c][1] for c in grouped.index]
        sizes = [min(36, 9 + 3.2 * n ** 0.5) for n in grouped["events"]]
        colours = [SEVERITY_COLORS[names[r]] for r in grouped["rank"]]
        fig.add_scatter(x=lons, y=lats, mode="markers", hoverinfo="skip",
                        marker=dict(size=[s * 1.8 for s in sizes], color=colours, opacity=0.18))
        fig.add_scatter(x=lons, y=lats, mode="markers",
                        marker=dict(size=sizes, color=colours, line=dict(color="#fff", width=0.8)),
                        customdata=[[c, names[r.rank_], r.events, r.ips] for c, r in
                                    zip(grouped.index, grouped.rename(columns={"rank": "rank_"}).itertuples())],
                        hovertemplate="<b>%{customdata[0]}</b><br>Highest severity: %{customdata[1]}<br>"
                                      "Events: %{customdata[2]}<br>Source IPs: %{customdata[3]}<extra></extra>")
    fig.add_scatter(x=[HQ_COORDS[1]], y=[HQ_COORDS[0]], mode="markers",
                    marker=dict(size=14, symbol="diamond", color="#34d399", line=dict(color="#fff", width=1)),
                    hovertemplate=HQ_NAME + "<extra></extra>")
    style(fig, height)
    fig.update_layout(showlegend=False, margin=dict(l=0, r=0, t=0, b=0), dragmode="pan")
    fig.update_xaxes(visible=False, range=[-180, 180], constrain="domain")
    fig.update_yaxes(visible=False, range=[-60, 88], scaleanchor="x", scaleratio=1.15, constrain="domain")
    return fig
