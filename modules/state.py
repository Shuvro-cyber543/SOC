"""Everything the dashboard remembers while it is open, plus the shared filters."""

from datetime import time

import pandas as pd
import streamlit as st

from . import generator, incident_manager, log_analyzer, threat_detector
from .constants import SEVERITIES

SAMPLE_LABEL = "SIMULATED DATA"
DEFAULT_FILTERS = {"f_from": None, "f_to": None, "f_t1": time(0, 0), "f_t2": time(23, 59),
                   "f_sev": [], "f_type": [], "f_ip": ""}


def init() -> None:
    defaults = {"generated": [], "upload": None, "settings": threat_detector.Settings(), "version": 0,
                "cache": None}
    for key, value in {**defaults, **DEFAULT_FILTERS}.items():
        st.session_state.setdefault(key, value)


def changed() -> None:
    st.session_state.version += 1


def context() -> dict:
    """The analysed data for the active data source (recalculated only when it changes)."""
    s = st.session_state
    stamp = (s.version, pd.Timestamp.now().date())
    if s.cache is None or s.cache["stamp"] != stamp:
        events, intel, history, countries = log_analyzer.load_sample()
        if s.upload:
            events, history = s.upload["events"], None
            dataset, label = s.upload["id"], "UPLOADED FILE"
        else:
            if s.generated:
                events = pd.concat([events, *s.generated], ignore_index=True)
            dataset, label = "sample", SAMPLE_LABEL
        analysed, alerts = threat_detector.analyse(events, intel, countries, s.settings)
        s.cache = dict(stamp=stamp, events=analysed, alerts=alerts, intel=intel, history=history,
                       dataset=dataset, label=label)
    data = dict(s.cache)
    data["incidents"] = incident_manager.build_incidents(data["alerts"], data["dataset"], data["history"])
    return data


def add_generated() -> None:
    scenario = st.session_state.get("scenario", "random")
    batch = generator.generate(scenario)
    st.session_state.generated.append(batch)
    changed()
    st.session_state.flash = (f"Added {len(batch)} simulated events "
                              f"({generator.SCENARIOS[scenario].lower()}).")


def reset_sample() -> None:
    st.session_state.generated = []
    st.session_state.upload = None
    changed()
    st.session_state.flash = "Restored the original sample data."


def clear_filters() -> None:
    st.session_state.update(DEFAULT_FILTERS)


def sidebar(data: dict) -> dict:
    """Draw the data controls and filters. Returns the chosen filter values."""
    if st.session_state.pop("reset_filters", False):
        clear_filters()
    with st.sidebar:
        st.markdown("**Simulation controls**")
        uploaded = st.session_state.upload is not None
        if uploaded:
            st.caption(f"Analysing: {st.session_state.upload['name']}")
        st.selectbox("Scenario", list(generator.SCENARIOS), key="scenario",
                     format_func=generator.SCENARIOS.get, disabled=uploaded)
        st.button("⚡ Generate sample events", on_click=add_generated, width="stretch",
                  type="primary", disabled=uploaded)
        left, right = st.columns(2)
        left.button("🔄 Refresh", width="stretch", on_click=changed)
        right.button("↩ Reset data", width="stretch", on_click=reset_sample,
                     help="Remove generated events and uploaded files")

        with st.expander("🔎 Filters", expanded=True):
            c1, c2 = st.columns(2)
            start = c1.date_input("From date", key="f_from", value=None)
            end = c2.date_input("To date", value=None, key="f_to")
            c1, c2 = st.columns(2)
            t1 = c1.time_input("From time", key="f_t1")
            t2 = c2.time_input("To time", key="f_t2")
            severity = st.multiselect("Severity", SEVERITIES, key="f_sev", placeholder="All")
            options = sorted(set(data["events"]["event_type"]) | set(st.session_state.get("f_type", [])))
            kinds = st.multiselect("Event type", options, key="f_type", placeholder="All")
            ip = st.text_input("IP address contains", key="f_ip", placeholder="e.g. 203.0.113")
            st.button("Clear filters", on_click=clear_filters, width="stretch")
        st.caption("Training project. It does not monitor your computer or network.")
    return dict(start=start, end=end, t1=t1, t2=t2, severity=severity, kinds=kinds, ip=ip.strip())


def _event_mask(events: pd.DataFrame, f: dict) -> pd.Series:
    """Date, time of day, event type and IP filters (severity is handled by the caller)."""
    mask = pd.Series(True, index=events.index)
    stamps = events["timestamp"]
    if f["start"]:
        mask &= stamps >= pd.Timestamp(f["start"])
    if f["end"]:
        mask &= stamps < pd.Timestamp(f["end"]) + pd.Timedelta(days=1)
    if f["t1"] != time(0, 0) or f["t2"] != time(23, 59):
        minute = stamps.dt.hour * 60 + stamps.dt.minute
        a, b = (t.hour * 60 + t.minute for t in (f["t1"], f["t2"]))
        # "22:00 to 06:00" wraps around midnight
        mask &= minute.between(a, b) if a <= b else (minute >= a) | (minute <= b)
    if f["kinds"]:
        mask &= events["event_type"].isin(f["kinds"])
    if f["ip"]:
        mask &= (events["source_ip"].str.contains(f["ip"], regex=False)
                 | events["dest_ip"].str.contains(f["ip"], regex=False))
    return mask.astype(bool)


def apply_filters(data: dict, f: dict):
    """Return (events, alerts, incidents) that match the sidebar filters."""
    events, alerts, found = data["events"], data["alerts"], data["incidents"]
    mask = _event_mask(events, f)
    matching = set(events.loc[mask, "event_id"])
    shown_events = events[mask & events["severity"].isin(f["severity"])] if f["severity"] else events[mask]

    keep = alerts["event_ids"].map(lambda ids: any(i in matching for i in ids)).astype(bool)
    if f["severity"]:
        keep &= alerts["severity"].isin(f["severity"])
    shown_alerts = alerts[keep]

    ids = set(shown_alerts["alert_id"])
    keep = found["alert_ids"].map(lambda a: bool(ids & set(a))).astype(bool)
    # Historical records have no events, so filter them on their own fields
    old = found["origin"] == "Historical record"
    if old.any() and not f["kinds"]:
        h = found[old]
        ok = pd.Series(True, index=h.index)
        if f["start"]:
            ok &= h["first_seen"] >= pd.Timestamp(f["start"])
        if f["end"]:
            ok &= h["first_seen"] < pd.Timestamp(f["end"]) + pd.Timedelta(days=1)
        a, b = (t.hour * 60 + t.minute for t in (f["t1"], f["t2"]))
        minute = h["first_seen"].dt.hour * 60 + h["first_seen"].dt.minute
        ok &= minute.between(a, b) if a <= b else (minute >= a) | (minute <= b)
        if f["severity"]:
            ok &= h["severity"].isin(f["severity"])
        if f["ip"]:
            ok &= h["entity"].str.contains(f["ip"], regex=False)
        keep.loc[h.index] = ok
    return shown_events, shown_alerts, found[keep]
