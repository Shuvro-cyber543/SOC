"""MiniSOC - Security Operations Center Monitoring & Threat Detection System.

Start with run.bat (Windows) or:   python -m streamlit run app.py
"""

from functools import partial

import streamlit as st

st.set_page_config(page_title="MiniSOC", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

from modules import state  # noqa: E402  (page config must come first)
from modules.constants import BASE_DIR  # noqa: E402
from modules.theme import CSS  # noqa: E402
from modules.views import (about, alerts, incident_management, log_analysis,  # noqa: E402
                           network, overview, threat_intel)

st.markdown(CSS, unsafe_allow_html=True)
state.init()
st.logo(str(BASE_DIR / "assets" / "logo.svg"), size="large")

PAGES = [
    (overview, "Dashboard Overview", ":material/dashboard:", "overview"),
    (alerts, "Security Alerts", ":material/notification_important:", "alerts"),
    (log_analysis, "Log Analyzer", ":material/manage_search:", "log-analyzer"),
    (threat_intel, "Threat Intelligence", ":material/public:", "threat-intelligence"),
    (incident_management, "Incident Management", ":material/assignment:", "incidents"),
    (network, "Network Monitoring", ":material/lan:", "network"),
    (about, "About Project", ":material/info:", "about"),
]


def show(view):
    data = st.session_state.view_data
    view.render(data, *st.session_state.view_filtered)


navigation = st.navigation([
    st.Page(partial(show, view), title=title, icon=icon, url_path=path, default=view is overview)
    for view, title, icon, path in PAGES
])

data = state.context()
filters = state.sidebar(data)
st.session_state.view_data = data
st.session_state.view_filtered = state.apply_filters(data, filters)

if st.session_state.get("flash"):
    st.toast(st.session_state.pop("flash"))

navigation.run()
