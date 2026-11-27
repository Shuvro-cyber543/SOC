"""About Project page."""

import streamlit as st

from .. import __version__, incident_manager
from ..components import header, section, table, esc
from ..threat_detector import RULES


def render(data, events, alerts, found):
    header("About Project", "MiniSOC - Security Operations Center Monitoring and Threat Detection System",
           data["label"])
    st.markdown(f"""
**MiniSOC {__version__}** is a training project that shows the basic work of a SOC analyst:
collect logs, detect threats, prioritise alerts and manage incidents.

> **Important:** this is a simulation. The bundled data is invented. The application does **not**
> monitor your computer or any real network. CPU and memory readings are simulated, and the event
> feed replays stored records.

**How data flows:** CSV logs → common event table → detection rules → alerts → incidents → your decision

**Suggested exercise**
1. Open **Dashboard Overview** and find the Critical alerts.
2. In **Security Alerts**, read the evidence for the successful login after a password attack.
3. In **Threat Intelligence**, look up the attacking IP.
4. In **Incident Management**, set the incident to *Investigating* and write your notes.
5. Press **Generate sample events** and see what is new.

**Built with** Python, Streamlit, Pandas and Plotly. Map outline: Natural Earth via the
world-atlas package. No API keys or accounts are needed.
""")
    section("Detection rules")
    table(["Rule", "MITRE ATT&CK", "Recommended response"],
          [[esc(title), esc(mitre), esc(advice)] for title, mitre, advice in RULES.values()])
    section("Limitations")
    st.markdown("- Rules use fixed thresholds, so real environments would see false alarms and misses.\n"
                "- Country lookup only knows the bundled sample addresses (or a `country` column).\n"
                "- Uploaded files are held in memory and disappear when the app closes.\n"
                "- There is no user login. Run it only on your own computer.")
    section("Reset saved incident decisions")
    sure = st.checkbox("I want to delete all saved statuses and notes")
    if st.button("Delete saved decisions", disabled=not sure):
        incident_manager.save_state({})
        st.success("Saved statuses and notes were deleted.")
