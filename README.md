<h1 align="center">🛡️ MiniSOC – Security Operations Center Monitoring &amp; Threat Detection System</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Technologies-Streamlit%20%7C%20Pandas%20%7C%20Plotly%20%7C%20CSS-0ea5c6" alt="Technologies">
  <img src="https://img.shields.io/badge/Data-Simulated-yellow" alt="Simulated data">
  <img src="https://img.shields.io/badge/Status-Completed-brightgreen" alt="Status">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License">
</p>

<p align="center">
  <img src="assets/banner.png" alt="MiniSOC banner" width="900">
</p>

## 📖 Overview

**MiniSOC** is a beginner-friendly **Security Operations Center (SOC) analyst simulation** built with Python.
It reads authentication, system and network logs, applies **17 detection rules**, raises alerts, groups them
into incidents and lets you investigate them in a dark, interactive dashboard.

It is an academic project for CSE students and entry-level SOC learners. It works **offline**, with no API keys,
accounts or paid services.

> ⚠️ **All monitoring data and attack events are SIMULATED.** MiniSOC does not monitor a real computer or network.

---

## 🎬 Live Demo

<p align="center">
  <img src="media/demo.gif" alt="MiniSOC dashboard demonstration" width="900">
</p>

<p align="center">
  <a href="media/demo.mp4"><img src="media/video_thumbnail.png" alt="Watch the demo video" width="600"></a><br>
  <b><a href="media/demo.mp4">▶ Watch the full demo video (MP4, 77 seconds, no sound)</a></b>
</p>

---

## 🚀 Features

### 📊 SOC Dashboard
- Total events and **Critical / High / Medium / Low** alert counters
- Animated radar and status indicators, live-style event feed
- World attack map, attack statistics, event timeline and incident panel

### 🔍 Log Analysis
- Repeated failed logins, **brute force**, password spraying and distributed attacks
- Successful login after an attack, off-hours external logins
- Upload your own CSV logs and tune the rule thresholds

### 🌐 Threat Detection
- Matching against a sample threat intelligence list
- IP address lookup with related alerts and events
- Port scans, large outbound transfers and suspicious ports

### 🚨 Incident Management
- Automatic grouping of alerts into incidents with severity levels
- **Open → Investigating → Resolved**, with saved analyst notes
- Resolved incidents reopen when new activity arrives

### 📡 Network Monitoring
- Simulated incoming, outgoing and internal traffic
- Suspicious connections, top ports, talkers and protocols

---

## ✨ Screenshots

### 🖥️ Dashboard Overview
<p align="center"><img src="media/dashboard.png" alt="Dashboard overview" width="900"></p>

### 🗺️ World Attack Map
<p align="center"><img src="media/world_map.png" alt="World attack map (simulated)" width="900"></p>

### 🚨 Security Alerts
| Alert queue | Investigating an alert |
|:---:|:---:|
| ![Security alerts](media/alerts.png) | ![Alert investigation](media/alerts.gif) |
| **Recent alerts and timeline** | **Network monitoring** |
| ![Recent alerts](media/recent_alerts.png) | ![Network monitoring](media/network.png) |

### 🌐 Threat Detection
| Matched suspicious IPs | IP lookup demo |
|:---:|:---:|
| ![Threat detection](media/threat_detection.png) | ![IP lookup](media/threat_detection.gif) |

### 🔍 Log Analysis
| Failed login analysis | CSV upload demo |
|:---:|:---:|
| ![Log analysis](media/log_analysis.png) | ![CSV upload](media/log_analysis.gif) |

### 📋 Incident Management
| Incident register | Updating a status |
|:---:|:---:|
| ![Incident management](media/incident_management.png) | ![Status update](media/incident_management.gif) |

### 📡 Network Activity
<p align="center"><img src="media/network.gif" alt="Network monitoring demonstration" width="900"></p>

---

## 🛠️ Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3 |
| Dashboard | Streamlit |
| Log analysis | Pandas |
| Charts and map | Plotly |
| Styling | CSS and a little HTML |
| Storage | CSV files, JSON for incident status |

---

## 📋 Requirements

- Windows 10 or 11
- [Python 3.10 or newer](https://www.python.org/downloads/) (tick **Add python.exe to PATH**)
- Visual Studio Code (optional)
- Internet for the first installation only

## ⚙️ Installation and Run

### Easiest: double-click
1. Download the repository (**Code → Download ZIP**) and **Extract All**, or clone it.
2. Double-click **`run.bat`**.

It checks Python, creates a virtual environment, installs the requirements, starts Streamlit and opens
<http://localhost:8501>. Press `Ctrl + C` in the window to stop.

### Visual Studio Code
1. **File → Open Folder…** and choose the project folder.
2. Press **Ctrl + Shift + B** to run `run.bat`.
3. Optional debugging: install the *Python* extension, select the `.venv` interpreter and press **F5**.

### Manual commands
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

### Tests
```bash
.venv\Scripts\python -m unittest discover tests -v
```

---

## 🧪 5-Minute Investigation Exercise

1. Find the **Critical** alerts on the dashboard.
2. Open *Successful login after password attack* in **Security Alerts**. Which account was used?
3. Look up `203.0.113.45` in **Threat Intelligence**. What happened after the login?
4. Mark the incident **Investigating** and write your findings.
5. Upload `sample_uploads/test_auth_log.csv` in **Log Analyzer**.

More in the [User Guide](docs/USER_GUIDE.md) and [Detection Rules](docs/DETECTION_RULES.md).

---

## 🗂️ Project Structure

```
MiniSOC/
├── app.py                     # entry point
├── run.bat                    # one-click start for Windows
├── requirements.txt
├── README.md
├── LICENSE
├── modules/
│   ├── log_analyzer.py        # reads and cleans logs
│   ├── threat_detector.py     # detection rules
│   ├── incident_manager.py    # incidents and saved status
│   ├── network_monitor.py     # traffic statistics
│   ├── generator.py           # simulated events
│   ├── state.py  charts.py  components.py  theme.py  constants.py  utils.py
│   └── views/                 # one file per dashboard page
├── data/
│   ├── authentication_logs.csv
│   ├── network_logs.csv
│   ├── system_logs.csv
│   ├── threat_intelligence.csv
│   ├── security_incidents.csv
│   ├── ip_locations.csv
│   └── world_land.json        # offline map outline
├── assets/                    # logo, banner, style.css
├── media/                     # screenshots, GIFs, demo video
├── docs/                      # guides
├── sample_uploads/            # practice CSV
└── tests/                     # automated tests
```

---

## 🔮 Future Improvements
- Read real Windows Event Log and Linux syslog exports
- Store events and incidents in SQLite
- User login with analyst roles
- Machine-learning based anomaly detection
- Email notifications and PDF incident reports

## ⚠️ Limitations
Fixed rule thresholds cause false alarms and misses. Simulated IPs use reserved documentation ranges and their
countries are fictional. CPU and memory readings are simulated. The event feed replays stored records.
This is not a replacement for a real SIEM.

---



## 📊 Project Status
✅ Completed – Version 1.0.0

## 👤 Author and Academic Information

| | |
|---|---|
| **Author** | Shuvr0 Chakraborty |
| **Department** | Computer Science and Engineering (CSE) |
| **University** | American International University Bangladesh |


<p align="center"><img src="media/footer.svg" alt="Thanks for visiting" width="900"></p>
