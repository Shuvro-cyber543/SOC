"""Shared constants used by the detection engine and the dashboard."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
STATE_FILE = DATA_DIR / "state" / "incident_status.json"

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
SEVERITY_COLORS = {
    "Critical": "#ff3b5c",
    "High": "#ff8a3d",
    "Medium": "#ffd23f",
    "Low": "#38bdf8",
    "Info": "#64748b",
}
STATUSES = ["Open", "Investigating", "Resolved"]

# The fictional SOC location used as the destination on the threat map.
HQ_NAME = "MiniSOC HQ (simulated)"
HQ_COORDS = (23.8, 90.4)  # latitude, longitude

# Approximate country centre points for the threat map.
COUNTRY_COORDS = {
    "Argentina": (-34.6, -64.0), "Australia": (-25.3, 133.8),
    "Bangladesh": (23.8, 90.4), "Brazil": (-10.8, -52.9),
    "Canada": (56.1, -106.3), "China": (35.9, 104.2),
    "Egypt": (26.8, 30.8), "France": (46.6, 2.2),
    "Germany": (51.2, 10.4), "India": (21.1, 78.9),
    "Indonesia": (-2.5, 118.0), "Iran": (32.4, 53.7),
    "Italy": (42.8, 12.8), "Japan": (36.2, 138.3),
    "Mexico": (23.6, -102.5), "Netherlands": (52.1, 5.3),
    "Nigeria": (9.1, 8.7), "North Korea": (40.3, 127.5),
    "Pakistan": (30.4, 69.3), "Poland": (51.9, 19.1),
    "Romania": (45.9, 25.0), "Russia": (61.5, 90.0),
    "Saudi Arabia": (23.9, 45.1), "Singapore": (1.35, 103.8),
    "South Africa": (-30.6, 22.9), "South Korea": (36.5, 127.9),
    "Spain": (40.5, -3.7), "Turkey": (39.0, 35.2),
    "Ukraine": (48.4, 31.2), "United Kingdom": (54.0, -2.0),
    "United States": (39.8, -98.6), "Vietnam": (14.1, 108.3),
}
