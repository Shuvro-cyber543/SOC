# User Guide

## Pages

| Page | What you can do |
|---|---|
| Dashboard Overview | Counters, charts, threat map, timeline, alerts, event feed, system status |
| Security Alerts | Read each alert, its evidence and the recommended response |
| Log Analyzer | Upload a CSV, change rule thresholds, search and export events |
| Threat Intelligence | See matched suspicious IPs and look up any address |
| Incident Management | Set Open / Investigating / Resolved and write notes |
| Network Monitoring | Incoming and outgoing traffic, ports, suspicious connections |
| About Project | Rules, limitations, reset saved decisions |

The sidebar has the filters (date, time, severity, event type, IP address) and the
**Generate sample events**, **Refresh** and **Reset data** buttons.

## Uploading your own CSV

Required: `timestamp`, plus at least one of `source_ip`, `username`, `event_type`, `message`.
Optional: `status` (success/failed), `host`, `dest_ip`, `dest_port`, `bytes`, `direction`
(inbound/outbound/internal), `protocol`, `country`. Names like `time`, `src_ip`, `user` and
`result` are recognised. Limits: 25 MB and 100,000 rows. Only upload logs you are allowed to use.

## Saved data
Incident statuses are saved in `data/state/incident_status.json`. Generated events and uploads last until the
browser tab is reloaded or the app closes. Sample dates are shifted so the newest sample day is yesterday.

## Troubleshooting

| Problem | Fix |
|---|---|
| "Python was not found" | Reinstall Python and tick *Add python.exe to PATH* |
| Setup fails | Check internet, move the folder to `C:\MiniSOC`, run again |
| Browser does not open | Copy the Local URL from the black window |
| Something looks broken after moving the folder | Delete the `.venv` folder and run `run.bat` again |

