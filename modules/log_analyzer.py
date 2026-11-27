"""Load CSV logs (bundled samples or user uploads) into one common event table."""

import io
from datetime import date, timedelta

import pandas as pd

from .constants import DATA_DIR

EVENT_COLUMNS = [
    "timestamp", "log_type", "event_type", "username", "source_ip", "dest_ip",
    "dest_port", "protocol", "direction", "bytes", "host", "status", "country", "message",
]
TEXT_COLUMNS = [c for c in EVENT_COLUMNS if c not in ("timestamp", "dest_port", "bytes")]

MAX_ROWS = 100_000

# Other column names that we accept in uploaded files.
ALIASES = {
    "timestamp": ["time", "datetime", "date_time", "event_time", "@timestamp", "date"],
    "source_ip": ["src_ip", "ip", "ip_address", "client_ip", "source", "src", "sourceip"],
    "dest_ip": ["dst_ip", "destination_ip", "destination", "dst", "destip"],
    "dest_port": ["dst_port", "destination_port", "port"],
    "username": ["user", "user_name", "account", "login"],
    "event_type": ["event", "type", "activity", "event_name"],
    "status": ["result", "outcome", "login_status"],
    "host": ["hostname", "server", "computer", "device"],
    "message": ["msg", "description", "details", "raw"],
    "bytes": ["bytes_sent", "size", "total_bytes"],
    "direction": ["flow"],
    "protocol": ["proto"],
    "country": ["geo", "source_country"],
}

FAILED_WORDS = {"failed", "fail", "failure", "denied", "invalid", "rejected", "unsuccessful", "false"}
SUCCESS_WORDS = {"success", "successful", "succeeded", "accepted", "ok", "passed", "true"}


class LogFormatError(ValueError):
    """Raised when an uploaded file cannot be understood."""


def empty_events() -> pd.DataFrame:
    return normalise(pd.DataFrame({"timestamp": pd.Series(dtype="datetime64[ns]")}), "other")


def _classify_login(event_type: str, status: str, message: str) -> str:
    """Turn many spellings of a login result into login_failed / login_success."""
    et = event_type.lower().replace(" ", "_").replace("-", "_")
    st = status.lower().strip()
    msg = message.lower()
    loginish = any(w in et for w in ("login", "logon", "auth", "sign_in", "signin", "ssh"))
    if et in ("login_failed", "failed_login", "failed_logon", "logon_failure", "4625"):
        return "login_failed"
    if et in ("login_success", "successful_login", "successful_logon", "logon_success", "4624"):
        return "login_success"
    if "failed password" in msg or "authentication failure" in msg:
        return "login_failed"
    if "accepted password" in msg or "accepted publickey" in msg:
        return "login_success"
    if loginish or (not et and st in FAILED_WORDS | SUCCESS_WORDS):
        if st in FAILED_WORDS or "fail" in et:
            return "login_failed"
        if st in SUCCESS_WORDS or "success" in et:
            return "login_success"
    return et


def normalise(df: pd.DataFrame, log_type: str) -> pd.DataFrame:
    """Return a copy of df with exactly the common columns and clean types."""
    out = df.copy()
    for column in TEXT_COLUMNS:
        if column not in out:
            out[column] = ""
        out[column] = out[column].astype("object").where(out[column].notna(), "").astype(str).str.strip()
    out["log_type"] = out["log_type"].where(out["log_type"] != "", log_type)
    for column in ("dest_port", "bytes"):
        values = out[column] if column in out else pd.Series(0, index=out.index)
        numbers = pd.to_numeric(values, errors="coerce").replace([float("inf"), float("-inf")], 0)
        out[column] = numbers.fillna(0).clip(lower=0, upper=1e15).astype("int64")
    out["timestamp"] = pd.to_datetime(out["timestamp"]).astype("datetime64[ns]")

    out["event_type"] = [
        _classify_login(e, s, m) if lt != "network" else (e.lower() or "connection")
        for e, s, m, lt in zip(out["event_type"], out["status"], out["message"], out["log_type"])
    ]
    out.loc[out["event_type"] == "", "event_type"] = "other"
    out.loc[out["event_type"] == "login_failed", "status"] = "failed"
    out.loc[out["event_type"] == "login_success", "status"] = "success"
    out["status"] = out["status"].str.lower()
    out["direction"] = out["direction"].str.lower()
    return out[EVENT_COLUMNS].reset_index(drop=True)


def _read_csv(source) -> pd.DataFrame:
    raw = source if isinstance(source, bytes) else source.read()
    if not raw or not raw.strip():
        raise LogFormatError("The file is empty.")
    for encoding in ("utf-8-sig", "utf-16", "cp1252"):
        if encoding == "utf-16" and raw[:2] not in (b"\xff\xfe", b"\xfe\xff"):
            continue
        try:
            return pd.read_csv(io.BytesIO(raw), encoding=encoding, sep=None, engine="python",
                               dtype=str, nrows=MAX_ROWS + 1, on_bad_lines="skip")
        except UnicodeError:
            continue
        except Exception as exc:  # the CSV parser raises several error types
            raise LogFormatError(f"This does not look like a valid CSV file ({exc}).") from exc
    raise LogFormatError("Could not read the text encoding. Save the file as UTF-8 CSV.")


def parse_upload(source):
    """Parse an uploaded CSV. Returns (events, list_of_notes_for_the_user)."""
    df = _read_csv(source)
    notes = []
    df.columns = [str(c).strip().lower().replace(" ", "_") for c in df.columns]
    df = df.loc[:, ~df.columns.duplicated()]
    for target, options in ALIASES.items():
        if target not in df:
            match = next((o for o in options if o in df), None)
            if match:
                df = df.rename(columns={match: target})
                notes.append(f"Column '{match}' was read as '{target}'.")
    if "timestamp" not in df:
        raise LogFormatError("A 'timestamp' column is required (also accepted: time, datetime, date).")
    if not {"source_ip", "message", "event_type", "username"} & set(df.columns):
        raise LogFormatError("Add at least one of these columns: source_ip, username, event_type, message.")
    if len(df) > MAX_ROWS:
        df = df.head(MAX_ROWS)
        notes.append(f"Only the first {MAX_ROWS:,} rows were analysed.")

    stamps = pd.to_datetime(df["timestamp"], errors="coerce", format="mixed", utc=True)
    stamps = stamps.where(stamps.dt.year.between(1970, 2200))
    bad = int(stamps.isna().sum())
    if bad == len(df):
        raise LogFormatError("No valid dates found. Use a format such as 2026-01-31 14:05:00.")
    if bad:
        notes.append(f"{bad:,} row(s) with an unreadable timestamp were skipped.")
    # Times with a timezone are converted to UTC; times without one are kept as written.
    df["timestamp"] = stamps.dt.tz_localize(None)
    df = df[stamps.notna()].copy()
    if df.empty:
        raise LogFormatError("The file has no data rows.")

    if "log_type" not in df:
        network = "dest_port" in df or "dest_ip" in df
        auth = "username" in df
        df["log_type"] = "network" if network and not auth else ("auth" if auth else "system")
    else:
        df["log_type"] = df["log_type"].fillna("").str.lower()
    return normalise(df, "system").sort_values("timestamp", ignore_index=True), notes


def load_sample(today: date | None = None):
    """Load the bundled simulated datasets.

    All timestamps are moved by a whole number of days so that the newest sample
    day is "yesterday". Times of day stay unchanged.
    Returns (events, threat_intel, historical_incidents, ip_countries).
    """
    today = today or date.today()
    frames = []
    for filename, log_type in (("authentication_logs.csv", "auth"), ("system_logs.csv", "system"),
                               ("network_logs.csv", "network")):
        raw = pd.read_csv(DATA_DIR / filename, dtype=str)
        raw["timestamp"] = pd.to_datetime(raw["timestamp"])
        frames.append(normalise(raw, log_type))
    events = pd.concat(frames, ignore_index=True)
    shift = timedelta(days=(today - timedelta(days=1) - events["timestamp"].max().date()).days)
    events["timestamp"] += shift

    history = pd.read_csv(DATA_DIR / "security_incidents.csv", dtype=str).fillna("")
    history["created"] = pd.to_datetime(history["created"]) + shift

    return (events.sort_values("timestamp", ignore_index=True), load_threat_intel(),
            history, load_ip_countries())


def load_threat_intel() -> pd.DataFrame:
    intel = pd.read_csv(DATA_DIR / "threat_intelligence.csv", dtype=str).fillna("")
    intel["confidence"] = pd.to_numeric(intel["confidence"], errors="coerce").fillna(0).astype(int)
    return intel


def load_ip_countries() -> dict:
    table = pd.read_csv(DATA_DIR / "ip_locations.csv", dtype=str)
    return dict(zip(table["ip"], table["country"]))
