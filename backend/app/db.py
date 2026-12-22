import os
import sqlite3
from pathlib import Path
DB_PATH = Path(os.environ.get("THREATLENS_DB", Path(__file__).resolve().parents[1] / "threatlens.db"))
def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn
def init_db():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL, count INTEGER NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, upload_id TEXT NOT NULL, ts TEXT NOT NULL, username TEXT NOT NULL, ip TEXT NOT NULL, action TEXT NOT NULL, raw_json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, upload_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, outcome TEXT NOT NULL, confidence TEXT NOT NULL, hypothesis TEXT NOT NULL, rule_id TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, event_id TEXT NOT NULL, note TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS steps(id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL);
        """)
