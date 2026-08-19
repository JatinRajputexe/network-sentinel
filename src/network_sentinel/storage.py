import json
import sqlite3
from pathlib import Path

from .models import ScanResult


def save(result: ScanResult, database_path: str = "network_sentinel.sqlite3") -> None:
    with sqlite3.connect(Path(database_path)) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, target TEXT, started_at TEXT, payload TEXT)")
        connection.execute("INSERT INTO scans (target, started_at, payload) VALUES (?, ?, ?)", (result.target, result.started_at, json.dumps(result.as_dict())))


def history(database_path: str = "network_sentinel.sqlite3") -> list[tuple[str, str]]:
    with sqlite3.connect(Path(database_path)) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, target TEXT, started_at TEXT, payload TEXT)")
        return connection.execute("SELECT target, started_at FROM scans ORDER BY id DESC").fetchall()
