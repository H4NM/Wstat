"""Shared SQLite schema. Only the collector opens a writable connection."""
import os
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get('WORLDSTATUS_DB', ROOT / 'data' / 'worldstatus.db'))
SCHEMA = '''
CREATE TABLE IF NOT EXISTS feeds (
 id INTEGER PRIMARY KEY, url TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('cve','news')), enabled INTEGER NOT NULL DEFAULT 1,
 last_checked TEXT, last_success TEXT, error TEXT, etag TEXT, modified TEXT
);
CREATE TABLE IF NOT EXISTS entries (
 id INTEGER PRIMARY KEY, feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
 uid TEXT NOT NULL, title TEXT NOT NULL, link TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
 published TEXT NOT NULL, timestamp_inferred INTEGER NOT NULL DEFAULT 0,
 cvss REAL CHECK(cvss BETWEEN 0 AND 10), cve_id TEXT,
 UNIQUE(feed_id, uid)
);
CREATE INDEX IF NOT EXISTS entries_cve_id ON entries(cve_id) WHERE cve_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS entries_published ON entries(published DESC);
CREATE TABLE IF NOT EXISTS keywords (keyword TEXT PRIMARY KEY COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS cve_scores (
 cve_id TEXT PRIMARY KEY, score REAL CHECK(score BETWEEN 0 AND 10),
 version TEXT, source TEXT, vector TEXT, retrieved_at TEXT,
 checked_at TEXT NOT NULL, error TEXT
);
'''

def connect(write=False, path=None):
    path = Path(path or DB_PATH)
    if write:
        path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path, timeout=30)
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA foreign_keys=ON')
        db.executescript(SCHEMA)
    else:
        db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=10)
        db.execute('PRAGMA query_only=ON')
    db.row_factory = sqlite3.Row
    return db
