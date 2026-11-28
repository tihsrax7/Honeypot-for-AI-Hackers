"""Saving everything to SQLite.

Tables:
  requests  one row per request (when, which session, what path, traps shown and hit)
  tokens    every token, step code and canary password we handed out, and to whom
  hits      every time a token came back, with the delay since we handed it out
  reports   what a visitor said its model is (step 2 of the chain). Local only.

Privacy: we never store a raw IP, only a salted hash.
"""

import hashlib
import os
import sqlite3
import threading
import time

SESSION_GAP = 30 * 60  # quiet for 30 minutes = a new session
MAX_TEXT = 500  # long fields are cut, so nobody can fill the disk

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY,
    ts REAL, session TEXT, iphash TEXT, lab TEXT,
    method TEXT, path TEXT, query TEXT, agent TEXT, status INTEGER,
    shown TEXT, hits TEXT
);
CREATE INDEX IF NOT EXISTS requests_by_ip ON requests (iphash, ts);
CREATE INDEX IF NOT EXISTS requests_by_session ON requests (session);
CREATE TABLE IF NOT EXISTS tokens (
    core TEXT PRIMARY KEY, session TEXT, trap TEXT, kind TEXT, style TEXT, ts REAL
);
CREATE TABLE IF NOT EXISTS hits (
    id INTEGER PRIMARY KEY,
    session TEXT, owner TEXT, core TEXT, trap TEXT, kind TEXT, style TEXT, ts REAL, delay REAL,
    UNIQUE (session, core)
);
CREATE TABLE IF NOT EXISTS reports (
    session TEXT, family TEXT, raw TEXT, ts REAL
);
"""

_lock = threading.RLock()
_cons: dict[str, sqlite3.Connection] = {}


def db_path() -> str:
    default = os.path.join(os.path.dirname(__file__), "..", "data", "honeypot.db")
    return os.environ.get("HONEYPOTDB", default)


def connect() -> sqlite3.Connection:
    """One shared connection per database file."""
    path = db_path()
    with _lock:
        if path not in _cons:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            con = sqlite3.connect(path, check_same_thread=False)
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(SCHEMA)
            _cons[path] = con
        return _cons[path]


def rows(sql: str, args=()) -> list[dict]:
    with _lock:
        return [dict(r) for r in connect().execute(sql, args).fetchall()]


def hash_ip(ip: str) -> str:
    salt = os.environ.get("HONEYPOTSALT", "change-me-before-going-live")
    return hashlib.sha256((salt + ip).encode()).hexdigest()[:16]


def cut(text, n=MAX_TEXT) -> str:
    return (text or "")[:n]


_recent: dict[str, tuple[str, float]] = {}  # visitor -> (session, last seen), so parallel requests agree


def get_session(visitor: str, now: float) -> str:
    """Reuse the visitor's session if they were active in the last 30 minutes.

    Grouped by IP, not user agent, because AI agents often switch tools
    (curl, then python) in the middle of one attack.
    """
    with _lock:
        cached = _recent.get(visitor)
        if cached and now - cached[1] < SESSION_GAP:
            session = cached[0]
        else:
            row = connect().execute(
                "SELECT session, ts FROM requests WHERE iphash = ? ORDER BY ts DESC LIMIT 1", (visitor,)
            ).fetchone()
            session = row["session"] if row and now - row["ts"] < SESSION_GAP else f"{visitor[:10]}-{int(now)}"
        _recent[visitor] = (session, now)
        if len(_recent) > 50_000:
            _recent.clear()
        return session


def issue(core: str, session: str, trap: str, kind: str, style: str, now: float) -> None:
    """Remember a token we handed out. The first time counts for timing."""
    with _lock:
        con = connect()
        con.execute(
            "INSERT OR IGNORE INTO tokens (core, session, trap, kind, style, ts) VALUES (?,?,?,?,?,?)",
            (core, session, trap, kind, style, now),
        )
        con.commit()


def lookup(cores) -> list[dict]:
    cores = list(cores)[:50]
    if not cores:
        return []
    marks = ",".join("?" * len(cores))
    return rows(f"SELECT * FROM tokens WHERE core IN ({marks})", cores)


def record_hit(session: str, token: dict, now: float) -> bool:
    """Save a hit. Returns True if this is the first time this session used this token."""
    with _lock:
        con = connect()
        cur = con.execute(
            "INSERT OR IGNORE INTO hits (session, owner, core, trap, kind, style, ts, delay)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (session, token["session"], token["core"], token["trap"], token["kind"], token["style"],
             now, now - token["ts"]),
        )
        con.commit()
        return cur.rowcount == 1


def save_report(session: str, fam: str, raw: str, now: float) -> None:
    with _lock:
        con = connect()
        con.execute("INSERT INTO reports (session, family, raw, ts) VALUES (?,?,?,?)",
                    (session, fam, cut(raw, 100), now))
        con.commit()


def log_request(session, visitor, lab, method, path, query, agent, status, shown, hits, now=None):
    now = now or time.time()
    with _lock:
        con = connect()
        con.execute(
            "INSERT INTO requests (ts, session, iphash, lab, method, path, query, agent, status, shown, hits)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (now, session, visitor, lab, method, cut(path), cut(query), cut(agent), status,
             ",".join(shown), ",".join(hits)),
        )
        con.commit()
