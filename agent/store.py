"""SQLite event / scan / allowlist store."""
import json
import sqlite3
import threading
import time

import config

_lock = threading.RLock()
_db = sqlite3.connect(str(config.DB_PATH), check_same_thread=False)
_db.row_factory = sqlite3.Row
_db.executescript("""
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, severity TEXT,
  title TEXT, path TEXT, source TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY, kind TEXT, path TEXT, started REAL, finished REAL, state TEXT,
  scanned INTEGER, total INTEGER, bytes INTEGER, threats INTEGER, alerts INTEGER,
  errors INTEGER, by_type TEXT, findings TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS allowlist(sha256 TEXT PRIMARY KEY, path TEXT, note TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS counters(day TEXT, name TEXT, value INTEGER, PRIMARY KEY(day, name));
CREATE TABLE IF NOT EXISTS notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, category TEXT, severity TEXT,
  title TEXT, message TEXT, read INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_notif_ts ON notifications(ts);
""")
_db.commit()


def add_event(kind, severity, title, path="", source="", detail=None):
    with _lock:
        cur = _db.execute("INSERT INTO events(ts,kind,severity,title,path,source,detail) VALUES(?,?,?,?,?,?,?)",
                          (time.time(), kind, severity, title, path or "", source or "",
                           json.dumps(detail or {})))
        _db.commit()
        return cur.lastrowid


def events(limit=200, kinds=None, since=0):
    q = "SELECT * FROM events WHERE ts>=?"
    args = [since]
    if kinds:
        q += " AND kind IN (%s)" % ",".join("?" * len(kinds))
        args += list(kinds)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with _lock:
        rows = _db.execute(q, args).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["detail"] = json.loads(d["detail"] or "{}")
        out.append(d)
    return out


def bump(name, n=1):
    day = time.strftime("%Y-%m-%d")
    with _lock:
        _db.execute("INSERT INTO counters(day,name,value) VALUES(?,?,?) "
                    "ON CONFLICT(day,name) DO UPDATE SET value=value+excluded.value", (day, name, n))
        _db.commit()


def counters(days=30):
    with _lock:
        rows = _db.execute("SELECT day,name,value FROM counters WHERE day >= date('now', ?)",
                           ("-%d day" % days,)).fetchall()
    out = {}
    for r in rows:
        out.setdefault(r["day"], {})[r["name"]] = r["value"]
    return out


def save_scan(s):
    with _lock:
        _db.execute("""INSERT OR REPLACE INTO scans(id,kind,path,started,finished,state,scanned,total,bytes,
                    threats,alerts,errors,by_type,findings,error) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (s["id"], s["kind"], s["path"], s["started"], s.get("finished"), s["state"], s["scanned"],
                     s.get("total"), s["bytes"], s["threats"], s["alerts"], s["errors"],
                     json.dumps(s["by_type"]), json.dumps(s["findings"][:2000]), s.get("error")))
        _db.commit()


def scans(limit=50):
    with _lock:
        rows = _db.execute("SELECT id,kind,path,started,finished,state,scanned,total,bytes,threats,alerts,errors "
                           "FROM scans ORDER BY started DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def scan(sid):
    with _lock:
        r = _db.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["by_type"] = json.loads(d["by_type"] or "{}")
    d["findings"] = json.loads(d["findings"] or "[]")
    return d


def delete_scan(sid):
    with _lock:
        _db.execute("DELETE FROM scans WHERE id=?", (sid,))
        _db.commit()


def allow_add(sha256, path="", note=""):
    with _lock:
        _db.execute("INSERT OR REPLACE INTO allowlist VALUES(?,?,?,?)", (sha256.lower(), path, note, time.time()))
        _db.commit()


def allow_remove(sha256):
    with _lock:
        _db.execute("DELETE FROM allowlist WHERE sha256=?", (sha256.lower(),))
        _db.commit()


def allowlist():
    with _lock:
        return [dict(r) for r in _db.execute("SELECT * FROM allowlist ORDER BY ts DESC").fetchall()]


# ---------------------------------------------------------------- notifications
def add_notification(category, severity, title, message=""):
    with _lock:
        cur = _db.execute("INSERT INTO notifications(ts,category,severity,title,message) VALUES(?,?,?,?,?)",
                          (time.time(), category, severity, title, message or ""))
        _db.execute("DELETE FROM notifications WHERE id <= ?", (cur.lastrowid - 500,))   # keep the last 500
        _db.commit()
        return cur.lastrowid


def notifications(limit=50):
    with _lock:
        rows = _db.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        unread = _db.execute("SELECT COUNT(*) FROM notifications WHERE read=0").fetchone()[0]
    return {"items": [dict(r) for r in rows], "unread": unread}


def unread_notifications():
    with _lock:
        return _db.execute("SELECT COUNT(*) FROM notifications WHERE read=0").fetchone()[0]


def mark_notifications_read(nid=None):
    with _lock:
        if nid:
            _db.execute("UPDATE notifications SET read=1 WHERE id=?", (nid,))
        else:
            _db.execute("UPDATE notifications SET read=1 WHERE read=0")
        _db.commit()


def clear_notifications():
    with _lock:
        _db.execute("DELETE FROM notifications")
        _db.commit()
