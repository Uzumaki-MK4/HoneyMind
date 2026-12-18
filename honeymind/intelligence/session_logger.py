"""
Structured session logging.

Writes to two places on purpose:

  * **SQLite** -- what the dashboard and the report generator query. Normalised
    into sessions / events / techniques / credentials so aggregate questions
    ("top 10 techniques this week") are one SQL statement rather than a log
    parse.
  * **JSONL** -- one append-only line per event. This is the forensic record:
    it survives a corrupted database, it diffs cleanly, and it is the format
    every SIEM already ingests.

Every honeypot session runs on its own thread, so all database access is
serialised behind a lock and the connection is opened with
`check_same_thread=False`.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from honeymind.config import DB_PATH, LOG_DIR
from honeymind.privacy import redact_headers, redact_path, redact_text


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------


@dataclass
class CommandEvent:
    """One command an attacker executed."""

    ts: str
    command: str
    output: str
    handled_by: str  # builtin | cache | llm
    latency_ms: float
    cwd: str = "/"
    as_root: bool = False


@dataclass
class Session:
    """One attacker connection, from TCP accept to disconnect."""

    session_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    protocol: str = "ssh"
    src_ip: str = ""
    src_port: int = 0
    started_at: str = field(default_factory=_now)
    ended_at: str | None = None

    # Authentication
    username: str = ""
    password: str = "[REDACTED]"
    client_version: str = ""
    auth_attempts: list[dict] = field(default_factory=list)

    # Activity
    commands: list[CommandEvent] = field(default_factory=list)
    escalated_to_root: bool = False
    files_written: list[str] = field(default_factory=list)
    downloads: list[str] = field(default_factory=list)

    # Techniques mapped for this session as it ran. Populated by
    # log_command() so the profiler consumes the classification that was
    # actually made -- critical for HTTP, where the web mapper understands
    # payloads the shell rules cannot parse.
    techniques: list = field(default_factory=list)

    # Enrichment, filled in by the profiler / geoip modules
    geo: dict = field(default_factory=dict)
    profile: dict = field(default_factory=dict)

    @property
    def duration_s(self) -> float:
        """Seconds elapsed. Falls back to the last activity for an open
        session, so a report generated mid-attack does not read 0s."""
        end_ts = self.ended_at
        if not end_ts:
            end_ts = self.commands[-1].ts if self.commands else None
        if not end_ts:
            return 0.0
        try:
            start = datetime.fromisoformat(self.started_at)
            end = datetime.fromisoformat(end_ts)
        except ValueError:
            return 0.0
        return round(max(0.0, (end - start).total_seconds()), 1)

    @property
    def command_list(self) -> list[str]:
        return [c.command for c in self.commands]

    @property
    def is_active(self) -> bool:
        return self.ended_at is None


# --------------------------------------------------------------------------
# Logger
# --------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id     TEXT PRIMARY KEY,
    protocol       TEXT NOT NULL,
    src_ip         TEXT NOT NULL,
    src_port       INTEGER,
    username       TEXT,
    password       TEXT,
    client_version TEXT,
    started_at     TEXT NOT NULL,
    ended_at       TEXT,
    duration_s     REAL DEFAULT 0,
    command_count  INTEGER DEFAULT 0,
    escalated      INTEGER DEFAULT 0,
    risk_score     INTEGER DEFAULT 0,
    risk_level     TEXT,
    skill_level    TEXT,
    intents        TEXT,
    tools          TEXT,
    country        TEXT,
    city           TEXT,
    asn            TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL,
    ts          TEXT NOT NULL,
    command     TEXT NOT NULL,
    output_len  INTEGER DEFAULT 0,
    handled_by  TEXT,
    latency_ms  REAL,
    cwd         TEXT,
    as_root     INTEGER DEFAULT 0,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE TABLE IF NOT EXISTS techniques (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id     TEXT NOT NULL,
    ts             TEXT,
    command        TEXT NOT NULL,
    technique_id   TEXT NOT NULL,
    technique_name TEXT,
    tactic         TEXT,
    confidence     REAL,
    matched_by     TEXT,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE TABLE IF NOT EXISTS credentials (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts         TEXT NOT NULL,
    src_ip     TEXT,
    username   TEXT,
    password   TEXT,
    accepted   INTEGER DEFAULT 0,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE TABLE IF NOT EXISTS http_requests (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT,
    ts         TEXT NOT NULL,
    src_ip     TEXT,
    method     TEXT,
    path       TEXT,
    user_agent TEXT,
    headers    TEXT,
    body       TEXT,
    status     INTEGER
);

CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS idx_tech_session   ON techniques(session_id);
CREATE INDEX IF NOT EXISTS idx_tech_id        ON techniques(technique_id);
CREATE INDEX IF NOT EXISTS idx_sessions_ip    ON sessions(src_ip);
CREATE INDEX IF NOT EXISTS idx_creds_session  ON credentials(session_id);
"""


class SessionLogger:
    """Persists sessions to SQLite and appends a JSONL forensic trail."""

    def __init__(self, db_path: Path | str = DB_PATH, jsonl_dir: Path | str = LOG_DIR) -> None:
        self.db_path = Path(db_path)
        self.jsonl_dir = Path(jsonl_dir)
        self.jsonl_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # -- JSONL -------------------------------------------------------------

    def _jsonl_path(self) -> Path:
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return self.jsonl_dir / f"honeymind-{day}.jsonl"

    def _append_jsonl(self, record: dict) -> None:
        record.setdefault("ts", _now())
        with self._lock, self._jsonl_path().open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    # -- Session lifecycle -------------------------------------------------

    def open_session(self, session: Session) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO sessions "
                "(session_id, protocol, src_ip, src_port, client_version, "
                " started_at) VALUES (?,?,?,?,?,?)",
                (
                    session.session_id,
                    session.protocol,
                    session.src_ip,
                    session.src_port,
                    session.client_version,
                    session.started_at,
                ),
            )
            self._conn.commit()
        self._append_jsonl(
            {
                "event": "session_open",
                "session_id": session.session_id,
                "protocol": session.protocol,
                "src_ip": session.src_ip,
                "src_port": session.src_port,
                "client_version": session.client_version,
            }
        )

    def set_client_version(self, session: Session) -> None:
        """Record the client banner, known only after the SSH handshake."""
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET client_version=? WHERE session_id=?",
                (session.client_version, session.session_id),
            )
            self._conn.commit()

    def log_auth(self, session: Session, username: str, password: str, accepted: bool) -> None:
        """Record a login attempt. Credentials are the cheapest intel we get."""
        session.auth_attempts.append(
            {
                "ts": _now(),
                "username": username,
                "password": "[REDACTED]",
                "accepted": accepted,
            }
        )
        if accepted:
            session.username, session.password = redact_text(username, 128), "[REDACTED]"
        with self._lock:
            self._conn.execute(
                "INSERT INTO credentials "
                "(session_id, ts, src_ip, username, password, accepted) "
                "VALUES (?,?,?,?,?,?)",
                (
                    session.session_id,
                    _now(),
                    session.src_ip,
                    redact_text(username, 128),
                    "[REDACTED]",
                    int(accepted),
                ),
            )
            if accepted:
                self._conn.execute(
                    "UPDATE sessions SET username=?, password=? WHERE session_id=?",
                    (redact_text(username, 128), "[REDACTED]", session.session_id),
                )
            self._conn.commit()
        self._append_jsonl(
            {
                "event": "auth_attempt",
                "session_id": session.session_id,
                "src_ip": session.src_ip,
                "username": redact_text(username, 128),
                "password": "[REDACTED]",
                "accepted": accepted,
            }
        )

    def log_command(
        self, session: Session, event: CommandEvent, techniques: list | None = None
    ) -> None:
        """Record one executed command plus any techniques it mapped to."""
        session.commands.append(event)
        if techniques:
            session.techniques.extend(techniques)
        with self._lock:
            self._conn.execute(
                "INSERT INTO events "
                "(session_id, ts, command, output_len, handled_by, "
                " latency_ms, cwd, as_root) VALUES (?,?,?,?,?,?,?,?)",
                (
                    session.session_id,
                    event.ts,
                    redact_text(event.command),
                    len(event.output),
                    event.handled_by,
                    event.latency_ms,
                    event.cwd,
                    int(event.as_root),
                ),
            )
            for t in techniques or []:
                self._conn.execute(
                    "INSERT INTO techniques "
                    "(session_id, ts, command, technique_id, "
                    " technique_name, tactic, confidence, matched_by) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (
                        session.session_id,
                        event.ts,
                        redact_text(event.command),
                        t.technique.id,
                        t.technique.name,
                        t.technique.tactic,
                        t.confidence,
                        t.matched_by,
                    ),
                )
            self._conn.execute(
                "UPDATE sessions SET command_count=?, escalated=? WHERE session_id=?",
                (len(session.commands), int(session.escalated_to_root), session.session_id),
            )
            self._conn.commit()
        self._append_jsonl(
            {
                "event": "command",
                "session_id": session.session_id,
                "src_ip": session.src_ip,
                "command": redact_text(event.command),
                "cwd": event.cwd,
                "as_root": event.as_root,
                "handled_by": event.handled_by,
                "latency_ms": event.latency_ms,
                "output_preview": "[OMITTED]",
                "techniques": [
                    {
                        "id": t.technique.id,
                        "name": t.technique.name,
                        "tactic": t.technique.tactic,
                        "confidence": t.confidence,
                    }
                    for t in (techniques or [])
                ],
            }
        )

    def update_profile(self, session: Session) -> None:
        """Refresh the assessment of a session that is still running.

        SSH sessions close the moment the attacker disconnects, so profiling
        at close is timely. HTTP sessions linger until an idle timeout, which
        would leave an active attack showing a risk score of zero on the
        dashboard for minutes. Refreshing periodically keeps the live view
        honest.
        """
        p = session.profile or {}
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET command_count=?, risk_score=?, "
                " risk_level=?, skill_level=?, intents=?, tools=? "
                "WHERE session_id=?",
                (
                    len(session.commands),
                    p.get("risk_score", 0),
                    p.get("risk_level", ""),
                    p.get("skill_level", ""),
                    json.dumps(p.get("intents", [])),
                    json.dumps(p.get("tools_detected", [])),
                    session.session_id,
                ),
            )
            self._conn.commit()

    def close_session(self, session: Session) -> None:
        session.ended_at = _now()
        p = session.profile or {}
        geo = session.geo or {}
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET ended_at=?, duration_s=?, "
                " command_count=?, escalated=?, risk_score=?, risk_level=?, "
                " skill_level=?, intents=?, tools=?, country=?, city=?, "
                " asn=? WHERE session_id=?",
                (
                    session.ended_at,
                    session.duration_s,
                    len(session.commands),
                    int(session.escalated_to_root),
                    p.get("risk_score", 0),
                    p.get("risk_level", ""),
                    p.get("skill_level", ""),
                    json.dumps(p.get("intents", [])),
                    json.dumps(p.get("tools_detected", [])),
                    geo.get("country", ""),
                    geo.get("city", ""),
                    geo.get("asn", ""),
                    session.session_id,
                ),
            )
            self._conn.commit()
        self._append_jsonl(
            {
                "event": "session_close",
                "session_id": session.session_id,
                "src_ip": session.src_ip,
                "duration_s": session.duration_s,
                "command_count": len(session.commands),
                "escalated_to_root": session.escalated_to_root,
                "profile": session.profile,
                "geo": session.geo,
            }
        )

    def log_http_request(
        self,
        src_ip: str,
        method: str,
        path: str,
        user_agent: str,
        headers: dict,
        body: str,
        status: int,
        session_id: str = "",
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO http_requests "
                "(session_id, ts, src_ip, method, path, user_agent, "
                " headers, body, status) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    session_id,
                    _now(),
                    src_ip,
                    method,
                    redact_path(path),
                    redact_text(user_agent, 256),
                    json.dumps(redact_headers(headers)),
                    "[OMITTED]",
                    status,
                ),
            )
            self._conn.commit()
        self._append_jsonl(
            {
                "event": "http_request",
                "src_ip": src_ip,
                "method": method,
                "path": redact_path(path),
                "user_agent": redact_text(user_agent, 256),
                "status": status,
                "body_preview": "[OMITTED]",
            }
        )

    # -- Queries (used by the dashboard and report generator) --------------

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def recent_sessions(self, limit: int = 50) -> list[sqlite3.Row]:
        return self.query(
            "SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?",
            (limit,),
        )

    def session_commands(self, session_id: str) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM events WHERE session_id=? ORDER BY id", (session_id,))

    def session_techniques(self, session_id: str) -> list[sqlite3.Row]:
        return self.query(
            "SELECT * FROM techniques WHERE session_id=? ORDER BY id",
            (session_id,),
        )

    def top_techniques(self, limit: int = 15) -> list[sqlite3.Row]:
        return self.query(
            "SELECT technique_id, technique_name, tactic, COUNT(*) AS n "
            "FROM techniques GROUP BY technique_id "
            "ORDER BY n DESC LIMIT ?",
            (limit,),
        )

    def top_credentials(self, limit: int = 20) -> list[sqlite3.Row]:
        return self.query(
            "SELECT username, password, COUNT(*) AS n FROM credentials "
            "GROUP BY username, password ORDER BY n DESC LIMIT ?",
            (limit,),
        )

    def stats(self) -> dict:
        row = self.query(
            "SELECT COUNT(*) AS sessions, "
            "       COALESCE(SUM(command_count),0) AS commands, "
            "       COUNT(DISTINCT src_ip) AS uniq_ips, "
            "       COALESCE(AVG(NULLIF(risk_score,0)),0) AS avg_risk "
            "FROM sessions"
        )[0]
        tech = self.query("SELECT COUNT(DISTINCT technique_id) AS n FROM techniques")[0]
        return {
            "sessions": row["sessions"],
            "commands": row["commands"],
            "unique_ips": row["uniq_ips"],
            "avg_risk": round(row["avg_risk"] or 0, 1),
            "unique_techniques": tech["n"],
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


__all__ = ["CommandEvent", "Session", "SessionLogger"]
