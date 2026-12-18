"""Read-only adaptation of stored observations. Never executes recorded input."""

import sqlite3
from pathlib import Path

from honeymind.evidence import EvidenceEvent
from honeymind.privacy import redact_text


def load_database(path: Path, limit: int = 5000) -> list[EvidenceEvent]:
    if not 1 <= limit <= 10000:
        raise ValueError("invalid limit")
    uri = path.resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT e.*, s.protocol FROM events e JOIN sessions s USING(session_id) "
            "ORDER BY e.ts, e.id LIMIT ?",
            (limit,),
        ).fetchall()
        result = []
        for row in rows:
            matches = conn.execute(
                "SELECT DISTINCT technique_id FROM techniques WHERE session_id=? AND ts=? AND command=?",
                (row["session_id"], row["ts"], row["command"]),
            ).fetchall()
            reference = f"sqlite-event-{row['id']}"
            result.append(
                EvidenceEvent(
                    reference,
                    row["session_id"],
                    row["ts"],
                    row["protocol"],
                    "command" if row["protocol"] == "ssh" else "request",
                    redact_text(row["command"]),
                    tuple(m[0] for m in matches),
                    classifier_version="legacy-unversioned",
                    evidence_refs=(reference,),
                    uncertainty="Stored rule match; intent unknown. Legacy rows lack rule version and structured HTTP inputs. Same-time duplicate commands may share technique references.",
                    correlation_reason="No cross-session identity inference from an address.",
                )
            )
    return result
