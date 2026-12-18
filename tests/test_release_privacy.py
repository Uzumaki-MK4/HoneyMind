import json
from dataclasses import asdict

import pytest

from honeymind.evidence import EvidenceEvent, verify_bundle, write_bundle
from honeymind.intelligence.session_logger import CommandEvent, Session, SessionLogger
from honeymind.report.generator import ReportGenerator
from honeymind.timeline import load_database


def test_persistent_outputs(tmp_path):
    marker = "SYNTHETIC_PRIVATE_MARKER_938"
    logger = SessionLogger(tmp_path / "test.db", tmp_path / "logs")
    session = Session(src_ip="127.0.0.1")
    logger.open_session(session)
    logger.log_auth(session, "synthetic", marker, True)
    event = CommandEvent("2026-01-01T00:00:00Z", f"echo token={marker}", marker, "builtin", 1)
    logger.log_command(session, event)
    logger.log_http_request(
        "127.0.0.1",
        "POST",
        f"/login?token={marker}",
        "test",
        {"Cookie": marker},
        json.dumps({"password": marker}),
        200,
        session.session_id,
    )
    logger.close_session(session)
    logger.close()
    timeline = load_database(tmp_path / "test.db")
    exported = json.dumps([asdict(e) for e in timeline])
    assert marker not in exported
    write_bundle(timeline, tmp_path / "bundle")
    assert verify_bundle(tmp_path / "bundle")[0]
    report = ReportGenerator(tmp_path / "test.db", tmp_path / "reports").generate(
        session.session_id
    )
    assert marker not in report.read_text()
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert marker.encode() not in path.read_bytes(), path.name


def test_database_missing_is_not_created(tmp_path):
    import sqlite3

    missing = tmp_path / "absent.db"
    with pytest.raises(sqlite3.Error):
        load_database(missing)
    assert not missing.exists()


@pytest.mark.parametrize(
    "field,value",
    [
        ("timestamp_utc", "bad"),
        ("confidence", float("nan")),
        ("protocol", "invalid"),
        ("evidence_refs", ["../escape"]),
    ],
)
def test_event_validation(field, value):
    event = {
        "event_id": "e",
        "session_id": "s",
        "timestamp_utc": "2026-01-01T00:00:00Z",
        "protocol": "ssh",
        "category": "command",
        "observation": "id",
    }
    event[field] = value
    with pytest.raises(ValueError):
        EvidenceEvent(**event)
