from honeymind.evidence import EvidenceEvent, verify_bundle, write_bundle
from honeymind.privacy import redact_headers, redact_path, redact_text


def test_redaction_removes_synthetic_secrets():
    value = "Authorization: Bearer SECRET password=hunter2 token=abc"
    assert "SECRET" not in redact_text(value)
    assert "hunter2" not in redact_text(value)
    assert redact_headers({"Cookie": "sid=SECRET"})["Cookie"] == "[REDACTED]"
    assert "SECRET" not in redact_path("/x?token=SECRET&ok=yes")


def test_bundle_integrity_and_tamper_detection(tmp_path):
    bundle = write_bundle(
        [EvidenceEvent("e1", "s1", "2026-01-01T00:00:00Z", "ssh", "command", "echo safe")],
        tmp_path / "bundle",
        key=b"test-key",
    )
    assert verify_bundle(bundle, b"test-key") == (True, "verified")
    (bundle / "events.json").write_text("tampered", encoding="utf-8")
    assert verify_bundle(bundle, b"test-key")[0] is False
