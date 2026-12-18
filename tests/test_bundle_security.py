import json

import pytest

from honeymind.evidence import EvidenceEvent, verify_bundle, write_bundle
from honeymind.peer import source_address


@pytest.fixture
def bundle(tmp_path):
    return write_bundle(
        [EvidenceEvent("e", "s", "2026-01-01T00:00:00Z", "ssh", "command", "id")],
        tmp_path / "bundle",
        b"key",
    )


@pytest.mark.parametrize(
    "change", ["signature", "empty", "traversal", "digest", "version", "algorithm"]
)
def test_manifest_rejection(bundle, change):
    path = bundle / "manifest.json"
    manifest = json.loads(path.read_text())
    if change == "signature":
        del manifest["hmac_sha256"]
    elif change == "empty":
        manifest["files"] = {}
    elif change == "traversal":
        manifest["files"] = {"../events.json": "0" * 64}
    elif change == "digest":
        manifest["files"]["events.json"] = "bad"
    else:
        manifest[change] = "unsupported"
    path.write_text(json.dumps(manifest))
    assert not verify_bundle(bundle, b"key")[0]


def test_keys_missing_and_symlink(bundle):
    assert verify_bundle(bundle, b"key")[0]
    assert not verify_bundle(bundle, b"wrong")[0]
    assert not verify_bundle(bundle, require_authenticated=True)[0]
    target = bundle / "events.json"
    original = target.read_bytes()
    target.unlink()
    assert not verify_bundle(bundle, b"key")[0]
    other = bundle.parent / "other.json"
    other.write_bytes(original)
    target.symlink_to(other)
    assert not verify_bundle(bundle, b"key")[0]


def test_forwarded_trust():
    assert source_address("127.0.0.1", "1.2.3.4") == "127.0.0.1"
    assert source_address("127.0.0.1", "1.2.3.4, 10.0.0.1", ("127.0.0.1",)) == "10.0.0.1"
    assert source_address("127.0.0.1", "bad", ("127.0.0.1",)) == "127.0.0.1"
