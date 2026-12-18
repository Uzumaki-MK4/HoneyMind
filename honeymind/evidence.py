"""Sanitized incident timeline, deterministic replay, and bundle integrity."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from honeymind.privacy import redact_text


@dataclass(frozen=True)
class EvidenceEvent:
    event_id: str
    session_id: str
    timestamp_utc: str
    protocol: str
    category: str
    observation: str
    technique_candidates: tuple[str, ...] = ()
    classifier_version: str = "rules-v1"
    evidence_refs: tuple[str, ...] = ()
    confidence: float = 0.0
    uncertainty: str = "Observed activity is not proof of intent."
    correlation_reason: str = ""

    def __post_init__(self):
        for field in ("event_id", "session_id", "classifier_version"):
            if not isinstance(getattr(self, field), str) or not re.fullmatch(
                r"[A-Za-z0-9_.:-]{1,128}", getattr(self, field)
            ):
                raise ValueError(f"invalid {field}")
        stamp = datetime.fromisoformat(self.timestamp_utc.replace("Z", "+00:00"))
        if stamp.tzinfo is None or stamp.utcoffset().total_seconds() != 0:
            raise ValueError("timestamp must be UTC")
        if self.protocol not in {"ssh", "http"} or self.category not in {
            "command",
            "request",
            "observation",
        }:
            raise ValueError("invalid protocol or category")
        if not isinstance(self.confidence, (int, float)) or not 0 <= self.confidence <= 1:
            raise ValueError("invalid confidence")
        for name in ("observation", "uncertainty", "correlation_reason"):
            if not isinstance(getattr(self, name), str) or len(getattr(self, name)) > 4096:
                raise ValueError("invalid text field")
            object.__setattr__(self, name, redact_text(getattr(self, name)))
        for name, pattern in (
            ("technique_candidates", r"T\d{4}(?:\.\d{3})?"),
            ("evidence_refs", r"[A-Za-z0-9_.:-]{1,128}"),
        ):
            values = getattr(self, name)
            if (
                not isinstance(values, (tuple, list))
                or len(values) > 64
                or any(not isinstance(v, str) or not re.fullmatch(pattern, v) for v in values)
            ):
                raise ValueError("invalid references")


def build_timeline(events: list[dict]) -> list[EvidenceEvent]:
    out = []
    for i, e in enumerate(sorted(events, key=lambda x: x.get("timestamp_utc", ""))):
        out.append(
            EvidenceEvent(
                event_id=e.get("event_id", f"evt-{i + 1:04d}"),
                session_id=e.get("session_id", ""),
                timestamp_utc=e.get("timestamp_utc", datetime.now(timezone.utc).isoformat()),
                protocol=e.get("protocol", "unknown"),
                category=e.get("category", "observation"),
                observation=redact_text(e.get("observation", "")),
                technique_candidates=tuple(e.get("technique_candidates", ())),
                classifier_version=e.get("classifier_version", "rules-v1"),
                evidence_refs=tuple(e.get("evidence_refs", ())),
                confidence=float(e.get("confidence", 0.0)),
                uncertainty=e.get("uncertainty", "Observed activity is not proof of intent."),
                correlation_reason=e.get("correlation_reason", ""),
            )
        )
    return out


def replay(events: list[dict], classifier) -> list[dict]:
    """Reclassify sanitized observations; never executes or sends them."""
    results = []
    for event in build_timeline(events):
        if event.classifier_version != "rules-v1" or event.protocol != "ssh":
            results.append(
                {
                    "event_id": event.event_id,
                    "status": "not reproducible",
                    "reason": "unsupported rule version or missing structured HTTP input",
                }
            )
            continue
        matches = classifier(event.observation)
        results.append(
            {
                "event_id": event.event_id,
                "technique_candidates": [
                    getattr(m, "technique", m).id
                    if hasattr(getattr(m, "technique", m), "id")
                    else str(m)
                    for m in matches
                ],
                "classifier_version": event.classifier_version,
            }
        )
    return results


def write_bundle(events: list[EvidenceEvent], out_dir: Path, key: bytes | None = None) -> Path:
    events = [EvidenceEvent(**asdict(e)) for e in events]
    if key is not None and not key:
        raise ValueError("empty authentication key")
    out_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    evidence = out_dir / "events.json"
    evidence.write_text(
        json.dumps([asdict(e) for e in events], indent=2, default=list) + "\n", encoding="utf-8"
    )
    digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
    manifest = {"version": 1, "algorithm": "sha256", "files": {evidence.name: digest}}
    if key:
        manifest["hmac_sha256"] = hmac.new(key, _canonical(manifest), hashlib.sha256).hexdigest()
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return out_dir


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _read_bounded(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    import stat

    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("not a regular file")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("input too large")
        return data


def _unique_pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate key")
        result[k] = v
    return result


def verify_bundle(
    bundle: Path, key: bytes | None = None, require_authenticated: bool = False
) -> tuple[bool, str]:
    try:
        if bundle.is_symlink() or any(p.is_symlink() for p in bundle.parents):
            raise ValueError("symlink directory")
        if {p.name for p in bundle.iterdir()} != {"events.json", "manifest.json"}:
            raise ValueError("unexpected bundle contents")
        manifest = json.loads(
            _read_bounded(bundle / "manifest.json", 16384), object_pairs_hook=_unique_pairs
        )
        if not isinstance(manifest, dict) or set(manifest) not in (
            {"version", "algorithm", "files"},
            {"version", "algorithm", "files", "hmac_sha256"},
        ):
            raise ValueError("invalid manifest fields")
        if (
            type(manifest["version"]) is not int
            or manifest["version"] != 1
            or manifest["algorithm"] != "sha256"
        ):
            raise ValueError("unsupported version or algorithm")
        if not isinstance(manifest["files"], dict) or set(manifest["files"]) != {"events.json"}:
            raise ValueError("required evidence file missing")
        data = _read_bounded(bundle / "events.json", 8 * 1024 * 1024)
        parsed = json.loads(data, object_pairs_hook=_unique_pairs)
        if not isinstance(parsed, list) or len(parsed) > 10000:
            raise ValueError("invalid event collection")
        for event in parsed:
            EvidenceEvent(**event)
        for name, expected in manifest["files"].items():
            if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise ValueError("invalid digest")
            if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected):
                return False, f"hash mismatch: {name}"
        if key is not None or require_authenticated or "hmac_sha256" in manifest:
            signature = manifest.pop("hmac_sha256", None)
            if (
                not key
                or not isinstance(signature, str)
                or not re.fullmatch(r"[0-9a-f]{64}", signature)
                or not hmac.compare_digest(
                    signature, hmac.new(key, _canonical(manifest), hashlib.sha256).hexdigest()
                )
            ):
                return False, "HMAC verification failed"
        return True, "verified"
    except (OSError, KeyError, ValueError, TypeError, RecursionError) as exc:
        return False, f"malformed bundle: {exc}"
