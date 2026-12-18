"""Read-only evidence review; run with Streamlit."""

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

import streamlit as st

from honeymind.config import DB_PATH
from honeymind.evidence import build_timeline, replay, verify_bundle
from honeymind.intelligence.attack_mapper import AttackMapper
from honeymind.timeline import load_database

st.set_page_config(page_title="HoneyMind Evidence", layout="wide")
st.markdown(
    "<style>.block-container{max-width:1500px;padding-top:2rem}</style>", unsafe_allow_html=True
)
st.title("Incident timeline and evidence review")
st.caption("Technique candidates are observations, not proof of intent or identity.")
source = st.radio("Data source", ["Synthetic / exported bundle", "Live SQLite (read-only)"])
bundle = (
    st.text_input("Local evidence bundle directory", "synthetic-demo")
    if source.startswith("Synthetic")
    else ""
)
if not bundle and source.startswith("Synthetic"):
    st.info("Create a synthetic bundle with python -m honeymind.demo synthetic-demo")
    st.stop()
valid, status = (
    verify_bundle(Path(bundle))
    if bundle
    else (True, "Live SQLite is unauthenticated; no integrity guarantee")
)
st.write(
    {"integrity": status, "authentication": "No key supplied; trusted-manifest comparison only"}
)
if not valid:
    st.warning("No evidence displayed: verification failed.")
    st.stop()
try:
    if bundle:
        events = json.loads((Path(bundle) / "events.json").read_text())
        timeline = build_timeline(events)
    else:
        timeline = load_database(Path(st.text_input("SQLite path", str(DB_PATH))))
except (OSError, sqlite3.Error, ValueError, TypeError):
    st.error("Cannot read valid evidence from this source. Check the path and schema.")
    st.stop()
st.caption(
    "Observed behavior is shown below. Inferred intent: unknown unless explicitly reviewed. Source labels do not authenticate collection provenance."
)
if not timeline:
    st.info("No observations available.")
    st.stop()
sessions = st.multiselect("Sessions", sorted({e.session_id for e in timeline}))
protocols = st.multiselect("Protocols", ["ssh", "http"], default=["ssh", "http"])
selected = [
    asdict(e)
    for e in timeline
    if (not sessions or e.session_id in sessions) and e.protocol in protocols
]
one, two, three = st.columns(3)
one.metric("Observed events", len(selected))
two.metric("Sessions", len({e["session_id"] for e in selected}))
three.metric("Protocols", len({e["protocol"] for e in selected}))
st.dataframe(
    [
        {
            "UTC": e["timestamp_utc"],
            "Session": e["session_id"],
            "Protocol": e["protocol"],
            "Observation": e["observation"],
            "Technique candidates": ", ".join(e["technique_candidates"]) or "None",
            "Evidence": ", ".join(e["evidence_refs"]),
        }
        for e in selected
    ],
    use_container_width=True,
    hide_index=True,
)
st.caption(
    "Confidence values are rule heuristics, not calibrated probabilities. Redaction may change classifications."
)
st.subheader("Correlation review")
st.write(
    "Shared addresses alone do not establish identity. NAT and proxies may combine unrelated activity."
)
for event in selected:
    if event["correlation_reason"].startswith("Hypothesis"):
        st.text(event["correlation_reason"])
        st.selectbox(
            "Analyst review (session-local)",
            ["Unreviewed", "Reject", "Needs investigation"],
            key=event["event_id"],
        )
st.subheader("Evidence review")
st.caption(
    "Sanitized observations and references. Export does not authenticate the original collection."
)
st.download_button(
    "Export sanitized selection",
    json.dumps(selected, indent=2),
    "sanitized-events.json",
    "application/json",
)
if st.button("Replay classifications offline"):
    st.json(replay(selected, AttackMapper().map_command))
st.caption(
    "Replay calls local classification rules only. HTTP reconstruction and unknown rule versions are explicitly unsupported."
)
