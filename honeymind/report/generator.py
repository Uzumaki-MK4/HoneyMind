"""
HTML threat-intelligence report generator.

Reads a finished session back out of SQLite and renders a self-contained
report: what happened, mapped to ATT&CK, with the risk score broken down
into the indicators that produced it.

The breakdown matters more than the number. A risk score an analyst cannot
audit is one they will not act on, so every point in the total is traceable
to a named indicator and the command that triggered it.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from honeymind.config import BASE_DIR, DB_PATH
from honeymind.intelligence.attack_mapper import TACTIC_ORDER, TECHNIQUES

TEMPLATE_DIR = Path(__file__).parent
REPORT_DIR = BASE_DIR / "data" / "reports"


class ReportGenerator:
    """Renders per-session and aggregate threat-intelligence reports."""

    def __init__(self, db_path: Path | str = DB_PATH, out_dir: Path | str = REPORT_DIR) -> None:
        self.db_path = Path(db_path)
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    # ------------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def generate(self, session_id: str, out_path: Path | str | None = None) -> Path:
        """Render the report for one session and return the file path."""
        conn = self._connect()
        try:
            session = conn.execute(
                "SELECT * FROM sessions WHERE session_id=?", (session_id,)
            ).fetchone()
            if session is None:
                raise ValueError(f"no such session: {session_id}")

            events = conn.execute(
                "SELECT * FROM events WHERE session_id=? ORDER BY id",
                (session_id,),
            ).fetchall()
            techs = conn.execute(
                "SELECT * FROM techniques WHERE session_id=? ORDER BY id",
                (session_id,),
            ).fetchall()
            creds = conn.execute(
                "SELECT * FROM credentials WHERE session_id=? ORDER BY id",
                (session_id,),
            ).fetchall()
        finally:
            conn.close()

        ctx = self._build_context(session, events, techs, creds)
        html = self.env.get_template("template.html").render(**ctx)

        path = Path(out_path) if out_path else (self.out_dir / f"honeymind_{session_id}.html")
        path.write_text(html, encoding="utf-8")
        return path

    # ------------------------------------------------------------------

    def _build_context(self, session, events, techs, creds) -> dict:
        # Techniques a command triggered, keyed by command text so the
        # timeline can annotate each row without a second query per event.
        per_command: dict[str, list[str]] = {}
        for t in techs:
            per_command.setdefault(t["command"], []).append(t["technique_id"])

        timeline = [
            {
                "ts": e["ts"],
                "command": e["command"],
                "handled_by": e["handled_by"] or "cache",
                "as_root": bool(e["as_root"]),
                "techniques": sorted(set(per_command.get(e["command"], []))),
            }
            for e in events
        ]

        # Group techniques by tactic, in kill-chain order, with a usage count
        # and one representative command as evidence.
        grouped: dict[str, list[dict]] = {}
        seen: dict[str, dict] = {}
        for t in techs:
            tid = t["technique_id"]
            if tid in seen:
                seen[tid]["count"] += 1
                continue
            tech = TECHNIQUES.get(tid)
            entry = {
                "id": tid,
                "name": t["technique_name"] or (tech.name if tech else tid),
                "tactic": t["tactic"] or (tech.tactic if tech else "Unknown"),
                "url": tech.url if tech else f"https://attack.mitre.org/techniques/{tid}/",
                "count": 1,
                "example": t["command"][:90],
            }
            seen[tid] = entry
            grouped.setdefault(entry["tactic"], []).append(entry)

        techniques_by_tactic = {
            tactic: sorted(grouped[tactic], key=lambda e: e["id"])
            for tactic in TACTIC_ORDER
            if tactic in grouped
        }

        # Kill chain: first appearance of each technique, in observed order.
        chain, chain_seen = [], set()
        for t in techs:
            if t["technique_id"] not in chain_seen:
                chain_seen.add(t["technique_id"])
                chain.append(
                    {
                        "id": t["technique_id"],
                        "name": t["technique_name"] or "",
                    }
                )

        profile = self._profile_from_row(session, techs, timeline)

        geo_parts = [session["city"], session["country"], session["asn"]]
        geo_str = ", ".join(p for p in geo_parts if p) or "Not resolved"

        return {
            "s": {
                "session_id": session["session_id"],
                "protocol": session["protocol"],
                "src_ip": session["src_ip"],
                "src_port": session["src_port"],
                "client_version": session["client_version"],
                "started_at": session["started_at"],
                "ended_at": session["ended_at"],
                "duration_s": session["duration_s"],
                "escalated_to_root": bool(session["escalated"]),
            },
            "p": profile,
            "stats": {"command_count": session["command_count"]},
            "credentials": [dict(c) for c in creds],
            "timeline": timeline,
            "kill_chain": chain,
            "techniques_by_tactic": techniques_by_tactic,
            "geo_str": geo_str,
            "guardrails": self._guardrail_summary(events),
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

    @staticmethod
    def _rebuild_matches(techs) -> list:
        """Reconstruct TechniqueMatch objects from stored rows.

        Without this the profiler would fall back to re-mapping command text
        with the shell rules, which cannot parse HTTP request lines -- a web
        session's report would then contradict the live dashboard.
        """
        from honeymind.intelligence.attack_mapper import TechniqueMatch
        from honeymind.intelligence.web_attack_mapper import ALL_TECHNIQUES

        matches = []
        for t in techs:
            tech = ALL_TECHNIQUES.get(t["technique_id"])
            if tech is None:
                continue
            matches.append(
                TechniqueMatch(
                    technique=tech,
                    command=t["command"],
                    confidence=t["confidence"] or 0.9,
                    matched_by=t["matched_by"] or "rule",
                )
            )
        return matches

    @staticmethod
    def _profile_from_row(session, techs, timeline) -> dict:
        """Rebuild the profile view the template needs from stored columns.

        The live profiler already computed this at session close; the report
        re-derives the presentation fields from the persisted row so a report
        can be regenerated later from the database alone.
        """
        from honeymind.intelligence.attacker_profiler import (
            AttackerProfiler,
            extract_iocs,
        )
        from honeymind.intelligence.session_logger import (
            CommandEvent,
            Session,
        )

        rebuilt = Session(
            session_id=session["session_id"],
            protocol=session["protocol"] or "ssh",
            src_ip=session["src_ip"] or "",
            started_at=session["started_at"],
            ended_at=session["ended_at"],
        )
        rebuilt.escalated_to_root = bool(session["escalated"])
        rebuilt.techniques = ReportGenerator._rebuild_matches(techs)
        rebuilt.commands = [
            CommandEvent(
                ts=e["ts"],
                command=e["command"],
                output="",
                handled_by=e["handled_by"] or "cache",
                latency_ms=0.0,
                as_root=e["as_root"],
            )
            for e in timeline
        ]
        profile = AttackerProfiler().profile(rebuilt)
        d = profile.to_dict()
        d["iocs"] = extract_iocs([e["command"] for e in timeline])
        return d

    @staticmethod
    def _guardrail_summary(events) -> dict:
        """Injection attempts, recovered from the response tier recorded."""
        blocked = [e for e in events if (e["handled_by"] or "") == "shield"]
        return {
            "total_attempts": len(blocked),
            "by_category": {"intercepted": len(blocked)} if blocked else {},
            "examples": [e["command"][:120] for e in blocked[:10]],
        }

    # ------------------------------------------------------------------

    def generate_all(self, min_commands: int = 1) -> list[Path]:
        """Render a report for every session that actually did something."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT session_id FROM sessions WHERE command_count >= ? ORDER BY started_at DESC",
                (min_commands,),
            ).fetchall()
        finally:
            conn.close()
        return [self.generate(r["session_id"]) for r in rows]

    def latest(self) -> Path | None:
        """Render the most recent session that ran at least one command."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT session_id FROM sessions WHERE command_count > 0 "
                "ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        return self.generate(row["session_id"]) if row else None


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Generate HoneyMind threat intelligence reports")
    ap.add_argument("session_id", nargs="?", help="session to report on (default: most recent)")
    ap.add_argument("--all", action="store_true", help="generate a report for every session")
    ap.add_argument("--out", help="output file path")
    args = ap.parse_args()

    gen = ReportGenerator()
    if args.all:
        paths = gen.generate_all()
        for p in paths:
            print(f"  {p}")
        print(f"\n{len(paths)} report(s) written to {gen.out_dir}")
    elif args.session_id:
        print(gen.generate(args.session_id, args.out))
    else:
        path = gen.latest()
        if path is None:
            print("No sessions with commands found.")
            return 1
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
