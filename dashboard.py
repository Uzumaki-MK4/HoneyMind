"""
HoneyMind live monitoring dashboard.

    streamlit run dashboard.py

Reads the same SQLite database the honeypot writes to, so it works whether
the honeypot is running right now or you are reviewing yesterday's captures.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from honeymind.config import DB_PATH, PERSONA
from honeymind.intelligence.attack_mapper import TACTIC_ORDER

st.set_page_config(
    page_title="HoneyMind",
    page_icon="🍯",
    layout="wide",
    initial_sidebar_state="expanded",
)

RISK_COLOURS = {
    "Low": "#3fb950",
    "Medium": "#d29922",
    "High": "#f85149",
    "Critical": "#da3633",
}

st.markdown(
    """
<style>
  .block-container{padding-top:2rem;max-width:1500px}
  [data-testid="stMetricValue"]{font-size:1.9rem}
  .risk-chip{display:inline-block;padding:2px 10px;border-radius:11px;
    font-size:.75rem;font-weight:700}
  code{font-size:.82rem}
</style>
""",
    unsafe_allow_html=True,
)


# --------------------------------------------------------------------------
# Data access
# --------------------------------------------------------------------------


@st.cache_data(ttl=3)
def load(query: str, params: tuple = ()) -> pd.DataFrame:
    """Query the honeypot database.

    Cached for 3s so a 2s auto-refresh does not hammer SQLite while still
    feeling live.
    """
    try:
        with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True) as conn:
            return pd.read_sql_query(query, conn, params=params)
    except (sqlite3.Error, pd.errors.DatabaseError):
        return pd.DataFrame()


def risk_chip(level: str) -> str:
    colour = RISK_COLOURS.get(level, "#8b949e")
    return (
        f'<span class="risk-chip" style="background:{colour}22;'
        f'color:{colour};border:1px solid {colour}55">{level}</span>'
    )


# --------------------------------------------------------------------------
# Sidebar
# --------------------------------------------------------------------------

with st.sidebar:
    st.title("🍯 HoneyMind")
    st.caption("AI-Powered Intelligent Honeypot")
    st.markdown("---")
    st.markdown(f"""
    **Persona**
    `{PERSONA.username}@{PERSONA.hostname}`
    {PERSONA.distro_name} {PERSONA.distro_version}
    {PERSONA.kernel}
    """)
    st.markdown("---")
    auto = st.toggle("Auto-refresh", value=True, help="Reload every 3 seconds")
    show_probes = st.toggle(
        "Include probe-only sessions",
        value=False,
        help="Connections that authenticated but ran no commands — mostly brute-force scanners",
    )
    st.markdown("---")
    st.caption(f"DB: `{DB_PATH.name}`")
    st.caption(datetime.now(timezone.utc).strftime("%H:%M:%S UTC"))

if auto:
    st.markdown('<meta http-equiv="refresh" content="3">', unsafe_allow_html=True)

min_cmds = 0 if show_probes else 1
sessions = load(
    "SELECT * FROM sessions WHERE command_count >= ? ORDER BY started_at DESC",
    (min_cmds,),
)
techniques = load("SELECT * FROM techniques")
events = load("SELECT * FROM events")
creds = load("SELECT * FROM credentials")

st.title("Live Threat Monitor")
if not sessions.empty and sessions["session_id"].str.startswith("synthetic-").all():
    st.caption("Synthetic demonstration data only. Scores are heuristic, not verified intent.")

if sessions.empty:
    st.info(
        "No sessions captured yet.\n\n"
        "Start the honeypot with `python main.py`, then either connect "
        "manually with `ssh ubuntu@localhost -p 2222` or replay an attack "
        "with `python tools/attack_simulator.py`."
    )
    st.stop()

# --------------------------------------------------------------------------
# KPI row
# --------------------------------------------------------------------------

active = sessions[sessions["ended_at"].isna()]
c1, c2, c3, c4, c5, c6 = st.columns(6)
c1.metric("Sessions", len(sessions), f"{len(active)} active" if len(active) else None)
c2.metric("Commands", int(sessions["command_count"].sum()))
c3.metric("Unique IPs", sessions["src_ip"].nunique())
c4.metric("Techniques", techniques["technique_id"].nunique() if not techniques.empty else 0)
c5.metric("Root escalations", int(sessions["escalated"].sum()))
crit = int((sessions["risk_level"].isin(["High", "Critical"])).sum())
c6.metric("High / Critical", crit)

st.markdown("---")

tabs = st.tabs(
    [
        "Sessions",
        "MITRE ATT&CK",
        "Credentials",
        "Session Detail",
    ]
)

# --------------------------------------------------------------------------
# Sessions
# --------------------------------------------------------------------------

with tabs[0]:
    left, right = st.columns([3, 2])

    with left:
        st.subheader("Recent sessions")
        view = sessions.copy()
        view["intents"] = view["intents"].apply(lambda x: ", ".join(json.loads(x)[:2]) if x else "")
        view["tools"] = view["tools"].apply(lambda x: ", ".join(json.loads(x)) if x else "")
        st.dataframe(
            view[
                [
                    "session_id",
                    "src_ip",
                    "username",
                    "command_count",
                    "escalated",
                    "risk_score",
                    "risk_level",
                    "skill_level",
                    "intents",
                    "tools",
                    "duration_s",
                ]
            ].rename(
                columns={
                    "session_id": "Session",
                    "src_ip": "Source IP",
                    "username": "User",
                    "command_count": "Cmds",
                    "escalated": "Root",
                    "risk_score": "Risk",
                    "risk_level": "Level",
                    "skill_level": "Skill",
                    "intents": "Intent",
                    "tools": "Tools",
                    "duration_s": "Secs",
                }
            ),
            use_container_width=True,
            hide_index=True,
            height=430,
            column_config={
                "Risk": st.column_config.ProgressColumn(
                    "Risk",
                    min_value=0,
                    max_value=100,
                    format="%d",
                ),
                "Root": st.column_config.CheckboxColumn("Root"),
            },
        )

    with right:
        st.subheader("Risk distribution")
        counts = (
            sessions["risk_level"]
            .value_counts()
            .reindex(["Low", "Medium", "High", "Critical"])
            .fillna(0)
            .astype(int)
        )
        fig = go.Figure(
            go.Bar(
                x=counts.values,
                y=counts.index,
                orientation="h",
                marker_color=[RISK_COLOURS[i] for i in counts.index],
                text=counts.values,
                textposition="outside",
            )
        )
        fig.update_layout(
            height=210,
            margin={"l": 0, "r": 20, "t": 8, "b": 8},
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            showlegend=False,
            xaxis_title=None,
            yaxis_title=None,
        )
        st.plotly_chart(fig, use_container_width=True)

        st.subheader("Attacker skill")
        skill = sessions["skill_level"].value_counts()
        fig2 = px.pie(
            values=skill.values,
            names=skill.index,
            hole=0.55,
            color_discrete_sequence=["#58a6ff", "#bc8cff", "#e3b341"],
        )
        fig2.update_layout(
            height=230,
            margin={"l": 0, "r": 0, "t": 8, "b": 8},
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            legend={"orientation": "h", "y": -0.1},
        )
        st.plotly_chart(fig2, use_container_width=True)

# --------------------------------------------------------------------------
# ATT&CK
# --------------------------------------------------------------------------

with tabs[1]:
    if techniques.empty:
        st.info("No techniques mapped yet.")
    else:
        left, right = st.columns(2)

        with left:
            st.subheader("Most frequent techniques")
            top = (
                techniques.groupby(["technique_id", "technique_name"])
                .size()
                .reset_index(name="count")
                .sort_values("count", ascending=True)
                .tail(15)
            )
            top["label"] = top["technique_id"] + " — " + top["technique_name"].str.slice(0, 34)
            fig = px.bar(
                top,
                x="count",
                y="label",
                orientation="h",
                color="count",
                color_continuous_scale="Oranges",
            )
            fig.update_layout(
                height=520,
                margin={"l": 0, "r": 10, "t": 8, "b": 8},
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                coloraxis_showscale=False,
                xaxis_title=None,
                yaxis_title=None,
            )
            st.plotly_chart(fig, use_container_width=True)

        with right:
            st.subheader("Kill-chain coverage")
            by_tactic = techniques["tactic"].value_counts()
            ordered = [(t, int(by_tactic.get(t, 0))) for t in TACTIC_ORDER]
            fig = go.Figure(
                go.Bar(
                    x=[c for _, c in ordered],
                    y=[t for t, _ in ordered],
                    orientation="h",
                    marker_color=["#e3b341" if c else "#21262d" for _, c in ordered],
                    text=[c or "" for _, c in ordered],
                    textposition="outside",
                )
            )
            fig.update_layout(
                height=520,
                margin={"l": 0, "r": 30, "t": 8, "b": 8},
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                yaxis={"autorange": "reversed"},
                xaxis_title=None,
                yaxis_title=None,
            )
            st.plotly_chart(fig, use_container_width=True)

        st.subheader("Technique detail")
        detail = (
            techniques.groupby(["technique_id", "technique_name", "tactic"])
            .agg(observations=("id", "count"), sessions=("session_id", "nunique"))
            .reset_index()
            .sort_values("observations", ascending=False)
        )
        detail["ATT&CK"] = (
            "https://attack.mitre.org/techniques/"
            + detail["technique_id"].str.replace(".", "/", regex=False)
            + "/"
        )
        st.dataframe(
            detail,
            use_container_width=True,
            hide_index=True,
            column_config={
                "ATT&CK": st.column_config.LinkColumn("Reference", display_text="MITRE")
            },
        )

# --------------------------------------------------------------------------
# Credentials
# --------------------------------------------------------------------------

with tabs[2]:
    if creds.empty:
        st.info("No credential attempts recorded yet.")
    else:
        left, right = st.columns(2)
        with left:
            st.subheader("Password evidence")
            st.info("Passwords are intentionally redacted by default.")
        with right:
            st.subheader("Most-tried usernames")
            top_u = creds["username"].value_counts().head(15).sort_values(ascending=True)
            fig = px.bar(
                x=top_u.values, y=top_u.index, orientation="h", color_discrete_sequence=["#bc8cff"]
            )
            fig.update_layout(
                height=420,
                margin={"l": 0, "r": 10, "t": 8, "b": 8},
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                xaxis_title=None,
                yaxis_title=None,
            )
            st.plotly_chart(fig, use_container_width=True)

        st.subheader("All attempts")
        st.dataframe(
            creds[["ts", "src_ip", "username", "accepted"]].sort_values("ts", ascending=False),
            use_container_width=True,
            hide_index=True,
        )

# --------------------------------------------------------------------------
# Session detail
# --------------------------------------------------------------------------

with tabs[3]:
    chosen = st.selectbox(
        "Session",
        sessions["session_id"].tolist(),
        format_func=lambda sid: (
            f"{sid} — {sessions.loc[sessions.session_id == sid, 'src_ip'].iloc[0]}"
            f" · {sessions.loc[sessions.session_id == sid, 'command_count'].iloc[0]} cmds"
            f" · {sessions.loc[sessions.session_id == sid, 'risk_level'].iloc[0]}"
        ),
    )
    row = sessions[sessions.session_id == chosen].iloc[0]

    a, b, c, d = st.columns(4)
    a.metric("Risk", f"{row['risk_score']}/100", row["risk_level"])
    b.metric("Skill", row["skill_level"] or "—")
    c.metric("Commands", int(row["command_count"]))
    d.metric("Root", "Yes" if row["escalated"] else "No")

    intents = json.loads(row["intents"] or "[]")
    tools = json.loads(row["tools"] or "[]")
    if intents:
        st.markdown("**Assessed intent:** " + " · ".join(intents))
    if tools:
        st.markdown("**Tooling detected:** " + ", ".join(tools))

    st.subheader("Command timeline")
    ev = events[events.session_id == chosen].copy()
    tq = techniques[techniques.session_id == chosen]
    tag_map = (
        tq.groupby("command")["technique_id"].apply(lambda x: " ".join(sorted(set(x)))).to_dict()
    )
    ev["ATT&CK"] = ev["command"].map(tag_map).fillna("—")
    ev["as_root"] = ev["as_root"].map({1: "root", 0: ""})
    st.dataframe(
        ev[["ts", "command", "ATT&CK", "handled_by", "as_root", "latency_ms"]].rename(
            columns={
                "ts": "Time",
                "command": "Command",
                "handled_by": "Tier",
                "as_root": "User",
                "latency_ms": "ms",
            }
        ),
        use_container_width=True,
        hide_index=True,
        height=460,
    )

    st.caption(f"Generate the full HTML report:  `python -m honeymind.report.generator {chosen}`")
