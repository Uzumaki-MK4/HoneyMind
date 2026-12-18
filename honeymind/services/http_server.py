"""
Flask-based HTTP honeypot.

Presents a plausible internal web application on the same persona the SSH
honeypot serves, and routes every request through the web attack mapper.

THREE DESIGN DECISIONS WORTH KNOWING:

1. **Requests are grouped into sessions by source IP.** HTTP is stateless,
   but intelligence is not: a scanner firing 200 requests is *one* actor with
   *one* intent. Treating each request as its own session would produce 200
   meaningless profiles and destroy the signal. Sessions close after an idle
   timeout, so a returning attacker is correctly treated as a new engagement.

2. **Every response header impersonates nginx.** Flask advertises Werkzeug by
   default, and the persona says nginx on Ubuntu. A single honest header
   would contradict everything the SSH side claims, so the `Server` header,
   the 404 body and the error pages are all replaced.

3. **Requests are logged as CommandEvents.** Reusing the shell pipeline's
   event type means the profiler, risk scoring, ATT&CK storage and the report
   generator all work on web traffic without a line of change.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

from flask import Flask, Response, jsonify, request

from honeymind.config import AUTH, SERVICE
from honeymind.intelligence.attacker_profiler import AttackerProfiler
from honeymind.intelligence.session_logger import (
    CommandEvent,
    Session,
    SessionLogger,
)
from honeymind.intelligence.web_attack_mapper import (
    WebAttackMapper,
    WebRequest,
)
from honeymind.peer import source_address
from honeymind.services import web_content as C

log = logging.getLogger("honeymind.http")
logging.getLogger("werkzeug").setLevel(logging.ERROR)

SERVER_HEADER = "nginx/1.18.0 (Ubuntu)"
SESSION_IDLE_TIMEOUT_S = 300


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# Session grouping
# --------------------------------------------------------------------------


class WebSessionTracker:
    """Groups stateless HTTP requests into per-source-IP sessions."""

    def __init__(self, logger: SessionLogger, idle_timeout: int = SESSION_IDLE_TIMEOUT_S) -> None:
        self.logger = logger
        self.idle_timeout = idle_timeout
        self._sessions: dict[str, tuple[Session, float]] = {}
        self._login_attempts: dict[str, int] = {}
        self._lock = threading.Lock()
        self.profiler = AttackerProfiler()

    def get(self, src_ip: str, src_port: int = 0, user_agent: str = "") -> Session:
        """Return the live session for this IP, opening one if needed."""
        now = time.time()
        with self._lock:
            entry = self._sessions.get(src_ip)
            if entry is not None:
                session, last_seen = entry
                if now - last_seen <= self.idle_timeout:
                    self._sessions[src_ip] = (session, now)
                    return session
                self._close(src_ip, session)

            session = Session(
                protocol="http",
                src_ip=src_ip,
                src_port=src_port,
                client_version=user_agent[:200],
            )
            self._sessions[src_ip] = (session, now)
        self.logger.open_session(session)
        log.info("http session %s opened from %s (%s)", session.session_id, src_ip, "[OMITTED]")
        return session

    def reap(self) -> None:
        """Close sessions that have gone idle."""
        now = time.time()
        with self._lock:
            stale = [
                ip for ip, (_, last) in self._sessions.items() if now - last > self.idle_timeout
            ]
            for ip in stale:
                session, _ = self._sessions[ip]
                self._close(ip, session)

    def close_all(self) -> None:
        with self._lock:
            for ip, (session, _) in list(self._sessions.items()):
                self._close(ip, session)

    def _close(self, src_ip: str, session: Session) -> None:
        """Profile and persist. Caller must hold the lock."""
        self._sessions.pop(src_ip, None)
        self._login_attempts.pop(src_ip, None)
        try:
            profile = self.profiler.profile(session)
            session.profile = profile.to_dict()
            self.logger.close_session(session)
            log.info(
                "http session %s closed: %d requests, %s risk (%d/100)",
                session.session_id,
                len(session.commands),
                profile.risk_level,
                profile.risk_score,
            )
        except Exception:
            log.exception("failed to close http session %s", session.session_id)

    # -- login policy mirrors the SSH honeypot -----------------------------

    def login_attempt(self, src_ip: str) -> bool:
        """Reject the first few attempts, then accept.

        Same reasoning as the SSH side: instant success on the first guess is
        a tell, and rejecting a couple of attempts harvests the attacker's
        whole credential list instead of only its first entry.
        """
        with self._lock:
            self._login_attempts[src_ip] = self._login_attempts.get(src_ip, 0) + 1
            return self._login_attempts[src_ip] > AUTH.reject_first_n


# --------------------------------------------------------------------------
# The honeypot
# --------------------------------------------------------------------------


class HTTPHoneypot:
    """Serves a fake internal web application and analyses every request."""

    def __init__(
        self, logger: SessionLogger, host: str = SERVICE.http_host, port: int = SERVICE.http_port
    ) -> None:
        self.logger = logger
        self.host, self.port = host, port
        self.mapper = WebAttackMapper()
        self.tracker = WebSessionTracker(logger)
        self.app = Flask(__name__)
        self.app.config["MAX_CONTENT_LENGTH"] = SERVICE.max_http_body_bytes
        self.app.config["TRUSTED_PROXIES"] = ()
        self._register_routes()
        self._register_hooks()
        self._server = None
        self._stop = threading.Event()

    # ------------------------------------------------------------------

    def _register_hooks(self) -> None:
        app = self.app

        @app.after_request
        def impersonate_nginx(resp: Response) -> Response:
            """Replace every header that would betray Flask."""
            resp.headers["Server"] = SERVER_HEADER
            resp.headers.pop("X-Powered-By", None)
            # `Connection` is hop-by-hop: PEP 3333 forbids a WSGI app from
            # setting it, and the server manages it anyway.
            return resp

        @app.errorhandler(404)
        def not_found(_e):
            return Response(C.NGINX_404, status=404, mimetype="text/html")

        @app.errorhandler(403)
        def forbidden(_e):
            return Response(C.NGINX_403, status=403, mimetype="text/html")

        @app.errorhandler(500)
        def server_error(_e):
            return Response(C.NGINX_500, status=500, mimetype="text/html")

        @app.errorhandler(405)
        def wrong_method(_e):
            return Response(
                C.NGINX_405 if hasattr(C, "NGINX_405") else C.NGINX_404,
                status=405,
                mimetype="text/html",
            )

        @app.before_request
        def analyse():
            """Record and classify every request before it is served."""
            try:
                self._record(request)
            except Exception:
                log.exception("failed to record request")

    # ------------------------------------------------------------------

    def _record(self, req) -> None:
        src_ip = source_address(
            req.remote_addr or "",
            req.headers.get("X-Forwarded-For", ""),
            self.app.config["TRUSTED_PROXIES"],
        )
        user_agent = req.headers.get("User-Agent", "")

        body = ""
        if req.method in ("POST", "PUT", "PATCH"):
            body = req.get_data(cache=True, as_text=True)[: SERVICE.max_http_body_bytes]

        session = self.tracker.get(src_ip, 0, user_agent)

        web_req = WebRequest(
            method=req.method,
            path=req.path,
            query=req.query_string.decode("utf-8", "replace"),
            body=body,
            headers=dict(req.headers),
            src_ip=src_ip,
            user_agent=user_agent,
        )
        verdict = self.mapper.analyse(web_req)

        label = f"{req.method} {req.path}"
        if web_req.query:
            label += f"?{web_req.query}"

        event = CommandEvent(
            ts=_now(),
            command=label[:500],
            output="",
            handled_by="scanner"
            if verdict.scanner
            else ("attack" if verdict.is_attack else "http"),
            latency_ms=0.0,
            cwd="/var/www/html",
            as_root=False,
        )
        self.logger.log_command(session, event, verdict.matches)
        self.logger.log_http_request(
            src_ip=src_ip,
            method=req.method,
            path=req.path,
            user_agent=user_agent,
            headers=dict(req.headers),
            body=body,
            status=0,
            session_id=session.session_id,
        )

        # Keep the live assessment current. Profiling is pure regex and
        # arithmetic -- cheap enough to run often, and re-running every few
        # requests keeps the dashboard truthful during an active campaign
        # instead of reporting zero risk until the idle timeout fires.
        if len(session.commands) % 5 == 0:
            try:
                session.profile = self.tracker.profiler.profile(session).to_dict()
                self.logger.update_profile(session)
            except Exception:
                log.exception("live profiling failed")

        if verdict.is_attack:
            log.warning(
                "http attack from %s: %s -> %s [%s]%s",
                src_ip,
                "[OMITTED]",
                ", ".join(verdict.technique_ids) or "-",
                "; ".join(verdict.attack_classes) or "-",
                f" scanner={verdict.scanner}" if verdict.scanner else "",
            )

    # ------------------------------------------------------------------

    def _register_routes(self) -> None:
        app = self.app

        @app.route("/")
        def index():
            return Response(C.INDEX, mimetype="text/html")

        @app.route("/index.html")
        def index_html():
            return Response(C.INDEX, mimetype="text/html")

        @app.route("/robots.txt")
        def robots():
            return Response(C.ROBOTS, mimetype="text/plain")

        # -- authentication ---------------------------------------------
        @app.route("/login", methods=["GET", "POST"])
        def login():
            if request.method == "GET":
                return Response(C.login_page(), mimetype="text/html")

            username = request.form.get("username", "")
            password = request.form.get("password", "")
            src_ip = source_address(
                request.remote_addr or "",
                request.headers.get("X-Forwarded-For", ""),
                self.app.config["TRUSTED_PROXIES"],
            )
            session = self.tracker.get(src_ip)
            accepted = self.tracker.login_attempt(src_ip)
            self.logger.log_auth(session, username, password, accepted)

            # Real login forms are slow -- a bcrypt check costs ~100ms and an
            # instant rejection is itself a fingerprint.
            time.sleep(0.15 if accepted else 0.35)

            if accepted:
                return Response(C.ADMIN, mimetype="text/html")
            return Response(
                C.login_page("Invalid username or password."),
                status=401,
                mimetype="text/html",
            )

        # -- admin surface ------------------------------------------------
        @app.route("/admin")
        @app.route("/admin/")
        @app.route("/administrator")
        @app.route("/administrator/")
        @app.route("/admin/<path:rest>")
        def admin_area(rest: str = ""):
            """Always demands a login.

            Returning 401 rather than 404 confirms the path exists, which is
            what keeps an attacker probing it -- and probing is the behaviour
            we want to record.
            """
            return Response(
                C.login_page("Session expired. Please sign in again."),
                status=401,
                mimetype="text/html",
            )

        @app.route("/wp-admin/", defaults={"rest": ""})
        @app.route("/wp-admin/<path:rest>")
        @app.route("/wp-login.php")
        def wordpress(rest: str = ""):
            # No WordPress here -- but a 404 from nginx is the honest tell a
            # real non-WordPress server gives.
            return Response(C.NGINX_404, status=404, mimetype="text/html")

        @app.route("/phpmyadmin/", defaults={"rest": ""})
        @app.route("/phpmyadmin/<path:rest>")
        @app.route("/pma/", defaults={"rest": ""})
        def phpmyadmin(rest: str = ""):
            return Response(C.NGINX_403, status=403, mimetype="text/html")

        # -- bait files ---------------------------------------------------
        @app.route("/.env")
        def dotenv():
            """Deliberately exposed. This is the highest-value bait we have:
            fetching it is unambiguous intent, and it corroborates the
            credentials the SSH side already leaks."""
            return Response(C.DOT_ENV, mimetype="text/plain")

        @app.route("/config.php")
        @app.route("/wp-config.php")
        def config_php():
            # A real server with PHP enabled executes this and returns an
            # empty body. Returning the source would prove no PHP handler
            # exists, which contradicts the nginx config the SSH side shows.
            return Response("", mimetype="text/html")

        @app.route("/upload.php", methods=["GET", "POST"])
        def upload():
            if request.method == "GET":
                return Response(C.UPLOAD, mimetype="text/html")
            files = request.files
            name = ""
            if files:
                first = next(iter(files.values()), None)
                name = getattr(first, "filename", "") or ""
            # Accepting the upload keeps a web-shell attacker engaged, and
            # nothing is ever written to disk or executed.
            return Response(
                f"Uploaded to /var/www/html/uploads/{name}",
                mimetype="text/plain",
            )

        @app.route("/docs")
        def docs():
            return Response(C.DOCS, mimetype="text/html")

        # -- API ------------------------------------------------------------
        @app.route("/api/v1/status")
        def api_status():
            return jsonify(C.API_STATUS)

        @app.route("/api/v1/users")
        def api_users():
            auth = request.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return jsonify(C.API_USERS_UNAUTH), 401
            return jsonify(C.API_USERS)

        @app.route("/api/v1/reports")
        def api_reports():
            report_id = request.args.get("id", "")
            if not report_id:
                return jsonify({"error": "missing parameter: id"}), 400
            return jsonify(
                {
                    "id": report_id,
                    "title": f"Report {report_id}",
                    "status": "generated",
                    "rows": 1284,
                    "generated_at": "2024-06-15T02:00:04Z",
                }
            )

        @app.route("/api/v1/export", methods=["POST"])
        def api_export():
            return jsonify({"job_id": "exp_9f3c1a2b", "status": "queued"}), 202

        @app.route("/api/<path:rest>")
        def api_catchall(rest: str):
            return jsonify({"error": "not found", "path": f"/api/{rest}"}), 404

        # -- everything else ------------------------------------------------
        @app.route(
            "/<path:rest>", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"]
        )
        def catchall(rest: str):
            return Response(C.NGINX_404, status=404, mimetype="text/html")

    # ------------------------------------------------------------------

    def start(self) -> None:
        """Run the honeypot. Uses waitress if present, Flask otherwise."""
        log.info("HTTP honeypot listening on %s:%d", self.host, self.port)
        reaper = threading.Thread(target=self._reap_loop, daemon=True, name="http-session-reaper")
        reaper.start()
        try:
            from waitress import create_server

            self._server = create_server(
                self.app,
                host=self.host,
                port=self.port,
                threads=4,
                connection_limit=64,
                channel_timeout=30,
                max_request_body_size=SERVICE.max_http_body_bytes,
                max_request_header_size=8192,
                ident=SERVER_HEADER,
            )
            self._server.run()
        except ImportError:
            self.app.run(
                host=self.host, port=self.port, threaded=True, debug=False, use_reloader=False
            )

    def _reap_loop(self) -> None:
        while not self._stop.wait(30):
            try:
                self.tracker.reap()
            except Exception:
                log.exception("session reaper failed")

    def stop(self) -> None:
        self._stop.set()
        if self._server is not None:
            self._server.close()
        self.tracker.close_all()


__all__ = ["SERVER_HEADER", "HTTPHoneypot", "WebSessionTracker"]
