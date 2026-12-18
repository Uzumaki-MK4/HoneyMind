"""
Paramiko-based SSH honeypot.

Accepts attacker connections, presents a convincing interactive bash session,
and routes every command through the hybrid response engine while the
intelligence engine annotates it in real time.

Nothing an attacker types is ever executed. Every response is either a
deterministic emulation or generated text, which makes the honeypot safe by
construction -- there is no code path from attacker input to a real syscall.

KNOWN LIMITATION (state it in the report rather than overclaiming): Paramiko
is fingerprintable at the SSH transport layer. Its key-exchange algorithm
list and ordering differ from OpenSSH's, so a determined scanner comparing
handshakes can identify the server as a Python implementation regardless of
the version banner. HoneyMind's anti-fingerprinting works at the behavioural
layer -- filesystem coherence, response timing, persona consistency -- which
is what defeats an attacker reading output rather than a tool reading packets.
"""

from __future__ import annotations

import logging
import random
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import paramiko

from honeymind.config import (
    AUTH,
    HOST_KEY_PATH,
    LLM,
    SERVICE,
    TIMING,
)
from honeymind.config import PERSONA as P
from honeymind.intelligence.attack_mapper import AttackMapper
from honeymind.intelligence.attacker_profiler import AttackerProfiler
from honeymind.intelligence.session_logger import (
    CommandEvent,
    Session,
    SessionLogger,
)
from honeymind.services.shell import Shell, ShellState

log = logging.getLogger("honeymind.ssh")

# Paramiko logs its own handshake chatter at INFO; we only want warnings.
logging.getLogger("paramiko").setLevel(logging.WARNING)

# Control characters we handle in the line editor.
CTRL_C, CTRL_D, CTRL_L, CTRL_U, CTRL_W = "\x03", "\x04", "\x0c", "\x15", "\x17"
BACKSPACE = ("\x7f", "\x08")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# Paramiko server interface
# --------------------------------------------------------------------------


class HoneyMindServerInterface(paramiko.ServerInterface):
    """Authentication and channel policy for one connection."""

    def __init__(
        self,
        session: Session,
        logger: SessionLogger,
        attempt_counter: dict | None = None,
        counter_lock: threading.Lock | None = None,
    ) -> None:
        self.session = session
        self.logger = logger
        self.event = threading.Event()
        self.attempts = 0
        # Attempts are counted per source IP, not per connection. Most
        # brute-force bots open a fresh TCP connection for every guess, so a
        # per-connection counter would never reach the threshold and they
        # would never get in -- and a honeypot nobody enters collects no
        # post-authentication behaviour at all, which is the entire point.
        self._ip_attempts = attempt_counter if attempt_counter is not None else {}
        self._lock = counter_lock or threading.Lock()
        self.pty_requested = False
        self.exec_command: str | None = None

    # -- authentication ----------------------------------------------------

    def get_allowed_auths(self, username: str) -> str:
        return "password" if not AUTH.accept_public_key else "password,publickey"

    def check_auth_password(self, username: str, password: str) -> int:
        """Accept eventually, but not immediately.

        A honeypot that accepts the very first password it is offered is
        trivially detectable and also throws away data: by rejecting the
        first couple of attempts we look like a real host that was finally
        cracked, and we collect the attacker's whole credential list instead
        of just its first entry.
        """
        self.attempts += 1
        with self._lock:
            ip = self.session.src_ip
            self._ip_attempts[ip] = self._ip_attempts.get(ip, 0) + 1
            total = self._ip_attempts[ip]
        accepted = password in AUTH.instant_accept or (
            AUTH.accept_any_password and total > AUTH.reject_first_n
        )
        self.logger.log_auth(self.session, username, password, accepted)
        log.info(
            "auth %s %s:%s attempt=%d (ip total %d)",
            "ACCEPT" if accepted else "reject",
            self.session.src_ip,
            self.session.src_port,
            self.attempts,
            total,
        )
        # Real sshd takes ~1s to reject a bad password (PAM delay). Returning
        # instantly is itself a fingerprint.
        time.sleep(random.uniform(0.4, 1.1) if not accepted else random.uniform(0.1, 0.3))
        return paramiko.AUTH_SUCCESSFUL if accepted else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key) -> int:
        # Refusing keys forces password auth, which is what yields credentials.
        self.logger.log_auth(
            self.session,
            username,
            f"<publickey {key.get_name()} {key.get_fingerprint().hex()[:16]}>",
            False,
        )
        return paramiko.AUTH_FAILED

    def check_auth_none(self, username: str) -> int:
        return paramiko.AUTH_FAILED

    # -- channels ----------------------------------------------------------

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(
        self, channel, term, width, height, pixelwidth, pixelheight, modes
    ) -> bool:
        self.pty_requested = True
        return True

    def check_channel_shell_request(self, channel) -> bool:
        self.event.set()
        return True

    def check_channel_exec_request(self, channel, command) -> bool:
        """Handle `ssh host 'command'` -- the shape most bots use."""
        self.exec_command = (
            command.decode("utf-8", "replace") if isinstance(command, bytes) else str(command)
        )
        self.event.set()
        return True

    def check_channel_window_change_request(
        self, channel, width, height, pixelwidth, pixelheight
    ) -> bool:
        return True

    def check_channel_subsystem_request(self, channel, name) -> bool:
        # SFTP is out of scope; refusing is also what a locked-down box does.
        return False

    def check_channel_env_request(self, channel, name, value) -> bool:
        return True


# --------------------------------------------------------------------------
# The honeypot
# --------------------------------------------------------------------------


class SSHHoneypot:
    """Listens for SSH connections and drives an emulated shell per session."""

    def __init__(
        self,
        logger: SessionLogger,
        response_engine=None,
        host: str = SERVICE.ssh_host,
        port: int = SERVICE.ssh_port,
    ) -> None:
        self.logger = logger
        self.engine = response_engine
        self.host, self.port = host, port
        self.mapper = AttackMapper()
        self.profiler = AttackerProfiler(self.mapper)
        self.host_key = self._load_or_create_host_key()
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self.active_sessions: dict[str, Session] = {}
        # Shared across connections so repeated guesses from one address
        # accumulate toward the acceptance threshold.
        self._auth_attempts: dict[str, int] = {}
        self._auth_lock = threading.Lock()

    # -- host key ----------------------------------------------------------

    @staticmethod
    def _load_or_create_host_key() -> paramiko.RSAKey:
        """Reuse a stable host key across restarts.

        A honeypot whose host key changes on every restart trips every SSH
        client's known_hosts warning, which is an instant tell.
        """
        path = Path(HOST_KEY_PATH)
        if path.exists():
            return paramiko.RSAKey(filename=str(path))
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(str(path))
        path.chmod(0o600)
        log.info("generated new SSH host key at %s", path)
        return key

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(100)
        log.info("SSH honeypot listening on %s:%d", self.host, self.port)

        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except OSError:
                break
            threading.Thread(
                target=self._handle_connection,
                args=(client, addr),
                daemon=True,
                name=f"ssh-{addr[0]}:{addr[1]}",
            ).start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    # -- per-connection ----------------------------------------------------

    def _handle_connection(self, client: socket.socket, addr: tuple[str, int]) -> None:
        session = Session(protocol="ssh", src_ip=addr[0], src_port=addr[1])
        self.active_sessions[session.session_id] = session
        transport = None
        try:
            transport = paramiko.Transport(client)
            # Advertise as OpenSSH on Ubuntu rather than paramiko.
            transport.local_version = P.ssh_banner
            transport.add_server_key(self.host_key)

            iface = HoneyMindServerInterface(
                session,
                self.logger,
                self._auth_attempts,
                self._auth_lock,
            )
            # The session row must exist before start_server(), because
            # authentication happens inside it and log_auth() writes the
            # harvested credentials straight onto that row. Opening the
            # session afterwards would replace the row and discard them.
            self.logger.open_session(session)
            transport.start_server(server=iface)

            channel = transport.accept(20)
            session.client_version = transport.remote_version or ""
            self.logger.set_client_version(session)
            log.info(
                "session %s opened from %s:%s client=%r",
                session.session_id,
                addr[0],
                addr[1],
                session.client_version,
            )

            if channel is None:
                return
            if not iface.event.wait(20):
                return

            if iface.exec_command:
                self._handle_exec(channel, session, iface.exec_command)
            else:
                self._handle_shell(channel, session)

        except (paramiko.SSHException, EOFError, OSError) as exc:
            log.debug("session %s transport ended: %s", session.session_id, exc)
        finally:
            self._finalise(session)
            self.active_sessions.pop(session.session_id, None)
            for closeable in (transport, client):
                try:
                    closeable.close()
                except OSError:
                    log.debug("connection cleanup failed")

    # -- non-interactive `ssh host 'cmd'` ---------------------------------

    def _handle_exec(self, channel, session: Session, command: str) -> None:
        shell = Shell(ShellState())
        self._run_and_log(shell, session, channel, command, echo=False)
        try:
            channel.send_exit_status(0)
            channel.close()
        except OSError:
            log.debug("channel unavailable")

    # -- interactive shell -------------------------------------------------

    def _handle_shell(self, channel, session: Session) -> None:
        shell = Shell(ShellState())
        channel.settimeout(SERVICE.session_timeout_s)

        self._send(channel, P.motd)
        self._send(channel, shell.state.prompt)

        buf = ""
        cursor = 0
        hist_idx: int | None = None
        deadline = time.time() + SERVICE.session_timeout_s

        while time.time() < deadline:
            try:
                data = channel.recv(1024)
            except TimeoutError:
                break
            except OSError:
                break
            if not data:
                break

            text = data.decode("utf-8", "replace")
            i = 0
            while i < len(text):
                ch = text[i]

                # -- arrow keys / escape sequences --
                if ch == "\x1b" and text[i : i + 3].startswith("\x1b["):
                    code = text[i + 2] if len(text) > i + 2 else ""
                    if code == "A":  # up -- previous command
                        hist = shell.state.history
                        if hist:
                            hist_idx = len(hist) - 1 if hist_idx is None else max(0, hist_idx - 1)
                            buf, cursor = self._replace_line(channel, buf, cursor, hist[hist_idx])
                    elif code == "B":  # down -- next command
                        hist = shell.state.history
                        if hist and hist_idx is not None:
                            hist_idx += 1
                            if hist_idx >= len(hist):
                                hist_idx, new = None, ""
                            else:
                                new = hist[hist_idx]
                            buf, cursor = self._replace_line(channel, buf, cursor, new)
                    elif code == "C":  # right
                        if cursor < len(buf):
                            cursor += 1
                            self._send(channel, "\x1b[C")
                    elif code == "D" and cursor > 0:  # left
                        cursor -= 1
                        self._send(channel, "\x1b[D")
                    i += 3
                    continue

                # -- control characters --
                if ch in ("\r", "\n"):
                    self._send(channel, "\r\n")
                    line = buf.strip()
                    buf, cursor, hist_idx = "", 0, None
                    if line:
                        if len(session.commands) >= SERVICE.max_commands_per_session:
                            self._send(channel, "\r\nConnection closed.\r\n")
                            return
                        result = self._run_and_log(shell, session, channel, line, echo=True)
                        if result:
                            return  # attacker typed `exit`
                    self._send(channel, shell.state.prompt)
                    i += 1
                    continue

                if ch in BACKSPACE:
                    if cursor > 0:
                        buf = buf[: cursor - 1] + buf[cursor:]
                        cursor -= 1
                        self._redraw(channel, shell.state.prompt, buf, cursor)
                    i += 1
                    continue

                if ch == CTRL_C:
                    self._send(channel, "^C\r\n" + shell.state.prompt)
                    buf, cursor, hist_idx = "", 0, None
                    i += 1
                    continue

                if ch == CTRL_D:
                    if not buf:
                        self._send(channel, "logout\r\n")
                        return
                    i += 1
                    continue

                if ch == CTRL_U:
                    buf, cursor = "", 0
                    self._redraw(channel, shell.state.prompt, buf, cursor)
                    i += 1
                    continue

                if ch == CTRL_W:
                    head = buf[:cursor].rstrip()
                    head = head[: head.rfind(" ") + 1] if " " in head else ""
                    buf, cursor = head + buf[cursor:], len(head)
                    self._redraw(channel, shell.state.prompt, buf, cursor)
                    i += 1
                    continue

                if ch == CTRL_L:
                    self._send(channel, "\x1b[H\x1b[2J")
                    self._redraw(channel, shell.state.prompt, buf, cursor)
                    i += 1
                    continue

                if ch == "\t":
                    i += 1  # no completion; real bash would beep
                    continue

                if ord(ch) < 32:
                    i += 1
                    continue

                # -- printable --
                if len(buf) < SERVICE.max_line_length:
                    buf = buf[:cursor] + ch + buf[cursor:]
                    cursor += 1
                    if cursor == len(buf):
                        self._send(channel, ch)  # fast path: append
                    else:
                        self._redraw(channel, shell.state.prompt, buf, cursor)
                i += 1

    # -- command execution -------------------------------------------------

    def _run_and_log(self, shell: Shell, session: Session, channel, line: str, echo: bool) -> bool:
        """Execute one command, stream the response, record the intelligence.

        Returns True if the session should end.
        """
        started = time.perf_counter()
        result = shell.execute(line)

        # Injection screening runs on every command, not just the ones the
        # cache declined -- an attacker probing the model may well phrase it
        # as something the shell would otherwise answer.
        if self.engine is not None:
            verdict = self.engine.shield.screen(line)
            if verdict.is_injection:
                self.engine.injection_blocks += 1
                log.warning(
                    "session %s prompt injection blocked [%s]",
                    session.session_id,
                    verdict.category,
                )
                result.output = verdict.response
                result.needs_llm = False
                result.handled_by = "shield"

        if result.needs_llm and self.engine is not None:
            output = self.engine.generate(
                command=line,
                cwd=shell.state.cwd,
                is_root=shell.state.is_root,
                history=shell.state.history[-8:],
                channel=channel if LLM.stream else None,
            )
            handled_by = "llm"
        elif result.needs_llm:
            # No LLM configured -- fall back to bash's own answer for an
            # unknown invocation rather than emitting nothing.
            output = ""
            handled_by = "builtin"
        else:
            output = result.output
            handled_by = result.handled_by
        if result.handled_by == "shield":
            handled_by = "shield"

        latency_ms = round((time.perf_counter() - started) * 1000, 2)

        # Timing realism: a real box is neither instantaneous nor uniform.
        self._apply_timing(line, handled_by)

        # The LLM path already streamed its own bytes to the channel.
        if output and not (handled_by == "llm" and LLM.stream and self.engine is not None):
            self._send(channel, output.replace("\n", "\r\n") + "\r\n")

        if shell.state.is_root and not session.escalated_to_root:
            session.escalated_to_root = True
            log.warning("session %s simulated root escalation", session.session_id)

        techniques = self.mapper.map_command(line)
        event = CommandEvent(
            ts=_now(),
            command=line,
            output=output,
            handled_by=handled_by,
            latency_ms=latency_ms,
            cwd=shell.state.cwd,
            as_root=shell.state.is_root,
        )
        self.logger.log_command(session, event, techniques)

        if techniques:
            log.info(
                "session %s technique candidates: %s",
                session.session_id,
                ", ".join(t.technique.id for t in techniques),
            )

        return result.should_exit

    @staticmethod
    def _apply_timing(command: str, handled_by: str) -> None:
        """Sleep for however long a real box would have taken.

        Cache hits return in microseconds, which is *too* fast to be a real
        shell over a network. Commands that genuinely take time on a real
        server get proportionally longer delays.
        """
        if handled_by == "llm":
            return  # inference already cost real wall-clock time
        binary = command.strip().split()[0] if command.strip() else ""
        lo, hi = TIMING.slow_commands.get(
            binary,
            (TIMING.cache_min_ms / 1000, TIMING.cache_max_ms / 1000),
        )
        time.sleep(random.uniform(lo, hi))

    # -- channel helpers ---------------------------------------------------

    @staticmethod
    def _send(channel, text: str) -> None:
        try:
            channel.send(text.encode("utf-8", "replace"))
        except OSError:
            log.debug("channel unavailable")

    def _redraw(self, channel, prompt: str, buf: str, cursor: int) -> None:
        """Repaint the current line and reposition the cursor."""
        self._send(channel, "\r\x1b[K" + prompt + buf)
        back = len(buf) - cursor
        if back > 0:
            self._send(channel, f"\x1b[{back}D")

    def _replace_line(self, channel, buf: str, cursor: int, new: str) -> tuple[str, int]:
        self._send(channel, "\r\x1b[K")
        return new, len(new)

    # -- teardown ----------------------------------------------------------

    def _finalise(self, session: Session) -> None:
        """Profile and persist the session once the attacker disconnects."""
        try:
            profile = self.profiler.profile(session)
            session.profile = profile.to_dict()
            self.logger.close_session(session)
            log.info(
                "session %s closed: %d cmds, %s risk (%d/100), intent=%s",
                session.session_id,
                len(session.commands),
                profile.risk_level,
                profile.risk_score,
                profile.primary_intent,
            )
        except OSError:
            log.exception("failed to finalise session %s", session.session_id)


__all__ = ["HoneyMindServerInterface", "SSHHoneypot"]
