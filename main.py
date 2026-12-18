#!/usr/bin/env python3
"""
HoneyMind entry point.

    python main.py                  # start the SSH honeypot
    python main.py --port 2222      # bind a different port
    python main.py --no-llm         # cache-only (no Ollama required)
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
import time

from honeymind.config import DB_PATH, LLM, LOG_DIR, PERSONA, SERVICE


def setup_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s  %(levelname)-7s %(name)-18s %(message)s",
        datefmt="%H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(LOG_DIR / "honeymind.log"),
        ],
    )


def banner(
    llm_ready: bool,
    model: str,
    port: int,
    http_port: int | None = None,
    host: str = SERVICE.ssh_host,
) -> str:
    status = (
        f"\033[92m{model}\033[0m" if llm_ready else "\033[93munavailable — cache-only mode\033[0m"
    )
    return f"""
\033[93m ██╗  ██╗ ██████╗ ███╗   ██╗███████╗██╗   ██╗\033[0m
\033[93m ██║  ██║██╔═══██╗████╗  ██║██╔════╝╚██╗ ██╔╝\033[0m   \033[1mHoneyMind\033[0m
\033[93m ███████║██║   ██║██╔██╗ ██║█████╗   ╚████╔╝ \033[0m   AI-Powered Intelligent Honeypot
\033[93m ██╔══██║██║   ██║██║╚██╗██║██╔══╝    ╚██╔╝  \033[0m
\033[93m ██║  ██║╚██████╔╝██║ ╚████║███████╗   ██║   \033[0m
\033[93m ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   \033[0m

   Persona    {PERSONA.username}@{PERSONA.hostname} — {PERSONA.distro_name} {PERSONA.distro_version}
   SSH        {host + ":" + str(port) if port else "disabled"}
   HTTP       {host + ":" + str(http_port) if http_port else "disabled"}
   LLM        {status}
   Database   {DB_PATH}

   Connect:   \033[96mssh {PERSONA.username}@localhost -p {port}\033[0m
   Browse:    \033[96mhttp://localhost:{http_port}\033[0m
   Simulate:  \033[96mpython tools/attack_simulator.py\033[0m
   Dashboard: \033[96mstreamlit run dashboard.py\033[0m

   \033[2mNothing typed by an attacker is ever executed. All responses are
   emulated or generated text.\033[0m
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="HoneyMind — AI-powered intelligent honeypot")
    ap.add_argument(
        "--port",
        type=int,
        default=SERVICE.ssh_port,
        help=f"SSH listen port (default {SERVICE.ssh_port})",
    )
    ap.add_argument("--host", default=None, help="bind address")
    ap.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="explicitly permit binding outside localhost",
    )
    ap.add_argument(
        "--http-port",
        type=int,
        default=SERVICE.http_port,
        help=f"HTTP listen port (default {SERVICE.http_port})",
    )
    ap.add_argument("--ssh-only", action="store_true", help="run only the SSH honeypot")
    ap.add_argument("--http-only", action="store_true", help="run only the HTTP honeypot")
    ap.add_argument(
        "--no-llm", action="store_true", help="disable the LLM tier (deterministic responses only)"
    )
    ap.add_argument("--model", default=None, help=f"Ollama model (default {LLM.model})")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    host = args.host or SERVICE.ssh_host
    if host not in {"127.0.0.1", "::1", "localhost"} and not args.allow_non_loopback:
        ap.error("non-loopback binding requires --allow-non-loopback; isolate the deployment first")

    setup_logging(args.verbose)
    log = logging.getLogger("honeymind")

    from honeymind.ai.llm_client import LLMClient
    from honeymind.ai.response_engine import ResponseEngine
    from honeymind.intelligence.session_logger import SessionLogger
    from honeymind.services.http_server import HTTPHoneypot
    from honeymind.services.ssh_server import SSHHoneypot

    logger = SessionLogger()

    # The response engine is always constructed, even with --no-llm. It owns
    # the prompt-injection shield, which is a security control rather than an
    # LLM feature: injection attempts must still be intercepted and counted
    # when the model is switched off, otherwise the one measurement the
    # defence exists to produce disappears with it.
    model_name = args.model or LLM.model
    client = LLMClient(model=model_name)
    llm_ready = False if args.no_llm else client.available
    if args.no_llm:
        client._available = False
    engine = ResponseEngine(client)
    if not llm_ready and not args.no_llm:
        log.warning(
            "LLM tier unavailable — Ollama not reachable or model %r not "
            "pulled. Deterministic responses and guardrails still work. "
            "Fix: `ollama serve` then `ollama pull %s`",
            model_name,
            model_name,
        )

    run_ssh = not args.http_only
    run_http = not args.ssh_only
    print(
        banner(
            llm_ready,
            model_name,
            args.port if run_ssh else 0,
            args.http_port if run_http else 0,
            host,
        )
    )

    ssh_pot = http_pot = None
    if run_ssh:
        ssh_pot = SSHHoneypot(logger, engine, host=host, port=args.port)
    if run_http:
        http_pot = HTTPHoneypot(logger, host=host, port=args.http_port)

    def shutdown(signum, frame):
        log.info("shutting down")
        for pot in (ssh_pot, http_pot):
            if pot is not None:
                try:
                    pot.stop()
                except OSError:
                    log.debug("connection cleanup failed")
        logger.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    # HTTP runs on its own thread so a single Ctrl-C stops both cleanly;
    # SSH keeps the main thread because its accept loop is the long pole.
    try:
        if http_pot is not None:
            threading.Thread(target=http_pot.start, daemon=True, name="http-honeypot").start()
            time.sleep(0.4)  # let it bind before the banner claim is read
        if ssh_pot is not None:
            ssh_pot.start()
        else:
            while True:
                time.sleep(3600)
    except PermissionError:
        log.error("cannot bind a port below 1024 without root")
        return 1
    except OSError as exc:
        log.error("cannot bind %s — %s", args.host, exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
