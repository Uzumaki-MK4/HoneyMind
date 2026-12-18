"""
Hybrid response engine -- the three-tier pipeline.

    command
       │
       ├─ 1. InjectionShield   ── attacker talking to the model?
       │                          → answer as bash, never call the LLM
       │
       ├─ 2. Shell emulator    ── deterministic, correct, ~0ms
       │                          (handled upstream in ssh_server)
       │
       └─ 3. LLM tier          ── novel command
                │
                ├─ stream tokens, validating line by line
                └─ OutputValidator rejects → deterministic fallback

Tier 1 exists because the cheapest way to survive prompt injection is to
never hand the model attacker text in the first place. Tier 3 is the only
place a language model is involved at all, and it sees only what the first
two tiers could not answer.
"""

from __future__ import annotations

import logging
import random
import time

from honeymind.ai.guardrails import InjectionShield, OutputValidator
from honeymind.ai.llm_client import LLMClient
from honeymind.ai.prompts import (
    SYSTEM_PROMPT,
    build_context,
    build_user_message,
)
from honeymind.config import LLM, TIMING

log = logging.getLogger("honeymind.engine")


class ResponseEngine:
    """Generates responses for commands the deterministic tier declined."""

    def __init__(self, client: LLMClient | None = None) -> None:
        self.client = client or LLMClient()
        self.shield = InjectionShield()
        self.validator = OutputValidator()
        self.injection_blocks = 0
        self.llm_calls = 0
        self.fallbacks = 0

    # ------------------------------------------------------------------

    def generate(
        self,
        command: str,
        cwd: str = "/",
        is_root: bool = False,
        history: list[str] | None = None,
        channel=None,
    ) -> str:
        """Produce a response for one command.

        If `channel` is given the response is streamed to it as it generates
        and the same text is returned; otherwise it is returned only.
        """
        # -- Tier 1: injection screening -----------------------------------
        verdict = self.shield.screen(command)
        if verdict.is_injection:
            self.injection_blocks += 1
            log.warning(
                "prompt injection blocked [%s]",
                verdict.category,
            )
            out = verdict.response
            if channel is not None and out:
                self._write(channel, out + "\n")
            return out

        # -- Tier 3: the language model ------------------------------------
        if not self.client.available:
            self.fallbacks += 1
            return self._fallback(command, channel)

        context = build_context(cwd, is_root, history)
        user_msg = build_user_message(command, context)
        self.llm_calls += 1

        if channel is not None and LLM.stream:
            return self._generate_streaming(command, user_msg, channel)
        return self._generate_blocking(command, user_msg, channel)

    # ------------------------------------------------------------------

    def _generate_blocking(self, command: str, user_msg: str, channel) -> str:
        raw = self.client.generate(SYSTEM_PROMPT, user_msg)
        if raw is None:
            self.fallbacks += 1
            return self._fallback(command, channel)

        result = self.validator.validate(raw, command)
        if not result.valid:
            log.info("model output rejected")
            self.fallbacks += 1
            return self._fallback(command, channel)

        if channel is not None and result.text:
            self._write(channel, result.text + "\n")
        return result.text

    def _generate_streaming(self, command: str, user_msg: str, channel) -> str:
        """Stream to the channel, validating each line as it completes.

        Validation normally needs the whole response, but waiting for it
        would throw away the entire latency benefit of streaming. Lines are
        the natural unit here: LLM tells ("Sure, here's the output:") occupy
        whole lines, so validating at line granularity catches them at the
        first moment they can be caught, while output already sent stays
        sent -- which is exactly how a real terminal behaves anyway.
        """
        buffer = ""
        emitted: list[str] = []
        first_line = True
        suppressed = False

        for token in self.client.stream(SYSTEM_PROMPT, user_msg):
            buffer += token
            while "\n" in buffer:
                line, _, buffer = buffer.partition("\n")
                keep = self._screen_line(line, command, first_line)
                first_line = False
                if keep is None:
                    suppressed = True
                    continue
                emitted.append(keep)
                self._write(channel, keep + "\n")

        if buffer.strip():
            keep = self._screen_line(buffer, command, first_line)
            if keep is not None:
                emitted.append(keep)
                self._write(channel, keep + "\n")

        text = "\n".join(emitted)
        if not text.strip():
            # Everything the model produced was commentary or invalid.
            self.fallbacks += 1
            return self._fallback(command, channel if not suppressed else None)
        return text

    def _screen_line(self, line: str, command: str, is_first: bool) -> str | None:
        """Validate one streamed line. None means drop it."""
        stripped = line.strip()
        if stripped in ("```", "```bash", "```sh", "```text"):
            return None
        if is_first and stripped.lower() == command.strip().lower():
            return None  # prompt echo
        result = self.validator.validate(line, command if is_first else "")
        if not result.valid:
            return None
        return result.text

    # ------------------------------------------------------------------

    def _fallback(self, command: str, channel=None) -> str:
        """Deterministic answer when the LLM is unavailable or rejected.

        Silence is the safest possible fallback: a large share of real
        commands print nothing on success, so an empty response is always
        plausible and can never contradict the persona. Guessing would risk
        exactly the hallucination the validator just prevented.
        """
        return ""

    @staticmethod
    def _write(channel, text: str) -> None:
        """Write to the SSH channel with a realistic terminal paint rate.

        Real terminal output over SSH arrives progressively. Dumping a whole
        block instantly after a multi-second pause is a strong tell; pacing
        it makes the delay read as a busy server instead.
        """
        try:
            data = text.replace("\n", "\r\n")
            chunk = 24
            for i in range(0, len(data), chunk):
                channel.send(data[i : i + chunk].encode("utf-8", "replace"))
                time.sleep(TIMING.per_char_us * chunk / 1_000_000 * random.uniform(0.6, 1.4))
        except OSError:
            log.debug("channel unavailable")

    # ------------------------------------------------------------------

    def stats(self) -> dict:
        """Engine metrics for the evaluation section."""
        return {
            "llm_calls": self.llm_calls,
            "injection_blocks": self.injection_blocks,
            "fallbacks": self.fallbacks,
            "llm_available": self.client.available,
            "model": self.client.model,
            "validator": self.validator.stats,
            "latency": self.client.stats.to_dict(),
            "injection_report": self.shield.report(),
        }


__all__ = ["ResponseEngine"]
