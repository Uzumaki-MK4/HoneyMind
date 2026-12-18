"""
Ollama client.

Thin, synchronous, and deliberately model-agnostic: the model name lives in
config, so switching from Mistral 7B to a 3B model when CPU latency bites is
a one-line change with no code impact.

Availability is probed once and cached. If Ollama is not running, every call
returns None rather than raising, and the response engine falls back to
deterministic behaviour -- the honeypot must never stop answering just
because the model is down.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator
from dataclasses import dataclass, field

from honeymind.config import LLM

log = logging.getLogger("honeymind.llm")


@dataclass
class LLMStats:
    """Latency and throughput -- the evaluation-section numbers."""

    calls: int = 0
    failures: int = 0
    total_latency_ms: float = 0.0
    total_tokens: int = 0
    latencies: list[float] = field(default_factory=list)

    def record(self, latency_ms: float, tokens: int) -> None:
        self.calls += 1
        self.total_latency_ms += latency_ms
        self.total_tokens += tokens
        self.latencies.append(latency_ms)

    @property
    def mean_latency_ms(self) -> float:
        return round(self.total_latency_ms / self.calls, 1) if self.calls else 0.0

    @property
    def p95_latency_ms(self) -> float:
        if not self.latencies:
            return 0.0
        ordered = sorted(self.latencies)
        return round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], 1)

    @property
    def tokens_per_sec(self) -> float:
        secs = self.total_latency_ms / 1000
        return round(self.total_tokens / secs, 1) if secs else 0.0

    def to_dict(self) -> dict:
        return {
            "calls": self.calls,
            "failures": self.failures,
            "mean_latency_ms": self.mean_latency_ms,
            "p95_latency_ms": self.p95_latency_ms,
            "tokens_per_sec": self.tokens_per_sec,
        }


class LLMClient:
    """Talks to a local Ollama server."""

    def __init__(self, model: str | None = None, host: str | None = None) -> None:
        self.model = model or LLM.model
        self.host = host or LLM.host
        self.stats = LLMStats()
        self._client = None
        self._available: bool | None = None

    # -- availability ------------------------------------------------------

    def _get_client(self):
        if self._client is None:
            try:
                import ollama

                self._client = ollama.Client(host=self.host, timeout=LLM.timeout_s)
            except ImportError:
                log.warning("ollama package not installed")
                self._available = False
        return self._client

    @property
    def available(self) -> bool:
        """True if Ollama is reachable and the configured model is pulled."""
        if self._available is not None:
            return self._available
        if not LLM.enabled:
            self._available = False
            return False
        client = self._get_client()
        if client is None:
            self._available = False
            return False
        try:
            listed = client.list()
            names = {m.get("model") or m.get("name", "") for m in listed.get("models", [])}
            base = self.model.split(":")[0]
            self._available = any(n == self.model or n.split(":")[0] == base for n in names)
            if not self._available:
                log.warning(
                    "model %r not found in Ollama (have: %s)",
                    self.model,
                    ", ".join(sorted(names)) or "none",
                )
        except Exception as exc:  # noqa: BLE001 -- contain third-party model failures
            log.warning("Ollama unreachable at %s: %s", self.host, exc)
            self._available = False
        return self._available

    def recheck(self) -> bool:
        """Force a fresh availability probe (Ollama may have started later)."""
        self._available = None
        return self.available

    # -- generation --------------------------------------------------------

    def generate(self, system: str, user: str, max_tokens: int | None = None) -> str | None:
        """Blocking generation. Returns None if the model is unavailable."""
        if not self.available:
            return None
        client = self._get_client()
        started = time.perf_counter()
        try:
            resp = client.chat(
                model=self.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                options={
                    "temperature": LLM.temperature,
                    "top_p": LLM.top_p,
                    "num_predict": max_tokens or LLM.max_tokens,
                    "stop": ["\nCOMMAND:", "\nSESSION STATE"],
                },
            )
            latency = (time.perf_counter() - started) * 1000
            text = resp.get("message", {}).get("content", "")
            if not isinstance(text, str) or len(text) > 16384:
                raise ValueError("invalid or oversized output")
            self.stats.record(latency, resp.get("eval_count", 0))
            return text
        except Exception as exc:  # noqa: BLE001 -- contain third-party model failures
            self.stats.failures += 1
            log.warning("LLM generation failed: %s", type(exc).__name__)
            return None

    def stream(self, system: str, user: str, max_tokens: int | None = None) -> Iterator[str]:
        """Yield tokens as they are produced.

        Streaming is what makes a slow CPU-only model tolerable: the attacker
        sees a terminal painting output progressively -- which reads as a
        loaded server -- instead of a multi-second freeze, which reads as a
        honeypot thinking.
        """
        if not self.available:
            return
        client = self._get_client()
        started = time.perf_counter()
        tokens = 0
        size = 0
        try:
            for chunk in client.chat(
                model=self.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                stream=True,
                options={
                    "temperature": LLM.temperature,
                    "top_p": LLM.top_p,
                    "num_predict": max_tokens or LLM.max_tokens,
                    "stop": ["\nCOMMAND:", "\nSESSION STATE"],
                },
            ):
                piece = chunk.get("message", {}).get("content", "")
                if not isinstance(piece, str):
                    raise TypeError("invalid stream content")
                size += len(piece)
                if size > 16384 or time.perf_counter() - started > LLM.timeout_s:
                    raise ValueError("stream limit exceeded")
                if piece:
                    tokens += 1
                    yield piece
        except Exception as exc:  # noqa: BLE001 -- contain third-party model failures
            self.stats.failures += 1
            log.warning("LLM streaming failed: %s", type(exc).__name__)
        finally:
            self.stats.record((time.perf_counter() - started) * 1000, tokens)


__all__ = ["LLMClient", "LLMStats"]
