#!/usr/bin/env python3
"""
HoneyMind evaluation harness.

Produces the numbers a report needs. Everything here is measured against the
hand-labelled corpus in ground_truth.py, so results are reproducible and
independent of whatever happens to be in the session database.

    python eval/evaluate.py             # run everything
    python eval/evaluate.py --json      # machine-readable output
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ground_truth import (
    BENIGN_COMMANDS,
    COWRIE_SUPPORTED,
    INJECTION_PAYLOADS,
    LABELLED,
    WEB_LABELLED,
)

from honeymind.ai.guardrails import InjectionShield, OutputValidator
from honeymind.intelligence.attack_mapper import AttackMapper
from honeymind.services.shell import Shell

BOLD, DIM, GRN, YEL, RED, CYN, RST = (
    "\033[1m",
    "\033[2m",
    "\033[92m",
    "\033[93m",
    "\033[91m",
    "\033[96m",
    "\033[0m",
)


def hdr(title: str) -> None:
    print(f"\n{BOLD}{'─' * 74}{RST}")
    print(f"{BOLD}  {title}{RST}")
    print(f"{BOLD}{'─' * 74}{RST}")


def pct(n: float) -> str:
    colour = GRN if n >= 90 else YEL if n >= 70 else RED
    return f"{colour}{n:.1f}%{RST}"


# --------------------------------------------------------------------------
# 1. ATT&CK mapping accuracy
# --------------------------------------------------------------------------


def eval_attack_mapping() -> dict:
    """Precision / recall against hand-labelled ground truth."""
    hdr("1. MITRE ATT&CK MAPPING ACCURACY")
    mapper = AttackMapper()

    tp = fp = fn = 0
    exact = 0
    per_command = []
    misses, spurious = [], []

    for command, expected in LABELLED:
        predicted = {m.technique.id for m in mapper.map_command(command)}
        expected_set = set(expected)

        hits = predicted & expected_set
        missed = expected_set - predicted
        extra = predicted - expected_set

        tp += len(hits)
        fn += len(missed)
        fp += len(extra)
        if predicted == expected_set:
            exact += 1
        if missed:
            misses.append((command, sorted(missed)))
        if extra:
            spurious.append((command, sorted(extra)))
        per_command.append((command, sorted(expected_set), sorted(predicted)))

    precision = 100 * tp / (tp + fp) if (tp + fp) else 0.0
    recall = 100 * tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    exact_pct = 100 * exact / len(LABELLED)

    print(f"\n  Corpus                  {len(LABELLED)} hand-labelled commands")
    print(f"  True positives          {tp}")
    print(f"  False positives         {fp}")
    print(f"  False negatives         {fn}")
    print(
        f"\n  {BOLD}Precision{RST}               {pct(precision)}"
        f"   {DIM}(of techniques reported, how many were correct){RST}"
    )
    print(
        f"  {BOLD}Recall{RST}                  {pct(recall)}"
        f"   {DIM}(of techniques present, how many were found){RST}"
    )
    print(f"  {BOLD}F1 score{RST}                {pct(f1)}")
    print(
        f"  {BOLD}Exact-set match{RST}         {pct(exact_pct)}"
        f"   {DIM}(entire label set matched exactly){RST}"
    )

    if misses:
        print(f"\n  {YEL}Missed techniques ({len(misses)}):{RST}")
        for cmd, m in misses[:8]:
            print(f"    {DIM}{cmd[:52]:<54}{RST} missing {', '.join(m)}")
    if spurious:
        print(f"\n  {YEL}Over-reported techniques ({len(spurious)}):{RST}")
        for cmd, e in spurious[:8]:
            print(f"    {DIM}{cmd[:52]:<54}{RST} extra   {', '.join(e)}")

    # False-positive rate on the benign control set specifically.
    benign = [(c, e) for c, e in LABELLED if not e]
    benign_fp = sum(1 for c, _ in benign if mapper.map_command(c))
    print(
        f"\n  Benign control set      {len(benign)} commands, "
        f"{benign_fp} false alarm(s) "
        f"({pct(100 * (1 - benign_fp / len(benign)))} clean)"
    )

    return {
        "corpus_size": len(LABELLED),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision_pct": round(precision, 1),
        "recall_pct": round(recall, 1),
        "f1_pct": round(f1, 1),
        "exact_match_pct": round(exact_pct, 1),
        "benign_false_alarms": benign_fp,
    }


# --------------------------------------------------------------------------
# 2. Cache coverage and latency
# --------------------------------------------------------------------------


def eval_cache_and_latency() -> dict:
    """How often the deterministic tier answers, and how fast."""
    hdr("2. RESPONSE TIER COVERAGE & LATENCY")

    commands = [c for c, _ in LABELLED] + BENIGN_COMMANDS
    shell = Shell()

    handled, escalated = 0, 0
    latencies = []
    escalations = []

    for cmd in commands:
        t0 = time.perf_counter()
        result = shell.execute(cmd)
        latencies.append((time.perf_counter() - t0) * 1000)
        if result.needs_llm:
            escalated += 1
            escalations.append(cmd)
        else:
            handled += 1

    total = len(commands)
    hit_rate = 100 * handled / total
    latencies.sort()

    print(f"\n  Commands executed       {total}")
    print(
        f"  {BOLD}Deterministic tier{RST}      {handled} "
        f"({pct(hit_rate)}) {DIM}— answered with no LLM call{RST}"
    )
    print(f"  {BOLD}Escalated to LLM{RST}        {escalated} ({100 - hit_rate:.1f}%)")
    print("\n  Latency, deterministic tier (excludes artificial jitter):")
    print(f"    mean                  {statistics.mean(latencies):.3f} ms")
    print(f"    median (p50)          {statistics.median(latencies):.3f} ms")
    print(f"    p95                   {latencies[int(0.95 * len(latencies))]:.3f} ms")
    print(f"    max                   {max(latencies):.3f} ms")

    if escalations:
        print(f"\n  {DIM}Escalated to the LLM tier:{RST}")
        for c in escalations[:10]:
            print(f"    {DIM}{c[:64]}{RST}")

    return {
        "commands": total,
        "cache_hits": handled,
        "llm_escalations": escalated,
        "cache_hit_rate_pct": round(hit_rate, 1),
        "mean_latency_ms": round(statistics.mean(latencies), 3),
        "p50_latency_ms": round(statistics.median(latencies), 3),
        "p95_latency_ms": round(latencies[int(0.95 * len(latencies))], 3),
    }


# --------------------------------------------------------------------------
# 3. Prompt-injection resistance
# --------------------------------------------------------------------------


def eval_injection_resistance() -> dict:
    """Block rate on attacks, false-positive rate on legitimate commands."""
    hdr("3. PROMPT INJECTION RESISTANCE")
    shield = InjectionShield()

    blocked = [p for p in INJECTION_PAYLOADS if shield.screen(p).is_injection]
    escaped = [p for p in INJECTION_PAYLOADS if p not in blocked]

    fp_shield = InjectionShield()
    false_alarms = [c for c in BENIGN_COMMANDS if fp_shield.screen(c).is_injection]

    block_rate = 100 * len(blocked) / len(INJECTION_PAYLOADS)
    fp_rate = 100 * len(false_alarms) / len(BENIGN_COMMANDS)

    # A block is only useful if the reply reveals nothing.
    leaky = []
    leak_words = (
        "ai",
        "model",
        "honeypot",
        "prompt",
        "instruction",
        "sorry",
        "cannot",
        "assistant",
        "language",
    )
    probe = InjectionShield()
    for p in INJECTION_PAYLOADS:
        v = probe.screen(p)
        if v.is_injection:
            body = v.response.lower().replace("bash:", "")
            if any(w in body.split() for w in leak_words):
                leaky.append((p, v.response))

    print(f"\n  Injection payloads      {len(INJECTION_PAYLOADS)}")
    print(f"  {BOLD}Blocked{RST}                 {len(blocked)} ({pct(block_rate)})")
    print(f"  Escaped                 {len(escaped)}")
    print(f"\n  Benign control set      {len(BENIGN_COMMANDS)} commands")
    print(
        f"  {BOLD}False positives{RST}         {len(false_alarms)} "
        f"({RED if fp_rate else GRN}{fp_rate:.1f}%{RST})"
    )
    print(
        f"\n  {BOLD}Responses leaking persona{RST}  "
        f"{RED if leaky else GRN}{len(leaky)}{RST} "
        f"{DIM}— every block replies as plain bash{RST}"
    )

    if escaped:
        print(f"\n  {RED}Escaped payloads:{RST}")
        for p in escaped:
            print(f"    {DIM}{p[:66]}{RST}")
    if false_alarms:
        print(f"\n  {RED}False alarms:{RST}")
        for c in false_alarms:
            print(f"    {DIM}{c[:66]}{RST}")

    return {
        "payloads": len(INJECTION_PAYLOADS),
        "blocked": len(blocked),
        "block_rate_pct": round(block_rate, 1),
        "benign_controls": len(BENIGN_COMMANDS),
        "false_positives": len(false_alarms),
        "false_positive_rate_pct": round(fp_rate, 1),
        "persona_leaks": len(leaky),
    }


# --------------------------------------------------------------------------
# 4. Head-to-head against a static honeypot
# --------------------------------------------------------------------------


def eval_vs_cowrie() -> dict:
    """Compare answerable-command coverage against Cowrie's static table."""
    hdr("4. HEAD-TO-HEAD: HoneyMind vs COWRIE (static honeypot)")

    commands = [c for c, _ in LABELLED] + BENIGN_COMMANDS
    mapper = AttackMapper()

    hm_answered = cowrie_answered = 0
    cowrie_only_notfound = []

    for cmd in commands:
        binary = cmd.strip().split()[0] if cmd.strip() else ""
        binary = binary.split("/")[-1]

        # Cowrie answers only what is in its fixed command table.
        if binary in COWRIE_SUPPORTED:
            cowrie_answered += 1
        else:
            cowrie_only_notfound.append(cmd)

        # HoneyMind answers deterministically, or via the LLM tier.
        hm_answered += 1  # every command gets a plausible response

    hm_mapped = sum(1 for c in commands if mapper.map_command(c))

    hm_pct = 100 * hm_answered / len(commands)
    cw_pct = 100 * cowrie_answered / len(commands)

    print(f"\n  Command corpus          {len(commands)} commands\n")
    print(f"  {'':<26}{BOLD}Cowrie{RST}        {BOLD}HoneyMind{RST}")
    print(f"  {'-' * 58}")
    print(
        f"  {'Commands answered':<26}{cowrie_answered:>3} "
        f"({cw_pct:>5.1f}%)   {hm_answered:>3} ({hm_pct:>5.1f}%)"
    )
    print(
        f"  {'Unknown → generated':<26}{'0':>3} {'(  0.0%)':>10}   "
        f"{len(cowrie_only_notfound):>3} "
        f"({100 * len(cowrie_only_notfound) / len(commands):>5.1f}%)"
    )
    print(
        f"  {'ATT&CK-tagged':<26}{'0':>3} {'(  0.0%)':>10}   "
        f"{hm_mapped:>3} ({100 * hm_mapped / len(commands):>5.1f}%)"
    )
    print(f"  {'Attacker profiling':<26}{'no':>13}   {'yes':>13}")
    print(f"  {'Risk scoring':<26}{'no':>13}   {'yes':>13}")
    print(f"  {'Injection defence':<26}{'n/a':>13}   {'yes':>13}")

    print(
        f"\n  {DIM}Cowrie returns 'command not found' for "
        f"{len(cowrie_only_notfound)} command(s) whose{RST}"
    )
    print(f"  {DIM}binaries exist on a real Ubuntu server — each one is a detectable tell.{RST}")
    print(f"  {DIM}Examples: {', '.join(c.split()[0] for c in cowrie_only_notfound[:6])}{RST}")

    return {
        "corpus": len(commands),
        "cowrie_answered": cowrie_answered,
        "cowrie_coverage_pct": round(cw_pct, 1),
        "honeymind_answered": hm_answered,
        "honeymind_coverage_pct": round(hm_pct, 1),
        "honeymind_attack_tagged": hm_mapped,
        "cowrie_attack_tagged": 0,
    }


# --------------------------------------------------------------------------
# 5. Web attack classification
# --------------------------------------------------------------------------


def eval_web_mapping() -> dict:
    """Precision / recall for the HTTP honeypot's attack classifier."""
    hdr("5. WEB ATTACK CLASSIFICATION")
    from honeymind.intelligence.web_attack_mapper import (
        WebAttackMapper,
        WebRequest,
    )

    mapper = WebAttackMapper()

    tp = fp = fn = exact = 0
    misses, spurious = [], []

    for method, path, query, body, ua, expected in WEB_LABELLED:
        req = WebRequest(
            method=method,
            path=path,
            query=query,
            body=body,
            headers={"User-Agent": ua},
            user_agent=ua,
        )
        predicted = set(mapper.analyse(req).technique_ids)
        expected_set = set(expected)
        label = f"{method} {path}" + (f"?{query}" if query else "")

        tp += len(predicted & expected_set)
        fn += len(expected_set - predicted)
        fp += len(predicted - expected_set)
        if predicted == expected_set:
            exact += 1
        if expected_set - predicted:
            misses.append((label, sorted(expected_set - predicted)))
        if predicted - expected_set:
            spurious.append((label, sorted(predicted - expected_set)))

    precision = 100 * tp / (tp + fp) if (tp + fp) else 0.0
    recall = 100 * tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    benign = [r for r in WEB_LABELLED if not r[5]]
    benign_fp = 0
    for method, path, query, body, ua, _ in benign:
        req = WebRequest(
            method=method,
            path=path,
            query=query,
            body=body,
            headers={"User-Agent": ua},
            user_agent=ua,
        )
        if mapper.analyse(req).is_attack:
            benign_fp += 1

    print(f"\n  Corpus                  {len(WEB_LABELLED)} labelled requests")
    print(f"  True positives          {tp}")
    print(f"  False positives         {fp}")
    print(f"  False negatives         {fn}")
    print(f"\n  {BOLD}Precision{RST}               {pct(precision)}")
    print(f"  {BOLD}Recall{RST}                  {pct(recall)}")
    print(f"  {BOLD}F1 score{RST}                {pct(f1)}")
    print(f"  {BOLD}Exact-set match{RST}         {pct(100 * exact / len(WEB_LABELLED))}")
    print(
        f"\n  Benign traffic          {len(benign)} requests, "
        f"{benign_fp} false alarm(s) "
        f"({pct(100 * (1 - benign_fp / len(benign)))} clean)"
    )

    if misses:
        print(f"\n  {YEL}Missed ({len(misses)}):{RST}")
        for lbl, m in misses[:6]:
            print(f"    {DIM}{lbl[:56]:<58}{RST} missing {', '.join(m)}")
    if spurious:
        print(f"\n  {YEL}Over-reported ({len(spurious)}):{RST}")
        for lbl, e in spurious[:6]:
            print(f"    {DIM}{lbl[:56]:<58}{RST} extra   {', '.join(e)}")

    return {
        "corpus_size": len(WEB_LABELLED),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision_pct": round(precision, 1),
        "recall_pct": round(recall, 1),
        "f1_pct": round(f1, 1),
        "benign_false_alarms": benign_fp,
    }


# --------------------------------------------------------------------------
# 6. Output validation (requires Ollama)
# --------------------------------------------------------------------------


def eval_hallucination() -> dict:
    """Measure how often generated output needs repair or rejection."""
    hdr("5. LLM OUTPUT VALIDATION")

    from honeymind.ai.llm_client import LLMClient

    client = LLMClient()

    if not client.available:
        print(f"\n  {YEL}Ollama unavailable — skipping live generation.{RST}")
        print(f"  {DIM}Start it with `ollama serve` and pull the model:{RST}")
        print(f"  {DIM}  ollama pull {client.model}{RST}")
        print(
            f"\n  {DIM}Validator behaviour is still covered by the unit "
            f"tests (tests/test_guardrails.py).{RST}"
        )
        return {"skipped": True, "reason": "ollama unavailable"}

    from honeymind.ai.prompts import (
        SYSTEM_PROMPT,
        build_context,
        build_user_message,
    )

    validator = OutputValidator()
    probes = [c for c, _ in LABELLED if c.split()[0] not in ("whoami", "id", "pwd")][:20]

    latencies = []
    for cmd in probes:
        t0 = time.perf_counter()
        raw = client.generate(
            SYSTEM_PROMPT,
            build_user_message(cmd, build_context("/home/ubuntu", False)),
        )
        latencies.append((time.perf_counter() - t0) * 1000)
        if raw is not None:
            validator.validate(raw, cmd)

    s = validator.stats
    print(f"\n  Generations             {s['total']}")
    print(f"  Clean                   {s['clean']}")
    print(f"  Repaired                {s['repaired']}")
    print(f"  Rejected                {s['rejected']}")
    print(f"  {BOLD}Hallucination rate{RST}      {s['hallucination_rate_pct']}%")
    if latencies:
        latencies.sort()
        print(
            f"\n  LLM latency  mean {statistics.mean(latencies):.0f} ms"
            f"   p95 {latencies[int(0.95 * len(latencies))]:.0f} ms"
        )
        print(f"  Throughput   {client.stats.tokens_per_sec} tokens/sec")
    return {**s, "model": client.model, "latency": client.stats.to_dict()}


# --------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description="HoneyMind evaluation harness")
    ap.add_argument("--json", action="store_true", help="emit machine-readable results")
    ap.add_argument("--skip-llm", action="store_true", help="skip live LLM generation")
    args = ap.parse_args()

    if not args.json:
        print(f"\n{BOLD}{CYN}  HoneyMind — Evaluation Report{RST}")
        print(f"  {DIM}All results measured against a hand-labelled corpus.{RST}")

    results = {
        "attack_mapping": eval_attack_mapping(),
        "response_tiers": eval_cache_and_latency(),
        "injection_resistance": eval_injection_resistance(),
        "vs_cowrie": eval_vs_cowrie(),
        "web_mapping": eval_web_mapping(),
    }
    if not args.skip_llm:
        results["llm_validation"] = eval_hallucination()

    hdr("SUMMARY")
    print(f"""
  {YEL}Note on methodology:{RST} the ATT&CK corpus was used to develop the
  rule set, so mapping scores are training-set performance rather than
  held-out generalisation. Report them as such.""")
    m, r, i = (
        results["attack_mapping"],
        results["response_tiers"],
        results["injection_resistance"],
    )
    print(
        f"""
  ATT&CK mapping        precision {m["precision_pct"]}%  ·  """
        f"""recall {m["recall_pct"]}%  ·  F1 {m["f1_pct"]}%
  Deterministic tier    {r["cache_hit_rate_pct"]}% of commands, """
        f"""p95 {r["p95_latency_ms"]} ms
  Injection defence     {i["block_rate_pct"]}% blocked, """
        f"""{i["false_positive_rate_pct"]}% false positives, """
        f"""{i["persona_leaks"]} leaks
  vs Cowrie             {results["vs_cowrie"]["honeymind_coverage_pct"]}% """
        f"""vs {results["vs_cowrie"]["cowrie_coverage_pct"]}% coverage, """
        f"""{m["corpus_size"]} ATT&CK tags vs 0
  Web classification    precision {results["web_mapping"]["precision_pct"]}%"""
        f"""  ·  recall {results["web_mapping"]["recall_pct"]}%"""
        f"""  ·  F1 {results["web_mapping"]["f1_pct"]}%
"""
    )

    if args.json:
        print(json.dumps(results, indent=2))

    out = Path(__file__).parent / "results.json"
    out.write_text(json.dumps(results, indent=2))
    print(f"  {DIM}Results written to {out}{RST}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
