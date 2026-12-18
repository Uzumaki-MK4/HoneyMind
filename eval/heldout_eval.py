#!/usr/bin/env python3
"""
Held-out generalisation test.

Measures the frozen rule set against commands it was never developed
against. This is the number to put in the report: the development-corpus
scores show coverage of intended behaviour, this shows whether that coverage
extends to attacker tradecraft the rules have not seen.

    python eval/heldout_eval.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from heldout_corpus import HELDOUT

from honeymind.intelligence.attack_mapper import AttackMapper

BOLD, DIM, GRN, YEL, RED, RST = (
    "\033[1m",
    "\033[2m",
    "\033[92m",
    "\033[93m",
    "\033[91m",
    "\033[0m",
)


def pct(n: float) -> str:
    c = GRN if n >= 85 else YEL if n >= 65 else RED
    return f"{c}{n:.1f}%{RST}"


def main() -> int:
    mapper = AttackMapper()
    tp = fp = fn = exact = 0
    misses, spurious, clean = [], [], []

    for command, expected in HELDOUT:
        predicted = {m.technique.id for m in mapper.map_command(command)}
        want = set(expected)
        tp += len(predicted & want)
        fn += len(want - predicted)
        fp += len(predicted - want)
        if predicted == want:
            exact += 1
            clean.append(command)
        if want - predicted:
            misses.append((command, sorted(want - predicted)))
        if predicted - want:
            spurious.append((command, sorted(predicted - want)))

    precision = 100 * tp / (tp + fp) if (tp + fp) else 0.0
    recall = 100 * tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    exact_pct = 100 * exact / len(HELDOUT)

    # Detection rate: did we flag the command as malicious *at all*? This is
    # often what matters operationally -- catching the right technique is
    # better, but catching *something* still raises the alert.
    attacks = [(c, e) for c, e in HELDOUT if e]
    detected = sum(1 for c, _ in attacks if mapper.map_command(c))
    detect_rate = 100 * detected / len(attacks)

    benign = [(c, e) for c, e in HELDOUT if not e]
    benign_fp = sum(1 for c, _ in benign if mapper.map_command(c))

    print(f"\n{BOLD}{'═' * 74}{RST}")
    print(f"{BOLD}  HELD-OUT GENERALISATION TEST{RST}")
    print(f"{BOLD}{'═' * 74}{RST}")
    print(f"\n  {DIM}Rules were frozen before this corpus was written. Commands use{RST}")
    print(f"  {DIM}utilities and phrasings absent from the development set.{RST}\n")
    print(
        f"  Corpus                  {len(HELDOUT)} commands "
        f"({len(attacks)} attack, {len(benign)} benign)"
    )
    print(f"  True positives          {tp}")
    print(f"  False positives         {fp}")
    print(f"  False negatives         {fn}")
    print(f"\n  {BOLD}Precision{RST}               {pct(precision)}")
    print(f"  {BOLD}Recall{RST}                  {pct(recall)}")
    print(f"  {BOLD}F1 score{RST}                {pct(f1)}")
    print(f"  {BOLD}Exact-set match{RST}         {pct(exact_pct)}")
    print(
        f"\n  {BOLD}Detection rate{RST}          {pct(detect_rate)}"
        f"   {DIM}(attack flagged at all, technique aside){RST}"
    )
    print(f"  Benign false alarms     {benign_fp}/{len(benign)}")

    if misses:
        print(f"\n{BOLD}  MISSED TECHNIQUES ({len(misses)}){RST}")
        print(f"  {DIM}Reported, not fixed -- fixing these would turn the held-out set{RST}")
        print(f"  {DIM}into a second development set.{RST}\n")
        for cmd, m in misses:
            print(f"    {DIM}{cmd[:58]:<60}{RST} {YEL}{', '.join(m)}{RST}")

    if spurious:
        print(f"\n{BOLD}  OVER-REPORTED ({len(spurious)}){RST}\n")
        for cmd, e in spurious:
            print(f"    {DIM}{cmd[:58]:<60}{RST} {YEL}{', '.join(e)}{RST}")

    results = {
        "corpus_size": len(HELDOUT),
        "attack_commands": len(attacks),
        "benign_commands": len(benign),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision_pct": round(precision, 1),
        "recall_pct": round(recall, 1),
        "f1_pct": round(f1, 1),
        "exact_match_pct": round(exact_pct, 1),
        "detection_rate_pct": round(detect_rate, 1),
        "benign_false_alarms": benign_fp,
        "missed": [{"command": c, "techniques": m} for c, m in misses],
        "over_reported": [{"command": c, "techniques": e} for c, e in spurious],
    }
    out = Path(__file__).parent / "heldout_results.json"
    out.write_text(json.dumps(results, indent=2))
    print(f"\n  {DIM}Written to {out}{RST}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
