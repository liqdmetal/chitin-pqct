"""Measure whether the amount encode/decode paths vary with the amount's VALUE.

WHY THIS EXISTS
---------------
`docs/ROADMAP.md` P3's side-channel item carried a named NOT-COVERED slice:

    "the `int.from_bytes`/`to_bytes` amount paths in `recovery.py` branch on
     value length only, but no cache-timing measurement was made"

That is a claim, and this lane treats a claim as something to measure rather
than something to trust. This script is the measurement, kept in the tree so the
next reader can re-run it instead of believing a sentence in a docstring.

WHAT IT DOES NOT CLAIM
----------------------
It reports a LOCAL, IN-PROCESS wall-clock distribution. It cannot tell you what a
remote attacker observes, and it does not model a cache. A number here is an
upper bound on a local effect, never evidence that a remote timing attack works.

METHOD
------
For each magnitude: min-of-N medians, because a minimum over repeated trials is
the statistic least contaminated by scheduler noise on a desktop machine. Every
magnitude is measured through the SAME closure shape so the harness overhead is
identical across arms. A control arm -- `hmac.compare_digest` over a fixed
8-byte buffer, whose input to the comparison is constant -- establishes what
"flat" looks like in this harness on this machine. Any spread at or below the
control's is noise.

Exit code 0 always: this is an instrument, not a gate. A gate on a timing
assertion is flaky, and a flaky test is a broken instrument (see
tests/test_constant_time_secret_comparison.py, which preferred a deterministic
discriminator over a timing bound for exactly this reason).
"""

from __future__ import annotations

import argparse
import hmac
import json
import sys
import time
from pathlib import Path

# THE WIDTH COMES FROM THE SHIPPED CODE, NOT FROM A SECOND COPY OF THE NUMBER.
#
# This was a bare `AMOUNT_BYTES = 8`, and `pqct/recovery.py` carries its own
# `AMOUNT_BYTES = 8`. Two literals that must agree, with nothing joining them:
# this instrument describes an operation, and the operation is defined one file
# away. MEASURED 2026-12-22 on DESKTOP-V52NF2O: this file imported nothing from
# `pqct` (zero `import pqct` / `from pqct` lines), and the existing pin compared
# the instrument's value to the literal 8 rather than to `recovery`, so both
# sides of the comparison were the same hand-typed number.
#
# So a change to either side leaves a measurement of an operation the shipped
# code no longer performs, with the build green. That is the shape this repo
# keeps replacing with executed claims: a number recorded as evidence that
# answers a question nobody asked is worse than no number, because nothing
# about it looks wrong.
#
# Importing the constant makes the drift impossible rather than merely
# detectable. The path insert is needed because this file is normally run as a
# script from `tools/`, where `sys.path[0]` is `tools/` and the package sits one
# level up.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from pqct.recovery import AMOUNT_BYTES  # noqa: E402

# Magnitudes spanning the whole 64-bit range: 0, 1 significant byte, 2, 4, 6, 8.
MAGNITUDES = [0, 1, 2**8 - 1, 2**16, 2**32, 2**48, 2**63 - 1]


def best_us(fn, iterations: int, trials: int) -> float:
    """Fastest per-call wall time in microseconds across `trials` runs.

    The MINIMUM of per-trial means, not the mean of all runs: a desktop machine
    has a tail of descheduled trials, and only the fastest trial reflects the
    work itself.
    """
    best = float("inf")
    for _ in range(trials):
        start = time.perf_counter()
        for _ in range(iterations):
            fn()
        elapsed_us = (time.perf_counter() - start) / iterations * 1e6
        if elapsed_us < best:
            best = elapsed_us
    return best


def measure(iterations: int, trials: int) -> dict:
    encode: dict[int, float] = {}
    decode: dict[int, float] = {}
    control: dict[int, float] = {}

    # The control's comparison target never changes, so any spread in it is
    # harness noise rather than a value-dependent effect.
    fixed = MAGNITUDES[-1].to_bytes(AMOUNT_BYTES, "big")

    for value in MAGNITUDES:
        encode[value] = best_us(
            lambda v=value: int(v).to_bytes(AMOUNT_BYTES, "big"), iterations, trials
        )
        raw = value.to_bytes(AMOUNT_BYTES, "big")
        decode[value] = best_us(
            lambda r=raw: int.from_bytes(r, "big"), iterations, trials
        )
        control[value] = best_us(
            lambda r=raw: hmac.compare_digest(r, fixed), iterations, trials
        )

    def ratios(series: dict[int, float]) -> dict[str, float]:
        low = min(series.values())
        high = max(series.values())
        return {
            "min_us": low,
            "max_us": high,
            "spread_ratio": high / low if low else float("nan"),
            "abs_delta_us": high - low,
        }

    summary = {
        "to_bytes": ratios(encode),
        "from_bytes": ratios(decode),
        "control_compare_digest": ratios(control),
    }

    return {
        "amount_bytes": AMOUNT_BYTES,
        "magnitudes": MAGNITUDES,
        "iterations": iterations,
        "trials": trials,
        "raw_us": {
            "to_bytes": {str(k): v for k, v in encode.items()},
            "from_bytes": {str(k): v for k, v in decode.items()},
            "control_compare_digest": {str(k): v for k, v in control.items()},
        },
        "summary": summary,
        "verdicts": judge(summary),
    }


def judge(summary: dict[str, dict[str, float]]) -> dict[str, dict]:
    """Apply the noise rule THIS FILE ALREADY STATES, instead of leaving it to the reader.

    The METHOD section above says it plainly: "A control arm --
    `hmac.compare_digest` over a fixed 8-byte buffer, whose input to the
    comparison is constant -- establishes what \"flat\" looks like in this
    harness on this machine. Any spread at or below the control's is noise."

    That sentence was the whole decision procedure and NO CODE APPLIED IT. The
    instrument printed three spread ratios and stopped, so the comparison
    between an arm and the control happened in a human's head and then got
    written into `docs/ROADMAP.md` as a conclusion the tool never produced.

    MEASURED 2026-12-06 on DESKTOP-V52NF2O, four consecutive default runs of
    the shipped instrument, control spread:

        x1.273   x1.522   x1.254   x1.620

    against the x1.021 the roadmap records for that same control arm, with
    `int.from_bytes` recorded as "FLAT at x1.033, indistinguishable from the
    control's x1.021". On a loaded desktop -- this box was at 94% GPU and 395
    processes -- every control run now clears the arm's own recorded figure, so
    "indistinguishable from the control" is no longer true of the numbers the
    instrument actually prints: the RECORDED verdict has drifted off its own
    instrument, and nothing in the tree could notice, because nothing compared
    the two.

    This function is that comparison. Per arm:

        verdict = "at_or_below_control"  spread_ratio <= control spread_ratio
                  "above_control"        the arm's spread exceeds the noise floor
                  "unjudged"             the control itself could not be read

    `exceeds_by` states the margin so a reader is not asked to divide. It is
    NOT a leak/no-leak claim: an arm above the control means the arm moved more
    than this harness's own noise -- which is where a value-dependent effect
    WOULD show -- and an arm at or below it means this harness cannot separate
    that arm from noise today. Both are facts about the INSTRUMENT. What a
    remote observer can see is still not claimed here (see the docstring).
    """
    control = summary.get("control_compare_digest") or {}
    control_ratio = control.get("spread_ratio")
    if not isinstance(control_ratio, float) or control_ratio != control_ratio:
        # NaN or absent: the control arm did not run, so there is no noise
        # floor to compare against. Saying "unjudged" is the honest answer;
        # defaulting to the control's absence as 1.0 would manufacture a floor.
        return {name: {"verdict": "unjudged",
                       "why": "the control arm produced no usable spread, so "
                              "this harness has no noise floor today",
                       "control_ratio": None}
                for name in ("to_bytes", "from_bytes")}

    out: dict[str, dict] = {}
    for name in ("to_bytes", "from_bytes"):
        arm = summary.get(name) or {}
        ratio = arm.get("spread_ratio")
        if not isinstance(ratio, float) or ratio != ratio:
            out[name] = {"verdict": "unjudged",
                         "why": "the arm produced no usable spread",
                         "control_ratio": control_ratio}
            continue
        above = ratio > control_ratio
        out[name] = {
            "verdict": "above_control" if above else "at_or_below_control",
            "control_ratio": control_ratio,
            "exceeds_by": ratio - control_ratio,
            "absolute_delta_us": arm.get("abs_delta_us"),
        }
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=20000)
    parser.add_argument("--trials", type=int, default=7)
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    result = measure(args.iterations, args.trials)

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print(f"amount = {result['amount_bytes']} bytes, "
          f"{result['trials']} trials x {result['iterations']} iterations, min-of-trials")
    print(f"{'magnitude':>22}  {'to_bytes':>10}  {'from_bytes':>10}  {'control':>10}")
    for value in MAGNITUDES:
        key = str(value)
        raw = result["raw_us"]
        print(f"{value:>22}  {raw['to_bytes'][key]:>10.4f}  "
              f"{raw['from_bytes'][key]:>10.4f}  "
              f"{raw['control_compare_digest'][key]:>10.4f}")

    print()
    for name, stats in result["summary"].items():
        print(f"{name:>24}: spread x{stats['spread_ratio']:.3f} "
              f"({stats['abs_delta_us']:.4f} us, {stats['min_us']:.4f}-{stats['max_us']:.4f})")

    # THE NOISE RULE IS APPLIED HERE, NOT LEFT TO THE READER. `judge()` is the
    # documented rule ("any spread at or below the control's is noise") turned
    # into the one thing the printout would otherwise omit: which arms this
    # harness can separate from its own noise TODAY.
    print()
    verdicts = result.get("verdicts") or {}
    if verdicts:
        for name, v in verdicts.items():
            if v["verdict"] == "unjudged":
                print(f"{name:>24}: UNJUDGED -- {v['why']}")
            else:
                print(f"{name:>24}: {v['verdict']} (control x{v['control_ratio']:.3f}, "
                      f"exceeds by {v['exceeds_by']:+.3f})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
