# SPDX-License-Identifier: Apache-2.0
"""Measure what signing adds to one Claude Code hook run.

Runs the real per-prompt entry point (``athenaeum_witness.harness.claude_code.
_record_turn``, the function ``athenaeum.claude_code_adapter`` calls) in a fresh
interpreter, many times, unsigned (``ATHENAEUM_WITNESS_KEY_PROVIDER=none``) and
signed (the default). Each round runs four fresh interpreters back to back:
the unsigned hook, the signed hook, a bare interpreter, and one that only
imports ``cryptography``'s Ed25519 module (the one ``cryptography`` import the
signing path makes). Warm-up rounds are discarded; they also create the device
key and the session certificate, so the timed signed runs are the steady
state. The first prompt of a session, which issues the certificate, is timed
separately and only reported.

Two figures are computed from the paired differences within each round:

- **added**: median of (signed - unsigned). What a user sees.
- **dependency**: median of (Ed25519 import - bare interpreter). What loading
  ``cryptography`` costs on this machine.

Almost all of *added* is *dependency*, and both scale with the speed of the
machine, which on shared CI runners varies by a factor of two between jobs.
So the gate has two limits:

- ``--max-overhead-ms``: *added* minus *dependency*, the cost of this
  package's own signing code. Machine speed cancels out, so this is the limit
  that catches a slower hook.
- ``--max-median-ms``: *added* itself, a backstop that also catches a slower
  ``cryptography``. Set well above what slow CI runners measure.

Exits 1 when either is exceeded. ``--inject-delay-ms`` adds a fifth run to
each round, directly after the signed run: the signed hook busy-waiting that
long first. The gate is applied to it in place of the signed run; it exists to
show the gate fails a slower hook. ``--expect-fail`` inverts the exit status
for that check, and also requires that the overhead limit is one of the limits
exceeded and that the slowed run measured at least 75% of the injected delay
over the signed run of the same round. CI injects 30 ms: on a noisy runner the median of (signed -
unsigned) has moved by about 10 ms between jobs (athenaeum-witness#19), so a
20 ms injection cleared the 10 ms limit by too little to fail every time. Not
measured on Windows.

    python scripts/measure_hook_latency.py [--runs 120] [--max-overhead-ms 10]
        [--max-median-ms 40] [--inject-delay-ms 0 [--expect-fail]]
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

_HOOK = (
    "import sys\n"
    "from athenaeum_witness.harness import claude_code\n"
    "claude_code._record_turn(sys.argv[1], {})\n"
)
_BARE = "pass"
_DEPENDENCY = "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey"
_RAW = json.dumps({"prompt": "measure the hook", "session_id": "latency-session"})


def hook_code(delay_ms: float = 0.0) -> str:
    """The hook script a timed run executes, busy-waiting *delay_ms* first.

    A busy-wait, not ``time.sleep``: on macOS CI runners a 20 ms sleep took
    about 70 ms (athenaeum-witness#14), which would overstate the delay."""
    if delay_ms <= 0:
        return _HOOK
    return (
        "import time\n"
        f"_end = time.perf_counter() + {delay_ms / 1000.0!r}\n"
        "while time.perf_counter() < _end:\n"
        "    pass\n"
    ) + _HOOK


def _env(root: Path, provider: str | None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("ATHENAEUM_WITNESS_")}
    env.update(
        {
            "ATHENAEUM_WITNESS_DIR": str(root / "ledger"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "APPDATA": str(root / "config"),
            "HOME": str(root / "home"),
        }
    )
    if provider is not None:
        env["ATHENAEUM_WITNESS_KEY_PROVIDER"] = provider
    return env


def _time(code: str, env: dict[str, str], *args: str) -> float:
    start = time.perf_counter()
    subprocess.run(
        [sys.executable, "-c", code, *args],
        env=env,
        check=True,
        capture_output=True,
        timeout=60,
    )
    return (time.perf_counter() - start) * 1000.0


def _run_once(root: Path, provider: str | None, delay_ms: float = 0.0) -> float:
    return _time(hook_code(delay_ms), _env(root, provider), _RAW)


@dataclass(frozen=True)
class Samples:
    """One timed value per round for each of the four runs, plus the signed
    run with the injected delay when one was asked for."""

    unsigned: list[float]
    signed: list[float]
    bare: list[float]
    dependency: list[float]
    slowed: list[float] = field(default_factory=list)

    def with_slowed_hook(self) -> Samples:
        """The samples the gate sees for the slowed hook: the slowed run in
        place of the signed one."""
        return Samples(self.unsigned, self.slowed, self.bare, self.dependency)


@dataclass(frozen=True)
class Verdict:
    added: float
    dependency: float
    overhead: float
    ok: bool
    reasons: list[str]


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]


def _paired(a: list[float], b: list[float]) -> list[float]:
    return [x - y for x, y in zip(a, b, strict=True)]


def evaluate(samples: Samples, *, max_overhead_ms: float, max_median_ms: float) -> Verdict:
    """Apply both limits to *samples*. Pure, so the gate logic is testable
    without timing anything."""
    added = statistics.median(_paired(samples.signed, samples.unsigned))
    dependency = statistics.median(_paired(samples.dependency, samples.bare))
    overhead = added - dependency
    reasons = []
    if overhead > max_overhead_ms:
        reasons.append(
            f"signing overhead beyond loading cryptography {overhead:.1f} ms"
            f" > {max_overhead_ms:g} ms"
        )
    if added > max_median_ms:
        reasons.append(f"median added {added:.1f} ms > {max_median_ms:g} ms")
    return Verdict(added, dependency, overhead, not reasons, reasons)


def check_slowed(verdict: Verdict, injected: float, delay_ms: float) -> list[str]:
    """Why the gate's run on the slowed hook does not show the gate works; empty
    when it does. *verdict* is the gate applied to the slowed hook, *injected*
    the median of (slowed - signed) within each round. Pure, so the self-check
    is testable without timing anything."""
    problems = []
    if verdict.ok:
        problems.append("the gate passed the slowed hook")
    elif not any("overhead" in r for r in verdict.reasons):
        problems.append("only the backstop failed; the overhead limit passed the slowed hook")
    if injected < 0.75 * delay_ms:
        problems.append(
            f"the slowed run measured {injected:.1f} ms over the signed run,"
            f" less than 75% of the {delay_ms:g} ms injected"
        )
    return problems


def measure(runs: int, warmup: int, delay_ms: float, root: Path) -> Samples:
    unsigned_root, signed_root = root / "unsigned", root / "signed"
    bare_env = _env(root / "bare", "none")
    samples = Samples([], [], [], [])
    for i in range(warmup + runs):
        unsigned = _run_once(unsigned_root, "none")
        signed = _run_once(signed_root, None)
        # Directly after the signed run, so (slowed - signed) pairs adjacent runs.
        slowed = _run_once(signed_root, None, delay_ms) if delay_ms > 0 else None
        bare = _time(_BARE, bare_env)
        dependency = _time(_DEPENDENCY, bare_env)
        if i >= warmup:
            samples.unsigned.append(unsigned)
            samples.signed.append(signed)
            samples.bare.append(bare)
            samples.dependency.append(dependency)
            if slowed is not None:
                samples.slowed.append(slowed)
    return samples


def _line(label: str, values: list[float]) -> str:
    return f"{label:<12} median {statistics.median(values):7.1f} ms   p95 {_p95(values):7.1f} ms"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--runs", type=int, default=120, help="timed rounds")
    parser.add_argument("--warmup", type=int, default=3, help="discarded rounds")
    parser.add_argument("--cold-runs", type=int, default=5, help="first-prompt samples")
    parser.add_argument("--max-overhead-ms", type=float, default=10.0)
    parser.add_argument("--max-median-ms", type=float, default=40.0)
    parser.add_argument(
        "--inject-delay-ms",
        type=float,
        default=0.0,
        help="also time a signed run that busy-waits this long, and gate it"
        " (to check the gate fails a slower hook)",
    )
    parser.add_argument(
        "--expect-fail", action="store_true", help="exit 0 only if the gate fails"
    )
    args = parser.parse_args(argv)

    if sys.platform == "win32":
        print("Windows: not measured")
        return 0

    with tempfile.TemporaryDirectory(prefix="pw-latency-") as tmp:
        root = Path(tmp)
        samples = measure(args.runs, args.warmup, args.inject_delay_ms, root)
        cold = [_run_once(root / f"cold-{i}", None) for i in range(args.cold_runs)]

    slowed = args.inject_delay_ms > 0
    gated = samples.with_slowed_hook() if slowed else samples
    verdict = evaluate(
        gated, max_overhead_ms=args.max_overhead_ms, max_median_ms=args.max_median_ms
    )
    added = _paired(gated.signed, gated.unsigned)
    print(f"rounds: {args.runs} timed, {args.warmup} warm-up discarded")
    print(_line("unsigned", samples.unsigned))
    print(_line("signed", samples.signed))
    injected = 0.0
    if slowed:
        injected = statistics.median(_paired(samples.slowed, samples.signed))
        print(_line("slowed", samples.slowed))
        print(
            f"{'injected':<12} {args.inject_delay_ms:g} ms busy-wait, measured median"
            f" {injected:.1f} ms (slowed - signed); the gate below is for the slowed hook"
        )
    print(_line("bare python", samples.bare))
    print(_line("+ed25519", samples.dependency))
    print(
        f"{'added':<12} median {verdict.added:7.1f} ms   p95 {_p95(added):7.1f} ms"
        "   (signed - unsigned)"
    )
    print(f"{'dependency':<12} median {verdict.dependency:7.1f} ms   (ed25519 import - bare)")
    print(f"{'overhead':<12} {verdict.overhead:7.1f} ms   (added - dependency)")
    if cold:
        print(
            f"first prompt of a session (key + certificate issued): "
            f"median {statistics.median(cold):.1f} ms (informational)"
        )
    if verdict.ok:
        print(
            f"OK: overhead {verdict.overhead:.1f} ms <= {args.max_overhead_ms:g} ms, "
            f"added {verdict.added:.1f} ms <= {args.max_median_ms:g} ms"
        )
    else:
        print("FAIL: " + "; ".join(verdict.reasons))
    if args.expect_fail:
        problems = check_slowed(verdict, injected, args.inject_delay_ms)
        if problems:
            print("self-check failed: " + "; ".join(problems))
            return 1
        print("gate failed as expected")
        return 0
    return 0 if verdict.ok else 1


if __name__ == "__main__":
    sys.exit(main())
