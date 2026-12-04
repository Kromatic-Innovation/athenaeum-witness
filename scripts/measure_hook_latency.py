# SPDX-License-Identifier: Apache-2.0
"""Measure what signing adds to one Claude Code hook run.

Runs the real per-prompt entry point (``athenaeum_witness.harness.claude_code.
_record_turn``, the function ``athenaeum.claude_code_adapter`` calls) in a fresh
interpreter, many times, unsigned (``ATHENAEUM_WITNESS_KEY_PROVIDER=none``) and
signed (the default), interleaved so machine drift hits both alike. Warm-up
runs are discarded; they also create the device key and the session
certificate, so the timed signed runs are the steady state. The first prompt
of a session, which issues the certificate, is timed separately and only
reported.

Prints median and p95 of each and of the added latency. Exits 1 when the
median added latency exceeds ``--max-median-ms`` (p95 is printed, not gated).
Not measured on Windows.

    python scripts/measure_hook_latency.py [--runs 30] [--max-median-ms 15]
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
from pathlib import Path

_HOOK = (
    "import sys\n"
    "from athenaeum_witness.harness import claude_code\n"
    "claude_code._record_turn(sys.argv[1], {})\n"
)
_RAW = json.dumps({"prompt": "measure the hook", "session_id": "latency-session"})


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


def _run_once(root: Path, provider: str | None) -> float:
    start = time.perf_counter()
    subprocess.run(
        [sys.executable, "-c", _HOOK, _RAW],
        env=_env(root, provider),
        check=True,
        capture_output=True,
        timeout=60,
    )
    return (time.perf_counter() - start) * 1000.0


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]


def _summary(label: str, values: list[float]) -> str:
    return f"{label:<10} median {statistics.median(values):7.1f} ms   p95 {_p95(values):7.1f} ms"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--runs", type=int, default=30, help="timed runs per mode")
    parser.add_argument("--warmup", type=int, default=3, help="discarded runs per mode")
    parser.add_argument("--cold-runs", type=int, default=5, help="first-prompt samples")
    parser.add_argument("--max-median-ms", type=float, default=15.0)
    args = parser.parse_args(argv)

    if sys.platform == "win32":
        print("Windows: not measured")
        return 0

    with tempfile.TemporaryDirectory(prefix="pw-latency-") as tmp:
        root = Path(tmp)
        unsigned_root, signed_root = root / "unsigned", root / "signed"
        for _ in range(args.warmup):
            _run_once(unsigned_root, "none")
            _run_once(signed_root, None)
        unsigned: list[float] = []
        signed: list[float] = []
        for _ in range(args.runs):
            unsigned.append(_run_once(unsigned_root, "none"))
            signed.append(_run_once(signed_root, None))
        cold = [_run_once(root / f"cold-{i}", None) for i in range(args.cold_runs)]

    added = [s - u for s, u in zip(signed, unsigned, strict=True)]
    median_added = statistics.median(signed) - statistics.median(unsigned)
    print(f"runs: {args.runs} per mode, interleaved, {args.warmup} warm-up discarded")
    print(_summary("unsigned", unsigned))
    print(_summary("signed", signed))
    print(
        f"{'added':<10} median {median_added:7.1f} ms   p95 {_p95(added):7.1f} ms"
        "   (median of signed minus median of unsigned; p95 of paired differences)"
    )
    if cold:
        print(
            f"first prompt of a session (key + certificate issued): "
            f"median {statistics.median(cold):.1f} ms (informational)"
        )
    if median_added > args.max_median_ms:
        print(f"FAIL: median added {median_added:.1f} ms > {args.max_median_ms:g} ms")
        return 1
    print(f"OK: median added {median_added:.1f} ms <= {args.max_median_ms:g} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
