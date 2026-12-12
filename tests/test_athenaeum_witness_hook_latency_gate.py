# SPDX-License-Identifier: Apache-2.0
"""The hook latency gate (``scripts/measure_hook_latency.py``).

The gate must pass unchanged code on a slow machine as on a fast one, and must
fail a hook that got materially slower. ``evaluate`` is checked on synthetic
samples; one test runs the real script with a delay injected into the signed
hook and requires it to fail. Limits and the CI measurements behind them:
athenaeum-witness#14.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

from athenaeum_witness.ledger import clear_append_only_protection_under

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "measure_hook_latency.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("measure_hook_latency", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gate = _load()

LIMITS = {"max_overhead_ms": 10.0, "max_median_ms": 40.0}


def _samples(
    *, unsigned: float, added: float, bare: float, dependency: float, n: int = 31
) -> object:
    """Rounds with a little alternating jitter, so medians are not trivial."""
    jitter = [(-1.0) ** i * (i % 3) for i in range(n)]
    return gate.Samples(
        unsigned=[unsigned + j for j in jitter],
        signed=[unsigned + added + j for j in jitter],
        bare=[bare + j / 2 for j in jitter],
        dependency=[bare + dependency + j / 2 for j in jitter],
    )


def test_fast_machine_passes() -> None:
    # Shape of a 5-vCPU macOS runner (#14): added 8.5, cryptography 9.3.
    verdict = gate.evaluate(_samples(unsigned=57, added=8.5, bare=16, dependency=9.3), **LIMITS)
    assert verdict.ok, verdict.reasons
    assert verdict.added == pytest.approx(8.5)
    assert verdict.dependency == pytest.approx(9.3)


def test_slow_machine_passes_unchanged_code() -> None:
    # The same code on a machine twice as slow: every figure doubles. The old
    # fixed 15 ms limit on `added` fails this; the overhead limit does not.
    verdict = gate.evaluate(_samples(unsigned=114, added=17, bare=32, dependency=18.6), **LIMITS)
    assert verdict.added > 15
    assert verdict.ok, verdict.reasons


def test_materially_slower_hook_fails_on_any_machine() -> None:
    for unsigned, added, bare, dependency in [(57, 8.5, 16, 9.3), (114, 17, 32, 18.6)]:
        verdict = gate.evaluate(
            _samples(unsigned=unsigned, added=added + 20, bare=bare, dependency=dependency),
            **LIMITS,
        )
        assert not verdict.ok
        assert any("overhead" in r for r in verdict.reasons)


def test_backstop_catches_a_slower_dependency() -> None:
    # cryptography itself getting much slower moves `added` and `dependency`
    # together, so only the backstop sees it.
    verdict = gate.evaluate(_samples(unsigned=90, added=55, bare=20, dependency=55), **LIMITS)
    assert verdict.overhead == pytest.approx(0)
    assert not verdict.ok
    assert any("median added" in r for r in verdict.reasons)


def test_hook_code_injects_delay_only_when_asked() -> None:
    assert gate.hook_code(0) == gate._HOOK
    delayed = gate.hook_code(25)
    assert delayed.endswith(gate._HOOK)
    assert "time.perf_counter() + 0.025" in delayed


@pytest.mark.skipif(sys.platform == "win32", reason="the script does not measure Windows")
def test_real_run_with_injected_delay_fails_the_gate(capsys: pytest.CaptureFixture[str]) -> None:
    # A 60 ms busy-wait in the signed hook is far past the 10 ms overhead limit,
    # whatever the machine's speed or noise.
    args = ["--runs", "7", "--warmup", "1", "--cold-runs", "0", "--inject-delay-ms", "60"]
    assert gate.main(args) == 1
    out = capsys.readouterr().out
    assert "FAIL: signing overhead beyond loading cryptography" in out
    assert "the gate below is for the slowed hook" in out
    assert gate.main([*args, "--expect-fail"]) == 0
    assert "gate failed as expected" in capsys.readouterr().out


@pytest.mark.skipif(sys.platform == "win32", reason="the script does not measure Windows")
def test_real_run_without_injection_has_no_slowed_run(tmp_path: Path) -> None:
    try:
        samples = gate.measure(2, 0, 0, tmp_path)
    finally:
        clear_append_only_protection_under(tmp_path)
    assert len(samples.signed) == 2
    assert samples.slowed == []


@pytest.mark.skipif(sys.platform == "win32", reason="the script does not measure Windows")
def test_real_run_times_the_slowed_hook_next_to_the_signed_one(tmp_path: Path) -> None:
    try:
        samples = gate.measure(3, 1, 40, tmp_path)
    finally:
        clear_append_only_protection_under(tmp_path)
    assert len(samples.slowed) == len(samples.signed) == 3
    gated = samples.with_slowed_hook()
    assert gated.signed is samples.slowed
    assert gated.unsigned is samples.unsigned
    # The busy-wait lands in the slowed run only (athenaeum-witness#19).
    injected = [s - n for s, n in zip(samples.slowed, samples.signed, strict=True)]
    assert sorted(injected)[1] >= 30


def _verdict(**kw: object) -> object:
    base = {"added": 33.0, "dependency": 13.5, "overhead": 19.5, "ok": False}
    base.update(kw)
    overhead_reason = ["signing overhead beyond loading cryptography"]
    base.setdefault("reasons", [] if base["ok"] else overhead_reason)
    return gate.Verdict(**base)


def test_self_check_accepts_a_slowed_hook_the_overhead_limit_fails() -> None:
    assert gate.check_slowed(_verdict(), injected=29.6, delay_ms=30) == []


def test_self_check_rejects_a_slowed_hook_the_gate_passes() -> None:
    # The #19 flake: overhead 9.7 ms, just under the limit.
    problems = gate.check_slowed(_verdict(ok=True, overhead=9.7), injected=20.4, delay_ms=20)
    assert problems == ["the gate passed the slowed hook"]


def test_self_check_rejects_a_failure_from_the_backstop_alone() -> None:
    verdict = _verdict(overhead=2.0, reasons=["median added 55.0 ms > 40 ms"])
    problems = gate.check_slowed(verdict, injected=30.1, delay_ms=30)
    assert problems == ["only the backstop failed; the overhead limit passed the slowed hook"]


def test_self_check_rejects_an_injection_that_did_not_land() -> None:
    problems = gate.check_slowed(_verdict(), injected=10.0, delay_ms=30)
    assert len(problems) == 1
    assert "less than 75% of the 30 ms injected" in problems[0]


def test_ci_runs_the_gate_and_its_sensitivity_check() -> None:
    text = CI.read_text(encoding="utf-8")
    gate_step = "python scripts/measure_hook_latency.py --max-overhead-ms 10 --max-median-ms 40\n"
    assert gate_step in text
    assert "--inject-delay-ms 30 --expect-fail" in text
