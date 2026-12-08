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
    assert gate.main([*args, "--expect-fail"]) == 0


def test_ci_runs_the_gate_and_its_sensitivity_check() -> None:
    text = CI.read_text(encoding="utf-8")
    gate_step = "python scripts/measure_hook_latency.py --max-overhead-ms 10 --max-median-ms 40\n"
    assert gate_step in text
    assert "--inject-delay-ms 20 --expect-fail" in text
