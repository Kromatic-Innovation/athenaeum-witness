# SPDX-License-Identifier: Apache-2.0
"""``ci.yml`` is ready for a merge queue on ``develop`` (athenaeum-witness#8).

A merge queue runs the workflow on a ``merge_group`` event for a temporary
``gh-readonly-queue/develop/pr-N-<sha>`` branch. That payload has no
``pull_request`` key, and ``github.head_ref`` / ``github.base_ref`` are empty.
The required aggregate ``CI Required`` must still report there, and no step may
read pull-request-only context without a guard, or every queued pull request
waits until the queue times it out.

Each property is one edit away from breaking the queue while pull-request runs
stay green, so each is asserted here. The workflow is read as text (the dev
extras carry no YAML parser); the aggregator script is run, not only read.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
MERGE_GROUP_GUARD = "github.event_name != 'merge_group'"

#: Inputs that exist on a pull_request event but not on a merge_group event.
PR_ONLY_INPUT = re.compile(
    r"github\.event\.pull_request|github\.head_ref|github\.base_ref"
    r"|GITHUB_HEAD_REF|GITHUB_BASE_REF|github\.event\.number"
)


def _lines() -> list[str]:
    """Workflow lines with full-line and trailing ``#`` comments removed."""
    out = []
    for line in CI_YML.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#"):
            out.append("")
            continue
        out.append(re.sub(r"\s+#\s.*$", "", line))
    return out


def _top_level_block(key: str) -> list[str]:
    """The lines under a top-level ``key:``, up to the next top-level key."""
    lines = _lines()
    start = lines.index(f"{key}:")
    block = []
    for line in lines[start + 1 :]:
        if line and not line[0].isspace():
            break
        block.append(line)
    return block


def _jobs() -> dict[str, list[str]]:
    """Each job id mapped to its lines (two-space-indented ids under ``jobs:``)."""
    jobs: dict[str, list[str]] = {}
    current = None
    for line in _top_level_block("jobs"):
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            current = match.group(1)
            jobs[current] = []
        elif current is not None:
            jobs[current].append(line)
    return jobs


def _steps(job_lines: list[str]) -> list[list[str]]:
    """A job's lines split into its job-level header and one chunk per step."""
    chunks: list[list[str]] = [[]]
    for line in job_lines:
        if re.match(r"^      - ", line):
            chunks.append([])
        chunks[-1].append(line)
    return chunks


# --- the trigger --------------------------------------------------------------


def test_it_runs_on_merge_group_checks_requested() -> None:
    on = "\n".join(_top_level_block("on"))
    assert re.search(r"^  merge_group:\n    types: \[checks_requested\]$", on, re.M), on


def test_no_trigger_carries_a_path_filter() -> None:
    """A required check a path filter leaves unrun never reports, so a queued PR
    waits forever. A path-filtered twin of this workflow would need the same
    merge_group trigger; there is none."""
    on = _top_level_block("on")
    assert not [line for line in on if re.match(r"^\s+paths(-ignore)?:", line)], on
    others = [
        p.name
        for p in CI_YML.parent.glob("*.y*ml")
        if p != CI_YML
        and re.search(r"^\s+name:\s*['\"]?CI Required", p.read_text(encoding="utf-8"), re.M)
    ]
    assert others == [], f"another workflow also produces `CI Required`: {others}"


# --- the guards ---------------------------------------------------------------


def test_no_step_reads_pull_request_only_context_unguarded() -> None:
    """A step (or job) that reads PR-only context must carry the merge_group
    guard in its own ``if:``. Today none reads any."""
    unguarded = []
    for job, job_lines in _jobs().items():
        header, *steps = _steps(job_lines)
        job_guarded = any(MERGE_GROUP_GUARD in line for line in header if "if:" in line)
        for chunk in [header, *steps]:
            text = "\n".join(chunk)
            if not PR_ONLY_INPUT.search(text) or job_guarded:
                continue
            if not any(MERGE_GROUP_GUARD in line for line in chunk if "if:" in line):
                unguarded.append(f"{job}: {text.strip().splitlines()[0]}")
    assert unguarded == [], unguarded


def test_the_guard_check_catches_an_unguarded_read() -> None:
    """Positive control: the chunking above does see a PR-only read in a step."""
    job_lines = [
        "    steps:",
        "      - name: Lint branch name",
        "        run: echo ${{ github.head_ref }}",
    ]
    _, step = _steps(job_lines)
    assert PR_ONLY_INPUT.search("\n".join(step))
    assert not any(MERGE_GROUP_GUARD in line for line in step if "if:" in line)


def test_concurrency_is_keyed_on_a_ref_safe_for_merge_group() -> None:
    concurrency = "\n".join(_top_level_block("concurrency"))
    assert "github.ref" in concurrency, concurrency
    assert not PR_ONLY_INPUT.search(concurrency), concurrency


# --- the required aggregate ---------------------------------------------------


def test_ci_required_reports_on_every_event_and_needs_every_job() -> None:
    jobs = _jobs()
    required = "\n".join(jobs["ci-required"])
    assert re.search(r"^    name: CI Required$", required, re.M)
    assert re.search(r"^    if: always\(\)$", required, re.M)
    (needs,) = re.findall(r"^    needs: \[(.*)\]$", required, re.M)
    assert sorted(n.strip() for n in needs.split(",")) == sorted(
        j for j in jobs if j != "ci-required"
    )


def test_only_the_aggregate_has_needs() -> None:
    """The aggregator passes ``skipped``. That is safe only while no other job
    has ``needs:``: a job skipped because its dependency failed would otherwise
    read as passing."""
    with_needs = [
        job
        for job, lines in _jobs().items()
        if job != "ci-required" and any(re.match(r"^    needs:", line) for line in lines)
    ]
    assert with_needs == []


def _aggregator_script() -> str:
    lines = CI_YML.read_text(encoding="utf-8").splitlines()
    start = lines.index("      - name: Aggregate required jobs")
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    body = []
    for line in lines[run + 1 :]:
        if line.strip() and not line.startswith("          "):
            break
        body.append(line[10:])
    return "\n".join(body) + "\n"


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None or shutil.which("python3") is None,
    reason="the aggregator step runs under bash with python3 on ubuntu-latest",
)
@pytest.mark.parametrize(
    ("results", "passes"),
    [
        ({"lint": "success", "test": "success"}, True),
        ({"lint": "success", "test": "skipped"}, True),
        ({"lint": "success", "test": "failure"}, False),
        ({"lint": "cancelled", "test": "success"}, False),
    ],
)
def test_the_aggregator_treats_a_guarded_skip_as_passing(
    results: dict[str, str], passes: bool
) -> None:
    needs = {job: {"result": result, "outputs": {}} for job, result in results.items()}
    proc = subprocess.run(
        ["bash", "-e", "-c", _aggregator_script()],
        env={**os.environ, "RESULTS": json.dumps(needs)},
        capture_output=True,
        text=True,
    )
    assert (proc.returncode == 0) is passes, proc.stdout + proc.stderr
