# SPDX-License-Identifier: Apache-2.0
"""Tests for athenaeum_witness.ledger.

Every path builds filesystem paths from ``tmp_path`` and monkeypatched env
vars only -- never a hardcoded machine-specific home-directory literal (the
public-safe-lint gate rejects that shape even in test fixtures).
"""

from __future__ import annotations

import base64
import hashlib
import json
import multiprocessing
import os
import re
import sys
import threading
import time
import types
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from athenaeum_witness import canon, cli, ledger
from tests.env_contract import require

# ---------------------------------------------------------------------------
# _resolve_ledger_dir
# ---------------------------------------------------------------------------


class TestResolveLedgerDir:
    def test_override_argument_wins(self, tmp_path: Path) -> None:
        got = ledger._resolve_ledger_dir("claude-code", override=tmp_path / "explicit")
        assert got == tmp_path / "explicit"

    def test_athenaeum_witness_dir_env_wins_over_xdg(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "from-env"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
        got = ledger._resolve_ledger_dir("claude-code")
        assert got == tmp_path / "from-env"

    def test_xdg_state_home_used_when_no_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("ATHENAEUM_WITNESS_DIR", raising=False)
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
        got = ledger._resolve_ledger_dir("claude-code")
        assert got == tmp_path / "xdg" / "athenaeum-witness" / "claude-code"

    def test_falls_back_to_home_local_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("ATHENAEUM_WITNESS_DIR", raising=False)
        monkeypatch.delenv("XDG_STATE_HOME", raising=False)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home-dir"))
        got = ledger._resolve_ledger_dir("codex")
        assert got == tmp_path / "home-dir" / ".local" / "state" / "athenaeum-witness" / "codex"


# ---------------------------------------------------------------------------
# append_line basics and kind validation
# ---------------------------------------------------------------------------


def _append_turn(d: Path, **kwargs: object) -> ledger.WitnessLine:
    defaults: dict[str, object] = {
        "kind": "turn",
        "host_app": "claude-code",
        "host_version": "2.1.308",
        "hook_version": "athenaeum-witness 0.1.0",
        "session": "s1",
        "turn": 0,
        "prompt_id": "p0",
        "prompt_kind": "human",
        "prompt_digest": canon.digest(canon.normalize("hi")),
        "raw_digest": canon.digest("hi"),
        "prompt_chars": 2,
        "channel": "interactive",
        "resumed": False,
        "signals": {"entrypoint": "cli"},
    }
    defaults.update(kwargs)
    return ledger.append_line(d, **defaults)  # type: ignore[arg-type]


class TestAppendLineValidation:
    def test_rejects_unknown_kind(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="unknown ledger line kind"):
            ledger.append_line(
                tmp_path,
                kind="bogus",
                host_app="h",
                host_version="1",
                hook_version="v",
            )

    def test_rejects_turn_fields_on_non_turn_kind(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="turn-only fields"):
            ledger.append_line(
                tmp_path,
                kind="gap",
                host_app="h",
                host_version="1",
                hook_version="v",
                session="s1",  # turn-only field on a gap line
                reason="torn-tail",
            )

    def test_rejects_gap_field_on_turn_kind(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="gap-only fields"):
            _append_turn(tmp_path, reason="nope")

    def test_extra_cannot_clobber_reserved_fields(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="collide with reserved fields"):
            _append_turn(tmp_path, extra={"seq": 999})


class TestAppendLineBasics:
    def test_first_line_is_seq_one_and_genesis_meta(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path)
        assert line.seq == 1
        assert line.ledger_meta is not None
        assert "protection" in line.ledger_meta

    def test_second_line_chains_onto_first(self, tmp_path: Path) -> None:
        l1 = _append_turn(tmp_path, prompt_id="p0")
        l2 = _append_turn(tmp_path, prompt_id="p1", turn=1)
        assert l2.seq == 2
        assert l2.prev == l1.line_hash()
        assert l2.ledger_meta is None

    def test_turn_only_fields_omitted_on_gap_line(self, tmp_path: Path) -> None:
        line = ledger.append_line(
            tmp_path, kind="gap", host_app="h", host_version="1", hook_version="v", reason="x"
        )
        raw = line.to_dict()
        assert "session" not in raw
        assert "prompt_digest" not in raw
        assert raw["reason"] == "x"

    def test_no_key_provider_means_strength_none_and_no_sig(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path)
        assert line.key.strength == "none"
        assert line.sig is None
        assert "sig" not in line.to_dict()

    def test_ledger_id_is_stable_across_appends(self, tmp_path: Path) -> None:
        l1 = _append_turn(tmp_path, prompt_id="p0")
        l2 = _append_turn(tmp_path, prompt_id="p1", turn=1)
        assert l1.ledger_id == l2.ledger_id
        assert re.fullmatch(r"[0-9a-f]{32}", l1.ledger_id)

    def test_monthly_partition_file_name(self, tmp_path: Path) -> None:
        _append_turn(tmp_path, ts="2026-03-15T00:00:00.000Z")
        assert ledger.list_partitions(tmp_path) == ["2026-03.jsonl"]

    def test_new_month_chains_onto_previous_months_last_line(self, tmp_path: Path) -> None:
        jan_line = _append_turn(tmp_path, ts="2026-01-31T23:59:59.000Z", prompt_id="jan")
        feb_line = _append_turn(tmp_path, ts="2026-02-01T00:00:00.000Z", prompt_id="feb", turn=1)
        assert ledger.list_partitions(tmp_path) == ["2026-01.jsonl", "2026-02.jsonl"]
        assert feb_line.seq == jan_line.seq + 1
        assert feb_line.prev == jan_line.line_hash()
        v = ledger._verify_chain(tmp_path)
        assert v.ok
        assert v.lines_checked == 2


# ---------------------------------------------------------------------------
# Chain round-trip: mutation, deletion, reorder
# ---------------------------------------------------------------------------


def _read_partition_lines(path: Path) -> list[bytes]:
    return [ln for ln in path.read_bytes().split(b"\n") if ln.strip()]


def _write_partition_lines(path: Path, lines: list[bytes]) -> None:
    """Rewrite a ledger partition file to simulate tampering.

    Clears whatever append-only protection ``ledger.append_line`` applied to
    *path*'s first partition (`chflags uappnd` on macOS; `chattr +a` on
    Linux) BEFORE the rewrite, reusing ``cli._clear_append_only_best_effort``
    rather than a second implementation of the same clear. Without this,
    ``path.write_bytes`` raises ``PermissionError`` on a host that actually
    enforces the flag (stock macOS -- see the append-only enforcement fix cause 1), and the
    tmp dir pytest tries to clean up afterward is left undeletable.
    """
    cli._clear_append_only_best_effort(path.parent)
    path.write_bytes(b"\n".join(lines) + b"\n")


def _single_partition(d: Path) -> Path:
    names = ledger.list_partitions(d)
    assert len(names) == 1
    return d / names[0]


class TestChainRoundTrip:
    def test_clean_chain_verifies(self, tmp_path: Path) -> None:
        for i in range(4):
            _append_turn(tmp_path, prompt_id=f"p{i}", turn=i)
        v = ledger._verify_chain(tmp_path)
        assert v.ok
        assert v.first_break_seq is None
        assert v.lines_checked == 4

    def test_one_byte_mutation_detected_at_next_seq(self, tmp_path: Path) -> None:
        for i in range(4):
            _append_turn(tmp_path, prompt_id=f"p{i}", turn=i)
        partition = _single_partition(tmp_path)
        lines = _read_partition_lines(partition)
        obj = json.loads(lines[1])  # seq == 2
        obj["prompt_chars"] = 999999  # one-field mutation after the fact
        lines[1] = canon.canonical_json(obj)
        _write_partition_lines(partition, lines)

        v = ledger._verify_chain(tmp_path)
        assert not v.ok
        assert v.first_break_seq == 3  # mutating line 2 breaks line 3's prev check

    def test_deleted_line_detected_at_the_seq_following_the_gap(self, tmp_path: Path) -> None:
        for i in range(4):
            _append_turn(tmp_path, prompt_id=f"p{i}", turn=i)
        partition = _single_partition(tmp_path)
        lines = _read_partition_lines(partition)
        del lines[1]  # physically remove seq == 2
        _write_partition_lines(partition, lines)

        v = ledger._verify_chain(tmp_path)
        assert not v.ok
        assert v.first_break_seq == 3

    def test_reordered_pair_detected_at_the_earlier_physical_position(
        self, tmp_path: Path
    ) -> None:
        for i in range(4):
            _append_turn(tmp_path, prompt_id=f"p{i}", turn=i)
        partition = _single_partition(tmp_path)
        lines = _read_partition_lines(partition)
        lines[1], lines[2] = lines[2], lines[1]  # swap seq 2 and seq 3 physically
        _write_partition_lines(partition, lines)

        v = ledger._verify_chain(tmp_path)
        assert not v.ok
        # seq 3 now appears BEFORE seq 2 in file order, and is the first line
        # whose prev no longer matches what physically precedes it.
        assert v.first_break_seq == 3


class TestAppendOnlyCounterExample:
    """Counter-example for the clear-before-rewrite fix above (the append-only enforcement fix
    cause 1 AC): proves ``_apply_append_only_protection`` really sets
    something, rather than ``_write_partition_lines``'s clear making every
    one of these tests vacuously green regardless of whether the flag ever
    did anything. Only meaningful where the OS actually enforces the flag
    against a non-root process -- this container's Linux `chattr +a` is a
    silent no-op there, so it is an honest named skip here, never a false
    pass (see ``tests/env_contract.py``'s ``append_only_protection_enforced``).
    """

    def test_rewrite_without_clearing_the_flag_still_fails_when_enforced(
        self, tmp_path: Path
    ) -> None:
        require("append_only_protection_enforced")
        _append_turn(tmp_path, prompt_id="p0", turn=0)
        partition = _single_partition(tmp_path)
        lines = _read_partition_lines(partition)
        obj = json.loads(lines[0])
        obj["prompt_chars"] = 999999
        lines[0] = canon.canonical_json(obj)
        try:
            with pytest.raises(PermissionError):
                partition.write_bytes(b"\n".join(lines) + b"\n")  # no clear first -- the point
        finally:
            # Proven the flag blocks an unguarded rewrite; clear it now so
            # pytest's own tmp_path cleanup doesn't inherit the same
            # undeletable-directory problem the fixed tests above avoid.
            cli._clear_append_only_best_effort(partition.parent)


# ---------------------------------------------------------------------------
# Torn tail -> gap line, never a fork
# ---------------------------------------------------------------------------


class TestTornTail:
    def test_torn_tail_repaired_with_a_gap_line_not_a_fork(self, tmp_path: Path) -> None:
        l1 = _append_turn(tmp_path, prompt_id="p0")
        partition = _single_partition(tmp_path)
        with open(partition, "ab") as fh:
            fh.write(b'{"v":1,"seq":2,"kind":"turn"')  # torn: no closing brace, no newline

        assert not partition.read_bytes().endswith(b"\n")

        l2 = _append_turn(tmp_path, prompt_id="p1", turn=1)

        assert partition.read_bytes().endswith(b"\n")
        kinds = [line.kind for line in ledger._iter_lines(tmp_path)]
        assert kinds == ["turn", "gap", "turn"]
        assert l2.seq == 3
        v = ledger._verify_chain(tmp_path)
        assert v.ok
        assert v.lines_checked == 3
        assert l1.seq == 1

    def test_torn_tail_as_the_very_first_write_still_gets_genesis_meta(
        self, tmp_path: Path
    ) -> None:
        tmp_path.mkdir(exist_ok=True)
        partition = tmp_path / "2026-10.jsonl"
        partition.write_bytes(b'{"v":1,"seq":1,"kind":"turn"')  # torn from the very first write

        _append_turn(tmp_path, ts="2026-10-05T00:00:00.000Z", prompt_id="p0")

        lines = list(ledger._iter_lines(tmp_path))
        assert [line.kind for line in lines] == ["gap", "turn"]
        assert lines[0].seq == 1
        assert lines[0].ledger_meta is not None
        v = ledger._verify_chain(tmp_path)
        assert v.ok


# ---------------------------------------------------------------------------
# Eight concurrent appenders (POSIX)
# ---------------------------------------------------------------------------


def _concurrent_worker(ledger_dir: str, i: int) -> None:
    ledger.append_line(
        ledger_dir,
        kind="turn",
        host_app="claude-code",
        host_version="1",
        hook_version="athenaeum-witness 0.1.0",
        session=f"s{i}",
        turn=0,
        prompt_id=f"p{i}",
        prompt_kind="human",
        channel="interactive",
    )


@pytest.fixture
def child_written_ledger_dir(tmp_path: Path) -> Iterator[Path]:
    """A ledger directory whose partition a CHILD process will create, cleared
    of append-only protection at teardown.

    The autouse teardown in ``tests/fixtures/athenaeum_witness_append_only_guard.py``
    clears whatever ``athenaeum_witness.ledger`` protected *in this process*, which
    covers every other test here. It cannot cover this one: the genesis line --
    and therefore the ``chflags uappnd`` / ``chattr +a`` call -- happens inside a
    forked worker, so the path was recorded in that child's registry and died
    with it. Walking the tree is the only way the parent can find it, which is
    what :func:`athenaeum_witness.ledger.clear_append_only_protection_under` is for.

    A fixture rather than a line at the end of the test body so the clear also
    runs when the test FAILS -- the case that otherwise leaves an undeletable
    directory behind precisely when someone is debugging.
    """
    yield tmp_path
    ledger.clear_append_only_protection_under(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only concurrency test (AC)")
class TestEightConcurrentAppenders:
    def test_produces_a_strictly_linear_contiguous_chain(
        self, child_written_ledger_dir: Path
    ) -> None:
        ledger_dir = child_written_ledger_dir
        n = 8
        procs = [
            multiprocessing.get_context("fork").Process(
                target=_concurrent_worker, args=(str(ledger_dir), i)
            )
            for i in range(n)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
        for p in procs:
            assert p.exitcode == 0, f"appender process exited {p.exitcode}"

        v = ledger._verify_chain(ledger_dir)
        assert v.ok
        assert v.lines_checked == n
        seqs = sorted(line.seq for line in ledger._iter_lines(ledger_dir))
        assert seqs == list(range(1, n + 1))


# ---------------------------------------------------------------------------
# Lock deadline: a held ledger.lock skips the append
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX flock holder")
class TestLockDeadline:
    def _kwargs(self) -> dict[str, object]:
        return {
            "kind": "gap",
            "host_app": "test",
            "host_version": "1",
            "hook_version": "t",
            "reason": "x",
        }

    def test_held_lock_returns_none_without_writing_or_raising(self, tmp_path: Path) -> None:
        import fcntl

        fd = os.open(tmp_path / "ledger.lock", os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            started = time.monotonic()
            result = ledger.try_append_line(tmp_path, lock_timeout=0.2, **self._kwargs())
            elapsed = time.monotonic() - started
        finally:
            os.close(fd)
        assert result is None
        assert 0.2 <= elapsed < 2.0
        assert list(ledger._iter_lines(tmp_path)) == []
        assert ledger.list_partitions(tmp_path) == []

    def test_append_line_with_deadline_raises_ledger_locked(self, tmp_path: Path) -> None:
        import fcntl

        fd = os.open(tmp_path / "ledger.lock", os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with pytest.raises(ledger.LedgerLocked):
                ledger.append_line(tmp_path, lock_timeout=0.05, **self._kwargs())
        finally:
            os.close(fd)

    def test_free_lock_appends_normally(self, tmp_path: Path) -> None:
        line = ledger.try_append_line(tmp_path, lock_timeout=0.2, **self._kwargs())
        assert line is not None and line.seq == 1
        # The lock was released: a blocking append still goes through.
        assert ledger.append_line(tmp_path, **self._kwargs()).seq == 2

    def test_lock_released_by_holder_within_deadline_is_taken(self, tmp_path: Path) -> None:
        import fcntl

        fd = os.open(tmp_path / "ledger.lock", os.O_CREAT | os.O_RDWR, 0o644)
        fcntl.flock(fd, fcntl.LOCK_EX)
        timer = threading.Timer(0.1, os.close, args=(fd,))
        timer.start()
        try:
            line = ledger.try_append_line(tmp_path, lock_timeout=2.0, **self._kwargs())
        finally:
            timer.join()
        assert line is not None and line.seq == 1


# ---------------------------------------------------------------------------
# Windows lock path (mocked -- no real Windows needed)
# ---------------------------------------------------------------------------


class TestWindowsLockPathMocked:
    def test_lock_and_unlock_call_msvcrt_locking(self, tmp_path: Path) -> None:
        calls: list[tuple[int, int, int]] = []
        fake_msvcrt = types.SimpleNamespace(
            LK_LOCK=1,
            LK_UNLCK=0,
            locking=lambda fd, mode, nbytes: calls.append((fd, mode, nbytes)),
        )
        real_msvcrt = sys.modules.get("msvcrt")
        sys.modules["msvcrt"] = fake_msvcrt
        try:
            lock_path = tmp_path / "ledger.lock"
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
            try:
                with mock.patch.object(ledger.sys, "platform", "win32"):
                    ledger._lock_exclusive(fd)
                    ledger._unlock_exclusive(fd)
            finally:
                os.close(fd)
        finally:
            if real_msvcrt is not None:
                sys.modules["msvcrt"] = real_msvcrt
            else:
                sys.modules.pop("msvcrt", None)

        assert calls == [(fd, 1, 1), (fd, 0, 1)]

    def test_try_lock_uses_non_blocking_msvcrt_mode(self, tmp_path: Path) -> None:
        """The deadline path polls with ``LK_NBLCK``, and a
        held lock (``OSError``) reports ``False`` rather than raising."""
        calls: list[int] = []
        held = {"value": True}

        def locking(fd: int, mode: int, nbytes: int) -> None:
            calls.append(mode)
            if held["value"]:
                raise OSError("locked")

        fake_msvcrt = types.SimpleNamespace(LK_LOCK=1, LK_UNLCK=0, LK_NBLCK=2, locking=locking)
        real_msvcrt = sys.modules.get("msvcrt")
        sys.modules["msvcrt"] = fake_msvcrt
        try:
            fd = os.open(tmp_path / "ledger.lock", os.O_CREAT | os.O_RDWR, 0o644)
            try:
                with mock.patch.object(ledger.sys, "platform", "win32"):
                    assert ledger._try_lock_exclusive(fd) is False
                    held["value"] = False
                    assert ledger._try_lock_exclusive(fd) is True
            finally:
                os.close(fd)
        finally:
            if real_msvcrt is not None:
                sys.modules["msvcrt"] = real_msvcrt
            else:
                sys.modules.pop("msvcrt", None)
        assert calls == [2, 2]


# ---------------------------------------------------------------------------
# No prompt text, ever
# ---------------------------------------------------------------------------


class TestNoPromptTextSchema:
    def test_real_turn_line_has_no_oversized_fields(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path)
        assert ledger.find_oversized_fields(line.to_dict()) == []

    def test_deliberately_long_field_is_caught(self) -> None:
        leaked = {
            "kind": "turn",
            "signals": {"leak": "x" * 500},
        }
        hits = ledger.find_oversized_fields(leaked)
        assert hits == ["signals.leak"]

    def test_label_fields_are_exempt_even_when_long(self) -> None:
        # host.version IS an enumerated label field -- exempt even past
        # digest length (a version string is short in practice, but the
        # exemption is by field identity, not by observed length).
        line = {"kind": "turn", "host": {"version": "y" * 100}}
        assert ledger.find_oversized_fields(line) == []

    def test_non_label_field_past_digest_length_is_flagged(self) -> None:
        line = {"kind": "turn", "some_future_field": "y" * 100}
        assert ledger.find_oversized_fields(line) == ["some_future_field"]

    def test_digest_length_strings_are_not_flagged(self) -> None:
        line = {"prompt_digest": canon.digest("some text"), "raw_digest": canon.digest("x")}
        assert ledger.find_oversized_fields(line) == []

    def test_oversized_string_inside_segments_list_is_caught(self) -> None:
        line = {"segments": [{"kind": "typed", "digest": "z" * 200}]}
        assert ledger.find_oversized_fields(line) == ["segments.digest"]


# ---------------------------------------------------------------------------
# _LedgerIndex
# ---------------------------------------------------------------------------


class TestLedgerIndex:
    def test_by_prompt_id(self, tmp_path: Path) -> None:
        _append_turn(tmp_path, prompt_id="p0", turn=0)
        _append_turn(tmp_path, prompt_id="p1", turn=1)
        idx = ledger._LedgerIndex.build(tmp_path)
        assert idx.by_prompt_id("p1") is not None
        assert idx.by_prompt_id("p1").prompt_id == "p1"  # type: ignore[union-attr]
        assert idx.by_prompt_id("missing") is None

    def test_by_session_digest(self, tmp_path: Path) -> None:
        digest = canon.digest(canon.normalize("same text"))
        _append_turn(tmp_path, prompt_id="p0", turn=0, session="sA", prompt_digest=digest)
        hits = ledger._LedgerIndex.build(tmp_path).by_session_digest("sA", digest)
        assert len(hits) == 1
        assert hits[0].prompt_id == "p0"

    def test_human_filter_rejects_headless_and_bridge(self, tmp_path: Path) -> None:
        _append_turn(
            tmp_path, prompt_id="human1", turn=0, channel="interactive", prompt_kind="human"
        )
        _append_turn(
            tmp_path, prompt_id="headless1", turn=1, channel="headless", prompt_kind="human"
        )
        _append_turn(
            tmp_path, prompt_id="bridge1", turn=2, channel="bridge", prompt_kind="human"
        )
        _append_turn(
            tmp_path,
            prompt_id="tasknotif1",
            turn=3,
            channel="interactive",
            prompt_kind="task-notification",
        )
        idx = ledger._LedgerIndex.build(tmp_path)
        human_ids = {line.prompt_id for line in idx.human_lines()}
        assert human_ids == {"human1"}

    def test_slash_command_counts_as_human(self, tmp_path: Path) -> None:
        _append_turn(
            tmp_path, prompt_id="slash1", turn=0, channel="interactive", prompt_kind="slash-command"
        )
        idx = ledger._LedgerIndex.build(tmp_path)
        assert {line.prompt_id for line in idx.human_lines()} == {"slash1"}

    def test_non_turn_lines_are_not_indexed(self, tmp_path: Path) -> None:
        _append_turn(tmp_path, prompt_id="p0", turn=0)
        ledger.append_line(
            tmp_path, kind="gap", host_app="h", host_version="1", hook_version="v", reason="x"
        )
        idx = ledger._LedgerIndex.build(tmp_path)
        assert idx.by_prompt_id("p0") is not None
        assert len(idx.human_lines()) == 1


# ---------------------------------------------------------------------------
# Signing seam (key_provider)
# ---------------------------------------------------------------------------


class _FakeKeyProvider:
    def __init__(self, raise_unavailable: bool = False) -> None:
        self._raise = raise_unavailable
        self.signed_payloads: list[bytes] = []

    def key_id(self) -> str:
        return "ed25519:deadbeefdeadbeef"

    def algorithm(self) -> str:
        return "ed25519"

    def strength(self) -> str:
        return "software-file"

    def presence_required(self) -> bool:
        return False

    def sign(self, payload: bytes) -> bytes:
        if self._raise:
            raise ledger.KeyUnavailable("no key configured")
        # Over the WHOLE payload, deliberately: a prefix-only fake (the first
        # eight bytes are `{"channe` either way, since canonical_json sorts
        # keys) cannot tell a payload that includes `key` from one that does
        # not, and that is exactly the property these tests exist to pin.
        self.signed_payloads.append(payload)
        return b"FAKESIG:" + hashlib.sha256(payload).digest()


class TestSigningSeam:
    def test_signed_line_carries_key_and_sig(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path, key_provider=_FakeKeyProvider())
        assert line.key.strength == "software-file"
        assert line.key.id == "ed25519:deadbeefdeadbeef"
        assert line.sig is not None

    def test_unavailable_key_degrades_to_unsigned_without_raising(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path, key_provider=_FakeKeyProvider(raise_unavailable=True))
        assert line.key.strength == "none"
        assert line.key.error == "KeyUnavailable"
        assert line.sig is None

    def test_sig_covers_the_whole_line_without_sig(self, tmp_path: Path) -> None:
        """The signed payload is byte-identical to
        ``signing_input("line", line_without_sig)`` -- every field, ``prev``
        included, not just the kind-specific ones."""
        provider = _FakeKeyProvider()
        line = _append_turn(tmp_path, key_provider=provider)
        payload_without_sig = {k: v for k, v in line.to_dict().items() if k != "sig"}
        assert payload_without_sig["prev"] == line.prev
        expected = canon.signing_input("line", payload_without_sig)
        assert provider.signed_payloads == [expected]
        expected_sig_bytes = b"FAKESIG:" + hashlib.sha256(expected).digest()
        assert line.sig == base64.b64encode(expected_sig_bytes).decode("ascii")

    def test_sig_covers_the_key_block(self, tmp_path: Path) -> None:
        """``key`` is inside the signed payload, so a custody claim cannot be
        upgraded on an otherwise valid line.

        ``key.strength`` is the field the later trust graph reads, and it is
        the provider's own claim about itself -- if it sat outside the
        signature, rewriting `software-file` to `hardware-presence` (or
        swapping `key.id`) would leave the signature verifying.
        """
        provider = _FakeKeyProvider()
        line = _append_turn(tmp_path, key_provider=provider)
        signed = provider.signed_payloads[0]
        assert b'"key":' in signed
        assert b'"software-file"' in signed
        assert b'"ed25519:deadbeefdeadbeef"' in signed

        # A line whose key block is tampered with no longer matches the
        # signature the real key produced.
        tampered = {k: v for k, v in line.to_dict().items() if k != "sig"}
        tampered["key"] = {**tampered["key"], "strength": "hardware-presence"}
        tampered_sig = base64.b64encode(
            b"FAKESIG:" + hashlib.sha256(canon.canonical_json(tampered)).digest()
        ).decode("ascii")
        assert tampered_sig != line.sig

    def test_a_hanging_sign_does_not_hold_the_append_or_the_lock(
        self, tmp_path: Path
    ) -> None:
        """A signer that never returns must cost the append its timeout and
        nothing more -- not the signer's own runtime.

        The timeout is the whole guarantee: a hook holds the ledger lock
        across the append, so an append that waits on a hung key blocks every
        other session's prompt too. Pinning the SECOND append proves the lock
        was actually released, which a return-value-only assertion cannot.
        """
        release = threading.Event()
        entered = threading.Event()

        class _HangingProvider:
            def key_id(self) -> str:
                return "ed25519:deadbeefdeadbeef"

            def algorithm(self) -> str:
                return "ed25519"

            def strength(self) -> str:
                return "software-file"

            def presence_required(self) -> bool:
                return False

            def sign(self, payload: bytes) -> bytes:
                entered.set()
                # Held well past the 0.2s timeout below; released in the
                # `finally` so the thread never outlives the test.
                release.wait(30)
                return b"TOO-LATE"

        try:
            started = time.monotonic()
            line = _append_turn(tmp_path, key_provider=_HangingProvider(), sign_timeout=0.2)
            elapsed = time.monotonic() - started

            assert entered.is_set(), "the signer should have been called at all"
            assert elapsed < 10, f"append waited {elapsed:.1f}s on a hung signer"
            assert line.sig is None
            assert line.key.strength == "none"
            assert line.key.error == "TimeoutError"

            # The lock is free: a second append, with no signer, completes
            # and chains onto the first.
            second = _append_turn(tmp_path, prompt_id="p1", turn=1)
            assert second.seq == line.seq + 1
            assert ledger._verify_chain(tmp_path).ok
        finally:
            release.set()

    def test_a_failed_sign_leaves_no_stale_sig_behind(self, tmp_path: Path) -> None:
        """The unsigned degrade path must not leave a ``sig`` field.

        ``key`` is now written before the payload is serialized, so the
        failure branch runs with a partially-populated line; it must clear
        any ``sig`` rather than let one survive beside
        ``key.strength: "none"``.
        """
        line = _append_turn(tmp_path, key_provider=_FakeKeyProvider(raise_unavailable=True))
        assert line.sig is None
        assert "sig" not in line.to_dict()
        assert line.key.strength == "none"
        assert line.key.error == "KeyUnavailable"


# ---------------------------------------------------------------------------
# WitnessLine / Segment / KeyInfo round trips
# ---------------------------------------------------------------------------


class TestWitnessLineRoundTrip:
    def test_to_dict_from_dict_round_trip(self, tmp_path: Path) -> None:
        seg = ledger.Segment(kind="typed", start=0, end=5, digest=canon.digest("hello"))
        line = _append_turn(tmp_path, segments=[seg])
        roundtripped = ledger.WitnessLine.from_dict(line.to_dict())
        assert roundtripped.seq == line.seq
        assert roundtripped.segments[0].kind == "typed"
        assert roundtripped.segments[0].digest == seg.digest

    def test_unknown_future_fields_preserved_in_extra(self) -> None:
        raw = {
            "v": 2,
            "ledger_id": "pw-aaaa",
            "seq": 5,
            "kind": "anchor",
            "ts": "2026-10-28T00:00:00.000Z",
            "host": {"app": "h", "version": "1"},
            "hook_version": "v",
            "prev": "sha256:" + "0" * 64,
            "key": {"id": None, "alg": None, "strength": "none", "presence": False},
            "subject": "witness:pw-aaaa:4",
            "attestation": {"source": "local-clock", "status": "complete"},
        }
        line = ledger.WitnessLine.from_dict(raw)
        assert line.extra == {
            "subject": "witness:pw-aaaa:4",
            "attestation": {"source": "local-clock", "status": "complete"},
        }
        assert line.to_dict()["subject"] == "witness:pw-aaaa:4"

    def test_line_hash_is_stable_for_a_freshly_built_line(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path)
        expected = "sha256:" + __import__("hashlib").sha256(
            canon.canonical_json(line.to_dict())
        ).hexdigest()
        assert line.line_hash() == expected


class TestTolerantReaderSurvivesWrongFieldTypes:
    """A line can be valid JSON and still not be a v1 witness line.

    ``from_dict`` coerces (``int(d["seq"])``, ``KeyInfo.from_dict(d["key"])``,
    ``dict(d["signals"])``), so a wrong TYPE raises where a wrong SYNTAX only
    gets skipped. The ledger file is reachable by both corruption and
    tampering, so every reader over it has to degrade rather than crash.
    """

    def _write_junk_line(self, ledger_dir: Path, obj: dict[str, object]) -> None:
        partitions = ledger.list_partitions(ledger_dir)
        assert partitions, "write a real line first so a partition exists"
        path = ledger_dir / partitions[-1]
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj) + "\n")

    @pytest.mark.parametrize(
        "junk",
        [
            pytest.param({"v": {"nested": 1}, "seq": 2}, id="v-is-an-object"),
            pytest.param({"v": 1, "seq": "not-a-number"}, id="seq-is-not-numeric"),
            pytest.param({"v": 1, "seq": 2, "key": "not-an-object"}, id="key-is-a-string"),
            pytest.param({"v": 1, "seq": 2, "segments": "not-a-list"}, id="segments-is-a-string"),
            pytest.param({"v": 1, "seq": 2, "signals": "not-an-object"}, id="signals-is-a-string"),
        ],
    )
    def test_iter_lines_skips_it_instead_of_raising(
        self, tmp_path: Path, junk: dict[str, object]
    ) -> None:
        good = _append_turn(tmp_path)
        self._write_junk_line(tmp_path, junk)

        lines = list(ledger._iter_lines(tmp_path))

        assert [ln.seq for ln in lines] == [good.seq]

    def test_ledger_index_build_survives_it(self, tmp_path: Path) -> None:
        _append_turn(tmp_path)
        self._write_junk_line(tmp_path, {"v": 1, "seq": 2, "key": "not-an-object"})

        index = ledger._LedgerIndex.build(tmp_path)

        assert index.by_prompt_id("p0") is not None

    def test_the_skip_does_not_hide_the_line_from_verify_chain(self, tmp_path: Path) -> None:
        """Skipping is a reader convenience, never a way to launder a line.

        ``_verify_chain`` reads raw dicts, so the junk line is still hashed
        and still breaks the chain -- otherwise appending unparseable bytes
        would be a way to make a tampered ledger verify.
        """
        _append_turn(tmp_path)
        self._write_junk_line(tmp_path, {"v": 1, "seq": 2, "key": "not-an-object"})

        result = ledger._verify_chain(tmp_path)

        assert not result.ok
        assert result.first_break_seq == 2
        assert result.lines_checked == 2


class TestLedgerIndexSharedPromptId:
    """The harness does not keep ``prompt_id`` unique."""

    def _pair(self, d: Path) -> tuple[ledger.WitnessLine, ledger.WitnessLine]:
        first = _append_turn(
            d,
            session="s-demo",
            prompt_id="p-100",
            prompt_digest=canon.digest(canon.normalize("summarise the release notes")),
        )
        second = _append_turn(
            d,
            session="s-demo",
            prompt_id="p-100",
            prompt_digest=canon.digest(canon.normalize("also list the open questions")),
        )
        return first, second

    def test_resolve_picks_by_digest(self, tmp_path: Path) -> None:
        first, second = self._pair(tmp_path)
        idx = ledger._LedgerIndex.build(tmp_path)
        assert idx.resolve("p-100", "s-demo", first.prompt_digest or "") == first
        assert idx.resolve("p-100", "s-demo", second.prompt_digest or "") == second

    def test_resolve_with_no_digest_match_returns_last(self, tmp_path: Path) -> None:
        _, second = self._pair(tmp_path)
        idx = ledger._LedgerIndex.build(tmp_path)
        assert idx.resolve("p-100", "s-demo", "sha256:none") == second

    def test_resolve_single_line_returned_even_on_digest_difference(self, tmp_path: Path) -> None:
        only = _append_turn(tmp_path, session="s-demo", prompt_id="p-1")
        idx = ledger._LedgerIndex.build(tmp_path)
        assert idx.resolve("p-1", "s-demo", "sha256:edited") == only

    def test_resolve_falls_back_to_session_digest(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path, session="s-demo", prompt_id=None)
        idx = ledger._LedgerIndex.build(tmp_path)
        assert idx.resolve("unknown", "s-demo", line.prompt_digest or "") == line
        assert idx.resolve(None, "s-demo", line.prompt_digest or "") == line
        assert idx.resolve(None, "s-other", line.prompt_digest or "") is None

    def test_by_prompt_id_still_returns_last(self, tmp_path: Path) -> None:
        _, second = self._pair(tmp_path)
        assert ledger._LedgerIndex.build(tmp_path).by_prompt_id("p-100") == second

    def test_human_lines_returns_shared_id_pair_and_id_less_line(self, tmp_path: Path) -> None:
        first, second = self._pair(tmp_path)
        bare = _append_turn(tmp_path, session="s-demo", prompt_id=None)
        got = ledger._LedgerIndex.build(tmp_path).human_lines()
        assert [ln.seq for ln in got] == [first.seq, second.seq, bare.seq]


# ---------------------------------------------------------------------------
# Record format v2 (docs/format.md)
# ---------------------------------------------------------------------------

_HEX32 = re.compile(r"[0-9a-f]{32}")


def _v1_line(seq: int, prev: str, ledger_id: str = "pw-0123456789abcdef", **over: object) -> dict:
    line: dict[str, object] = {
        "v": 1,
        "ledger_id": ledger_id,
        "seq": seq,
        "kind": "gap",
        "ts": "2026-10-01T00:00:00.000Z",
        "harness": "claude-code",
        "harness_version": "2.0.0",
        "hook_version": "old",
        "prev": prev,
        "key": {"id": None, "alg": None, "strength": "none", "presence": False},
        "reason": "legacy",
        **over,
    }
    return line


def _write_v1_ledger(d: Path, n: int = 2) -> list[dict]:
    d.mkdir(parents=True, exist_ok=True)
    lines: list[dict] = []
    prev = ledger._genesis_prev_v1("pw-0123456789abcdef")
    for seq in range(1, n + 1):
        line = _v1_line(seq, prev)
        lines.append(line)
        prev = "sha256:" + hashlib.sha256(canon.canonical_json(line)).hexdigest()
    (d / "2026-10.jsonl").write_bytes(b"".join(canon.canonical_json(x) + b"\n" for x in lines))
    return lines


class TestV2LineFormat:
    def test_written_line_is_v2_with_host_and_no_harness_fields(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path, host_version="9.9")
        raw = line.to_dict()
        assert raw["v"] == 2 == ledger.SCHEMA_VERSION
        assert raw["host"] == {"app": "claude-code", "version": "9.9"}
        assert "harness" not in raw and "harness_version" not in raw
        assert line.host == ledger.Host(app="claude-code", version="9.9")
        assert not line.legacy and line.status == "v2"

    def test_v2_line_round_trips_and_reencodes_byte_for_byte(self, tmp_path: Path) -> None:
        _append_turn(tmp_path, signals={"a": [1, {"é": True}], "b": None})
        _append_turn(tmp_path, turn=1, prompt_id="p1")
        path = tmp_path / ledger.list_partitions(tmp_path)[0]
        for physical in path.read_bytes().split(b"\n")[:-1]:
            assert canon.is_canonical(physical)
            obj = canon.loads_canonical(physical)
            assert canon.canonical_json(obj) == physical
            via_model = ledger.WitnessLine.from_dict(obj).to_dict()
            assert canon.canonical_json(via_model) == physical

    def test_writers_refuse_non_conforming_values_and_write_nothing(self, tmp_path: Path) -> None:
        for bad in ({"f": 1.5}, {"n": float("nan")}, {"big": 2**53}):
            with pytest.raises(ValueError):
                _append_turn(tmp_path, signals=bad)
        assert ledger.list_partitions(tmp_path) == []
        assert ledger._verify_chain(tmp_path).lines_checked == 0

    def test_genesis_prev_formula(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path)
        want = hashlib.sha256(
            b"athenaeum-witness/v2/genesis\x00" + line.ledger_id.encode("ascii")
        ).hexdigest()
        assert line.prev == "sha256:" + want == canon.genesis_prev(line.ledger_id)

    def test_v2_line_signature_covers_the_line_domain_input(self, tmp_path: Path) -> None:
        provider = _FakeKeyProvider()
        line = _append_turn(tmp_path, key_provider=provider)
        body = {k: v for k, v in line.to_dict().items() if k != "sig"}
        assert provider.signed_payloads == [canon.signing_input("line", body)]
        assert ledger.signed_payload(line.to_dict()) == provider.signed_payloads[0]

    def test_reserved_key_cert_and_presence_round_trip(self) -> None:
        raw = {
            "v": 2,
            "ledger_id": "a" * 32,
            "seq": 1,
            "kind": "gap",
            "ts": "2026-11-01T00:00:00.000Z",
            "host": {"app": "h", "version": "1"},
            "hook_version": "t",
            "prev": "sha256:" + "0" * 64,
            "key": {
                "id": "k",
                "alg": "ed25519",
                "strength": "software-file",
                "presence": False,
                "cert": {"storage": {"tier": "software-file", "proof": "declared"}},
            },
            "presence": {"x": 1},
            "reason": "r",
        }
        line = ledger.WitnessLine.from_dict(raw)
        assert line.key.cert == raw["key"]["cert"]  # type: ignore[index]
        assert line.presence == {"x": 1}
        assert line.to_dict() == raw

    def test_state_file_name_comes_from_the_session_hash(self) -> None:
        # The helper the hook uses is canon.session_file_stem (see the
        # harness tests); here just pin the contract.
        assert canon.session_file_stem("s1") == hashlib.sha256(b"s1").hexdigest()[:32]


class TestLedgerId:
    def test_random_128_bit_hex_stored_beside_the_ledger(self, tmp_path: Path) -> None:
        line = _append_turn(tmp_path)
        assert _HEX32.fullmatch(line.ledger_id)
        assert (tmp_path / ledger.LEDGER_ID_FILENAME).read_text().strip() == line.ledger_id
        assert ledger.read_ledger_id(tmp_path) == line.ledger_id

    def test_no_id_before_the_first_write(self, tmp_path: Path) -> None:
        assert ledger.read_ledger_id(tmp_path) is None

    def test_same_path_in_two_homes_gets_different_ids(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ids = []
        for name in ("home-a", "home-b"):
            home = tmp_path / name
            home.mkdir()
            monkeypatch.setenv("HOME", str(home))
            monkeypatch.setenv("USERPROFILE", str(home))  # Path.home() on Windows
            monkeypatch.delenv("XDG_STATE_HOME", raising=False)
            monkeypatch.delenv("ATHENAEUM_WITNESS_DIR", raising=False)
            d = ledger._resolve_ledger_dir("claude-code")
            assert d == home / ".local" / "state" / "athenaeum-witness" / "claude-code"
            ids.append(_append_turn(d).ledger_id)
        assert ids[0] != ids[1]

    def test_the_id_file_is_not_a_partition(self, tmp_path: Path) -> None:
        _append_turn(tmp_path)
        assert ledger.list_partitions(tmp_path) == [
            p for p in ledger.list_partitions(tmp_path) if p.endswith(".jsonl")
        ]
        assert ledger.LEDGER_ID_FILENAME not in ledger.list_partitions(tmp_path)

    def test_racing_creators_agree_on_one_id(self, tmp_path: Path) -> None:
        results: list[str] = []
        barrier = threading.Barrier(8)

        def worker() -> None:
            barrier.wait()
            results.append(ledger._get_or_create_ledger_id(tmp_path))

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(results) == 8 and len(set(results)) == 1
        assert ledger.read_ledger_id(tmp_path) == results[0]

    def test_a_corrupt_id_file_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / ledger.LEDGER_ID_FILENAME).write_text("not-hex")
        with pytest.raises(ValueError):
            _append_turn(tmp_path)


class TestLegacyV1Lines:
    def test_v1_line_is_read_and_reported_as_unsigned_legacy(self, tmp_path: Path) -> None:
        _write_v1_ledger(tmp_path)
        lines = list(ledger._iter_lines(tmp_path))
        assert len(lines) == 2
        for line in lines:
            assert line.legacy is True
            assert line.status == ledger.LEGACY_STATUS == "unsigned-legacy"
            assert line.host == ledger.Host(app="claude-code", version="2.0.0")

    def test_legacy_line_to_dict_is_lossless(self, tmp_path: Path) -> None:
        raw = _write_v1_ledger(tmp_path)
        lines = list(ledger._iter_lines(tmp_path))
        assert [canon.canonical_json(x.to_dict()) for x in lines] == [
            canon.canonical_json(x) for x in raw
        ]

    def test_legacy_signatures_are_never_counted_or_evaluated(self, tmp_path: Path) -> None:
        raw = _write_v1_ledger(tmp_path, 1)
        signed = {**raw[0], "sig": "AAAA", "key": {"id": "k", "alg": "ed25519", "strength": "x"}}
        (tmp_path / "2026-10.jsonl").write_bytes(canon.canonical_json(signed) + b"\n")
        v = ledger._verify_chain(tmp_path, public_keys={"k": b"\x00" * 32})
        assert (v.ok, v.legacy_lines, v.signed_lines, v.unsigned_lines) == (True, 1, 0, 0)
        assert v.invalid_signature_seqs == ()

    def test_v1_chain_is_verified_and_tamper_is_detected(self, tmp_path: Path) -> None:
        _write_v1_ledger(tmp_path, 3)
        v = ledger._verify_chain(tmp_path)
        assert (v.ok, v.lines_checked, v.legacy_lines) == (True, 3, 3)
        path = tmp_path / "2026-10.jsonl"
        path.write_bytes(path.read_bytes().replace(b'"legacy"', b'"edited"', 1))
        assert not ledger._verify_chain(tmp_path).ok

    def test_first_v2_line_starts_a_new_chain_without_a_break(self, tmp_path: Path) -> None:
        _write_v1_ledger(tmp_path, 2)
        new = _append_turn(tmp_path, ts="2026-11-02T00:00:00.000Z")
        assert new.seq == 1
        assert new.prev == canon.genesis_prev(new.ledger_id)
        second = _append_turn(tmp_path, ts="2026-11-02T00:00:01.000Z", turn=1)
        assert second.seq == 2 and second.prev == new.line_hash()
        v = ledger._verify_chain(tmp_path)
        assert (v.ok, v.lines_checked, v.legacy_lines, v.unsigned_lines) == (True, 4, 2, 2)
        statuses = [x.status for x in ledger._iter_lines(tmp_path)]
        assert statuses == ["unsigned-legacy"] * 2 + ["v2"] * 2

    def test_v2_line_in_the_same_partition_as_v1_lines(self, tmp_path: Path) -> None:
        _write_v1_ledger(tmp_path, 2)
        _append_turn(tmp_path, ts="2026-10-15T00:00:00.000Z")
        assert len(ledger.list_partitions(tmp_path)) == 1
        v = ledger._verify_chain(tmp_path)
        assert (v.ok, v.legacy_lines) == (True, 2)

    def test_a_v1_line_after_a_v2_line_is_a_break(self, tmp_path: Path) -> None:
        _write_v1_ledger(tmp_path, 1)
        _append_turn(tmp_path, ts="2026-11-02T00:00:00.000Z")
        part = tmp_path / "2026-11.jsonl"
        stray = _v1_line(9, "sha256:" + "0" * 64)
        part.write_bytes(part.read_bytes() + canon.canonical_json(stray) + b"\n")
        v = ledger._verify_chain(tmp_path)
        assert not v.ok and v.first_break_seq == 9

    def test_a_v2_line_that_skips_the_v2_genesis_is_a_break(self, tmp_path: Path) -> None:
        raw = _write_v1_ledger(tmp_path, 1)
        v1_hash = "sha256:" + hashlib.sha256(canon.canonical_json(raw[0])).hexdigest()
        bad = {**_v1_line(2, v1_hash), "v": 2, "host": {"app": "a", "version": "1"}}
        del bad["harness"], bad["harness_version"]
        part = tmp_path / "2026-10.jsonl"
        part.write_bytes(part.read_bytes() + canon.canonical_json(bad) + b"\n")
        assert not ledger._verify_chain(tmp_path).ok

    def test_torn_tail_on_a_v1_partition_gets_a_v2_gap_at_the_v2_genesis(
        self, tmp_path: Path
    ) -> None:
        _write_v1_ledger(tmp_path, 1)
        part = tmp_path / "2026-10.jsonl"
        part.write_bytes(part.read_bytes() + b'{"v":1,"seq":2,"ki')
        new = _append_turn(tmp_path, ts="2026-10-20T00:00:00.000Z")
        assert new.seq == 2  # the gap line took seq 1
        v = ledger._verify_chain(tmp_path)
        assert v.ok and v.legacy_lines == 1

    def test_v1_line_without_v_and_malformed_v(self) -> None:
        base = _v1_line(1, "sha256:" + "0" * 64)
        del base["v"]
        assert ledger.WitnessLine.from_dict(base).legacy
        with pytest.raises(ValueError):
            ledger.WitnessLine.from_dict({**base, "v": "2"})


class TestReadBackRobustness:
    """Read-back data is untrusted: a value the v2 encoder refuses must not
    crash a reader, and the ledger id file must never block appends."""

    def _rewrite_last_line(self, d: Path, mutate: object) -> None:
        (part,) = ledger.list_partitions(d)
        path = d / part
        lines = path.read_bytes().splitlines()
        obj = json.loads(lines[-1])
        mutate(obj)  # type: ignore[operator]
        lines[-1] = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
        _write_partition_lines(path, lines)

    def test_a_float_in_a_v2_line_is_a_break_not_a_crash(self, tmp_path: Path) -> None:
        _append_turn(tmp_path)
        _append_turn(tmp_path)
        self._rewrite_last_line(tmp_path, lambda o: o.__setitem__("seq", 2.0))
        result = ledger._verify_chain(tmp_path)
        assert result.first_break_seq is not None
        assert not result.ok

    def test_appending_after_a_non_canonical_tail_does_not_crash(self, tmp_path: Path) -> None:
        _append_turn(tmp_path)
        self._rewrite_last_line(tmp_path, lambda o: o.__setitem__("extra_num", 1.5))
        line = _append_turn(tmp_path)
        assert line.seq == 2
        assert not ledger._verify_chain(tmp_path).ok

    def test_an_empty_id_file_left_by_an_interrupted_writer_is_replaced(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ledger.LEDGER_ID_FILENAME).write_bytes(b"")
        line = _append_turn(tmp_path)
        assert _HEX32.fullmatch(line.ledger_id)
        assert ledger.read_ledger_id(tmp_path) == line.ledger_id
        assert not list(tmp_path.glob(".*.tmp"))


class TestBinaryWrites:
    """Windows opens an ``os.open`` descriptor in text mode unless ``O_BINARY``
    is given, and text mode writes every ``\\n`` as ``\\r\\n``. A ledger line
    carrying that ``\\r`` is no longer canonical and fails verification. These
    only bite on the Windows CI leg."""

    def test_partition_lines_end_in_a_bare_newline(self, tmp_path: Path) -> None:
        _append_turn(tmp_path)
        _append_turn(tmp_path)
        (part,) = ledger.list_partitions(tmp_path)
        data = (tmp_path / part).read_bytes()
        assert b"\r" not in data
        assert data.count(b"\n") == 2

    def test_the_ledger_id_file_has_no_carriage_return(self, tmp_path: Path) -> None:
        _append_turn(tmp_path)
        assert b"\r" not in (tmp_path / ledger.LEDGER_ID_FILENAME).read_bytes()


def test_the_v1_genesis_keeps_its_released_name() -> None:
    """v1 ledgers written before the rename are chained to this value; see
    docs/format.md, "Names on the wire"."""
    lid = "pw-0123456789abcdef"
    want = "sha256:" + hashlib.sha256(b"promptwitness-genesis\x00" + lid.encode()).hexdigest()
    assert ledger._genesis_prev_v1(lid) == want
