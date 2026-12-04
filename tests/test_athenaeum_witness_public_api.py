# SPDX-License-Identifier: Apache-2.0
"""The public API: ``athenaeum_witness.__all__``, the :class:`Ledger` facade and
the anchoring helpers."""

from __future__ import annotations

import base64
import importlib
import json
import subprocess
import sys
import warnings
from pathlib import Path
from typing import Any

import pytest

import athenaeum_witness
from athenaeum_witness import api, ledger
from athenaeum_witness.harness import claude_code
from tests.test_athenaeum_witness_anchor import _install_fake_opentimestamps

PUBLIC_NAMES = {
    "__version__",
    "normalize",
    "digest",
    "open_ledger",
    "Ledger",
    "WitnessLine",
    "ChainReport",
    "verify_line",
    "LineVerdict",
    "TrustedKey",
    "VerifierPolicy",
    "make_enrolment",
    "verify_enrolment",
    "Enrolment",
    "device_identity",
    "sign_statement",
    "verify_statement",
    "Attestation",
    "timestamp_digest",
    "verify_attestation",
    "record_turn",
    "close_session",
    "PROMPT_KINDS",
    "slash_args_segment",
}

#: Module names that resolved, with a warning, before the public API existed.
#: They are gone: accessing one must raise, not warn.
REMOVED_NAMES = [
    ("athenaeum_witness.ledger", "LedgerIndex"),
    ("athenaeum_witness.ledger", "iter_lines"),
    ("athenaeum_witness.ledger", "verify_chain"),
    ("athenaeum_witness.ledger", "resolve_ledger_dir"),
    ("athenaeum_witness.anchor", "Anchorer"),
    ("athenaeum_witness.anchor", "LocalClockAnchorer"),
    ("athenaeum_witness.anchor", "OpenTimestampsAnchorer"),
    ("athenaeum_witness.anchor_schedule", "claim_periodic_anchor_slot"),
    ("athenaeum_witness.harness.claude_code", "record_turn"),
    ("athenaeum_witness.harness.claude_code", "session_close"),
    ("athenaeum_witness.harness.claude_code", "classify_prompt_kind"),
    ("athenaeum_witness.harness.claude_code", "WRAPPERS"),
]

_CAL = "https://a.pool.opentimestamps.org"


def _stub_calendar(monkeypatch: pytest.MonkeyPatch) -> Any:
    """An offline OpenTimestamps stub whose one calendar answers ``pending``."""
    ns = _install_fake_opentimestamps(monkeypatch)
    ns.submit_responses[_CAL] = lambda d: ns.Timestamp(
        d, attestations={ns.PendingAttestation(f"{_CAL}/cal")}
    )
    return ns


def _turn(ledger_dir: Path, **overrides: Any) -> ledger.WitnessLine:
    fields: dict[str, Any] = {
        "kind": "turn",
        "host_app": "claude-code",
        "host_version": "1",
        "hook_version": "athenaeum-witness test",
        "session": "s1",
        "turn": 1,
        "prompt_id": "p1",
        "prompt_kind": "human",
        "prompt_digest": api.digest(api.normalize("hello")),
        "raw_digest": api.digest("hello"),
        "channel": "interactive",
    }
    fields.update(overrides)
    return ledger.append_line(ledger_dir, **fields)


def _device_key() -> api.TrustedKey:
    ident = api.device_identity()
    return api.TrustedKey(
        key_id=ident["key_id"],
        alg=ident["alg"],
        public_key=base64.b64decode(ident["public_key"]),
        storage=ident["storage"],
    )


class TestAll:
    def test_all_is_pinned_by_membership(self) -> None:
        assert set(athenaeum_witness.__all__) == PUBLIC_NAMES
        assert len(athenaeum_witness.__all__) == len(PUBLIC_NAMES)  # no duplicates
        assert set(api.__all__) == PUBLIC_NAMES

    @pytest.mark.parametrize("name", sorted(PUBLIC_NAMES))
    def test_every_name_imports_from_the_root_without_a_warning(self, name: str) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            value = getattr(athenaeum_witness, name)
        assert value is getattr(api, name)

    def test_star_import_gives_exactly_all(self) -> None:
        ns: dict[str, Any] = {}
        exec("from athenaeum_witness import *", ns)
        assert set(ns) - {"__builtins__"} == PUBLIC_NAMES

    def test_unknown_root_name_raises_attribute_error(self) -> None:
        with pytest.raises(AttributeError):
            athenaeum_witness.not_a_name

    def test_bare_import_loads_no_submodule(self) -> None:
        code = (
            "import sys, json, athenaeum_witness\n"
            "print(json.dumps(sorted(m for m in sys.modules"
            " if m.startswith('athenaeum_witness.'))))"
        )
        out = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        ).stdout
        assert json.loads(out) == []

    def test_prompt_kinds_cover_every_classification(self) -> None:
        assert api.PROMPT_KINDS["launch-argument"] is False
        assert api.PROMPT_KINDS["subagent"] is False
        cases = [
            ("plain text", {}),
            ("/review now", {}),
            ("<command-name>/x</command-name>", {}),
            ("<task-notification>x", {}),
            ("<local-command-stdout>x", {}),
            ("<system-reminder>x", {}),
            ("<weird>x", {}),
            ("x", {"is_launch_argument": True}),
            ("x", {"agent_id": "a1"}),
        ]
        seen = set()
        for prompt, kw in cases:
            args = {"agent_id": None, "transcript_path": None, "is_launch_argument": False}
            args.update(kw)
            kind, human = claude_code._classify_prompt_kind(prompt, **args)
            assert api.PROMPT_KINDS[kind] is human
            seen.add(kind)
        assert seen == set(api.PROMPT_KINDS)

    def test_prompt_kinds_is_read_only(self) -> None:
        with pytest.raises(TypeError):
            api.PROMPT_KINDS["system"] = True  # type: ignore[index]


class TestRemovedNames:
    @pytest.mark.parametrize(("module", "name"), REMOVED_NAMES)
    def test_removed_name_raises_without_a_warning(self, module: str, name: str) -> None:
        mod = importlib.import_module(module)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            with pytest.raises(AttributeError):
                getattr(mod, name)

    def test_there_is_no_compat_module(self) -> None:
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module("athenaeum_witness._compat")


class TestLedgerFacade:
    def test_open_ledger_defaults_to_the_harness_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "led"))
        led = api.open_ledger()
        assert led.path == tmp_path / "led"
        assert not led.path.exists()  # opening creates nothing
        assert api.open_ledger(tmp_path).path == tmp_path

    def test_lines_and_find(self, tmp_path: Path) -> None:
        first = _turn(tmp_path)
        second = _turn(
            tmp_path,
            session="s2",
            turn=1,
            prompt_id="p2",
            prompt_digest=api.digest(api.normalize("other")),
            raw_digest=api.digest("other"),
        )
        led = api.open_ledger(tmp_path)
        assert [line.seq for line in led.lines()] == [first.seq, second.seq]
        assert [line.seq for line in led.find(prompt_id="p1")] == [first.seq]
        assert [line.seq for line in led.find(session="s2")] == [second.seq]
        assert [line.seq for line in led.find(digest=api.digest("hello"))] == [first.seq]
        assert [
            line.seq for line in led.find(digest=api.digest(api.normalize("other")))
        ] == [second.seq]
        assert led.find(prompt_id="p1", session="s2") == []
        with pytest.raises(TypeError):
            led.find()

    def test_is_witnessable_human(self, tmp_path: Path) -> None:
        human = _turn(tmp_path)
        bot = _turn(tmp_path, prompt_kind="subagent", turn=2, prompt_id="p3")
        headless = _turn(tmp_path, channel="headless", turn=3, prompt_id="p4")
        assert api.Ledger.is_witnessable_human(human)
        assert not api.Ledger.is_witnessable_human(bot)
        assert not api.Ledger.is_witnessable_human(headless)

    def test_verify_chain_only_without_keys(self, tmp_path: Path) -> None:
        _turn(tmp_path)
        report = api.open_ledger(tmp_path).verify()
        assert isinstance(report, api.ChainReport)
        assert report.ok and report.lines_checked == 1 and report.first_break_seq is None
        assert report.verdicts == {}

    def test_verify_with_keys_checks_every_signed_line(self, tmp_path: Path) -> None:
        led = api.open_ledger(tmp_path)
        led.anchor_head(["local-clock"], subject="s")
        report = led.verify([_device_key()])
        assert report.ok, report.verdicts
        kinds = {line.seq: line.kind for line in led.lines()}
        assert sorted(kinds.values()) == ["anchor", "session-cert"]
        assert all(report.verdicts[seq].ok for seq in kinds)
        assert report.unsigned_seqs == () and report.failed_seqs == ()

    def test_verify_reports_a_forged_signature(self, tmp_path: Path) -> None:
        led = api.open_ledger(tmp_path)
        led.anchor_head(["local-clock"], subject="s")
        (partition,) = ledger.list_partitions(tmp_path)
        path = tmp_path / partition
        ledger.clear_append_only_protection(path)
        lines = path.read_bytes().split(b"\n")
        anchor_line = json.loads(lines[1])
        sig = bytearray(base64.b64decode(anchor_line["sig"]))
        sig[0] ^= 1
        anchor_line["sig"] = base64.b64encode(bytes(sig)).decode("ascii")
        from athenaeum_witness import canon

        lines[1] = canon.canonical_json(anchor_line)
        path.write_bytes(b"\n".join(lines))
        report = led.verify({_device_key().key_id: _device_key()})
        assert not report.ok
        assert report.failed_seqs == (anchor_line["seq"],)
        assert "bad-line-signature" in report.verdicts[anchor_line["seq"]].reasons

    def test_verify_reports_unsigned_lines_without_failing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_KEY_PROVIDER", "none")
        led = api.open_ledger(tmp_path)
        (att,) = led.anchor_head(["local-clock"], subject="s")
        report = led.verify([_device_key()])
        assert report.ok
        assert report.unsigned_seqs == (att.ledger_seq,)

    def test_spawn_anchor_if_due(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        spawned: list[list[str]] = []
        monkeypatch.setattr(api, "_spawn_detached", spawned.append)
        led = api.open_ledger(tmp_path)
        assert led.spawn_anchor_if_due(0) is False
        assert led.spawn_anchor_if_due(60) is True
        assert led.spawn_anchor_if_due(60) is False  # claimed for this interval
        assert spawned == [
            [
                sys.executable,
                "-m",
                "athenaeum_witness.cli",
                "anchor",
                "--harness",
                "claude-code",
                "--dir",
                str(tmp_path),
            ]
        ]


class TestAnchoring:
    def test_anchor_head_on_an_empty_ledger_writes_nothing(self, tmp_path: Path) -> None:
        assert api.open_ledger(tmp_path).anchor_head() == []
        assert list(api.open_ledger(tmp_path).lines()) == []

    def test_unknown_method_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            api.open_ledger(tmp_path).anchor_head(["sundial"], subject="s")
        with pytest.raises(ValueError):
            api.timestamp_digest(api.digest("x"), [])

    def test_attestation_proof_is_the_ots_bytes_written_by_anchor_head(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _stub_calendar(monkeypatch)
        head = _turn(tmp_path)
        led = api.open_ledger(tmp_path)
        local, ots = led.anchor_head(calendars=(_CAL,))

        subject = f"witness:{head.ledger_id}:{head.seq}"
        assert local.source == "local-clock" and local.proof is None
        assert ots.source == "opentimestamps" and ots.status == "pending"
        assert ots.subject == subject and ots.digest == head.line_hash()
        on_disk = (tmp_path / "anchors" / f"{subject.replace(':', '_')}.ots").read_bytes()
        assert ots.proof == on_disk and ots.proof

        by_seq = {line.seq: line for line in led.lines()}
        anchor_line = by_seq[ots.ledger_seq]
        assert anchor_line.kind == "anchor"
        assert anchor_line.extra["attestation"]["source"] == "opentimestamps"
        assert anchor_line.session == api.ANCHOR_SESSION and anchor_line.sig

        # The line verifies alone against the enrolled device key.
        raw = next(
            r for r in api._raw_lines(tmp_path) if json.loads(r)["seq"] == ots.ledger_seq
        )
        verdict = api.verify_line(raw, None, [_device_key()])
        assert verdict.ok, verdict.reasons

        # attestations() reads the same thing back from the ledger.
        recorded = led.attestations()
        assert [a.ledger_seq for a in recorded] == [local.ledger_seq, ots.ledger_seq]
        assert recorded[1].proof == on_disk
        assert recorded[1] == ots

    def test_attestations_refuse_a_proof_path_outside_anchors(self, tmp_path: Path) -> None:
        (tmp_path / "secret").write_bytes(b"not a proof")
        ledger.append_line(
            tmp_path,
            kind="anchor",
            host_app="claude-code",
            host_version="",
            hook_version="t",
            extra={
                "subject": "s",
                "digest": api.digest("s"),
                "op": "anchor",
                "attestation": {
                    "source": "opentimestamps",
                    "status": "pending",
                    "claimed_time": "2026-01-01T00:00:00.000Z",
                    "proof_path": "anchors/../secret",
                    "detail": {},
                },
            },
        )
        (att,) = api.open_ledger(tmp_path).attestations()
        assert att.proof is None

    @pytest.mark.parametrize("bad", [7, ["anchors/x.ots"], "anchors/x\x00.ots", ""])
    def test_attestations_tolerate_a_malformed_proof_path(self, tmp_path: Path, bad: Any) -> None:
        ledger.append_line(
            tmp_path,
            kind="anchor",
            host_app="claude-code",
            host_version="",
            hook_version="t",
            extra={
                "subject": "s",
                "digest": api.digest("s"),
                "op": "anchor",
                "attestation": {
                    "source": "opentimestamps",
                    "status": "pending",
                    "claimed_time": "2026-01-01T00:00:00.000Z",
                    "proof_path": bad,
                    "detail": {},
                },
            },
        )
        (att,) = api.open_ledger(tmp_path).attestations()
        assert att.proof is None

    def test_timestamp_digest_writes_no_ledger(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _stub_calendar(monkeypatch)
        monkeypatch.chdir(tmp_path)
        target = api.digest("anything")
        local, ots = api.timestamp_digest(target, calendars=(_CAL,), subject="mine")
        assert local.status == "complete" and local.ledger_seq is None
        assert ots.status == "pending" and ots.ledger_seq is None
        assert ots.proof and ots.subject == "mine" and ots.digest == target
        assert list(tmp_path.iterdir()) == []

    def test_verify_attestation(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _stub_calendar(monkeypatch)
        target = api.digest("anything")
        local, ots = api.timestamp_digest(target, calendars=(_CAL,))
        assert api.verify_attestation(local).status == "complete"
        assert api.verify_attestation(ots).status == "pending"
        unknown = api.Attestation(
            source="sundial", status="complete", claimed_time="", subject="s", digest=target
        )
        assert api.verify_attestation(unknown).status == "failed"
        no_proof = api.Attestation(
            source="opentimestamps", status="complete", claimed_time="", subject="s",
            digest=target,
        )
        assert api.verify_attestation(no_proof).detail["reason"] == "no-proof"

    def test_upgrade_targets_the_pending_subject(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _stub_calendar(monkeypatch)
        _turn(tmp_path)
        led = api.open_ledger(tmp_path)
        _local, first = led.anchor_head(calendars=(_CAL,))
        (upgraded,) = led.anchor_head(["opentimestamps"], upgrade=True, calendars=(_CAL,))
        assert upgraded.op == "upgrade" and upgraded.subject == first.subject
        assert upgraded.status == "pending"  # the stub calendar never confirms


class TestHookEntryPoints:
    def test_record_turn_and_close_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path))
        monkeypatch.setenv("ATHENAEUM_WITNESS_KEY_PROVIDER", "none")
        env = {"CLAUDE_CODE_SESSION_ID": "sess-1"}
        line = api.record_turn(json.dumps({"prompt": "hi there", "session_id": "sess-1"}), env)
        assert line is not None and line.kind == "turn" and line.session == "sess-1"
        closed = api.close_session(env)
        assert closed is not None and closed.kind == "session-close" and closed.turns == 1
        assert api.close_session({}) is None
        assert [found.seq for found in api.open_ledger().find(session="sess-1")] == [line.seq]
