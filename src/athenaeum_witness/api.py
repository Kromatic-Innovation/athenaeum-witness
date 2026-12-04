# SPDX-License-Identifier: Apache-2.0
"""The public API: everything an integrator needs, in one place.

Every name in :data:`athenaeum_witness.__all__` is defined or re-exported here and
re-exported, lazily, from the package root, so integrators write
``from athenaeum_witness import open_ledger`` and never open a submodule or call a
private helper.

**Ledger.** :func:`open_ledger` returns a :class:`Ledger` over one ledger
directory: :meth:`Ledger.lines`, :meth:`Ledger.find`, :meth:`Ledger.verify`
(hash chain plus, given enrolled keys, :func:`verify_line` on every line),
:meth:`Ledger.anchor_head` (anchors the chain head and writes the signed
``anchor`` lines), :meth:`Ledger.spawn_anchor_if_due` (the periodic detached
anchor), :meth:`Ledger.attestations` (every recorded attestation, with its
proof bytes) and :meth:`Ledger.is_witnessable_human`.

**Anchoring without a ledger.** :func:`timestamp_digest` timestamps any
``sha256:`` digest and returns :class:`Attestation` objects carrying the proof
bytes; :func:`verify_attestation` checks one.

**Signed anchor lines.** :meth:`Ledger.anchor_head` signs each ``anchor`` line
the same way the hook signs a turn: a session key certified by the device key
(:func:`athenaeum_witness.signing.prepare_hook_signing`), under the fixed session
name :data:`ANCHOR_SESSION`, which the line carries as ``session`` so
:func:`verify_line` can check the certificate binding.
``ATHENAEUM_WITNESS_KEY_PROVIDER=none`` writes the lines unsigned, as it does for
the hook; a signing failure writes the line unsigned with ``key.error``.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypedDict

from athenaeum_witness import __version__, canon, statements
from athenaeum_witness import anchor as _anchor
from athenaeum_witness import anchor_schedule as _schedule
from athenaeum_witness import ledger as _ledger
from athenaeum_witness import verify as _verify
from athenaeum_witness.harness import claude_code as _cc

__all__ = [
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
]

# ---------------------------------------------------------------------------
# Re-exports
# ---------------------------------------------------------------------------

normalize = canon.normalize
digest = canon.digest
WitnessLine = _ledger.WitnessLine
verify_line = _verify.verify_line
LineVerdict = _verify.LineVerdict
TrustedKey = _verify.TrustedKey
VerifierPolicy = _verify.VerifierPolicy
make_enrolment = statements.make_enrolment
verify_enrolment = statements.verify_enrolment
device_identity = statements.device_identity
sign_statement = statements.sign_statement
verify_statement = statements.verify_statement
PROMPT_KINDS = _cc.PROMPT_KINDS
slash_args_segment = _cc.slash_args_segment


class Enrolment(TypedDict):
    """The shape :func:`make_enrolment` returns and :func:`verify_enrolment`
    checks: ``device`` is ``{key_id, alg, public_key, storage}`` (``public_key``
    base64 of the raw key), ``created`` an ISO-8601 UTC time, ``sig`` the base64
    device-key signature under the ``enrolment`` domain."""

    v: int
    kind: str
    device: dict[str, Any]
    label: str
    created: str
    sig: str


#: The signing session every anchor line :meth:`Ledger.anchor_head` writes is
#: bound to. Fixed, so the session certificate is cached and reused across
#: anchor runs instead of issued afresh each time.
ANCHOR_SESSION = "athenaeum-witness-anchor"

#: The anchoring methods :meth:`Ledger.anchor_head` and
#: :func:`timestamp_digest` accept, in the order they run.
ANCHOR_METHODS: tuple[str, ...] = ("local-clock", "opentimestamps")

_LOCAL = "local-clock"
_OTS = "opentimestamps"


# ---------------------------------------------------------------------------
# Hook entry points
# ---------------------------------------------------------------------------


def record_turn(raw: str, env: Mapping[str, str] | None = None) -> WitnessLine | None:
    """Record one Claude Code ``UserPromptSubmit`` hook payload (*raw*, the
    hook's stdin) as a signed ``turn`` line. *env* defaults to ``os.environ``.
    ``None`` when the ledger lock was not taken in time. Raises on any other
    failure: wrap the call if the hook must never fail."""
    return _cc._record_turn(raw, os.environ if env is None else env)


def close_session(env: Mapping[str, str] | None = None) -> WitnessLine | None:
    """Append the ``session-close`` line for the session named by
    ``CLAUDE_CODE_SESSION_ID`` in *env* (default ``os.environ``). ``None`` when
    there is no such variable or the ledger lock was not taken in time."""
    return _cc._session_close(os.environ if env is None else env)


# ---------------------------------------------------------------------------
# Attestation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Attestation:
    """One anchoring result.

    ``source`` is the method (``"local-clock"`` or ``"opentimestamps"``),
    ``status`` ``"complete"``, ``"pending"`` or ``"failed"``. ``subject`` and
    ``digest`` say what was anchored; ``op`` is ``"anchor"`` or ``"upgrade"``.
    ``ledger_seq`` is the ``seq`` of the ``anchor`` line that records it, or
    ``None`` for an attestation made by :func:`timestamp_digest`. ``proof`` is
    the OpenTimestamps proof (the ``.ots`` bytes), ``None`` for the local clock
    or when there is no proof. For a recorded attestation it is the proof file
    as it is now: an upgrade rewrites that file, so a ``pending`` line read
    after its upgrade returns the upgraded proof. ``detail`` is the method's
    own record (calendar, commitment, block height, error).
    """

    source: str
    status: str
    claimed_time: str
    subject: str
    digest: str
    op: str = "anchor"
    ledger_seq: int | None = None
    proof: bytes | None = None
    proof_path: str | None = None
    detail: Mapping[str, Any] = field(default_factory=dict)

    def _to_internal(self) -> _anchor.Attestation:
        return _anchor.Attestation(
            source=self.source,
            status=self.status,
            claimed_time=self.claimed_time,
            proof_path=self.proof_path,
            detail=dict(self.detail),
        )


def _from_internal(
    att: _anchor.Attestation,
    *,
    subject: str,
    digest: str,
    op: str,
    ledger_seq: int | None,
    proof: bytes | None,
) -> Attestation:
    return Attestation(
        source=att.source,
        status=att.status,
        claimed_time=att.claimed_time,
        subject=subject,
        digest=digest,
        op=op,
        ledger_seq=ledger_seq,
        proof=proof,
        proof_path=att.proof_path,
        detail=dict(att.detail),
    )


def _read_proof(root: Path, proof_path: str | None) -> bytes | None:
    """The bytes at ``root/proof_path``, or ``None`` when there is no path, the
    path is not a string, leaves ``root/anchors/`` (the ledger is untrusted
    input), or the file cannot be read. Never raises."""
    if not isinstance(proof_path, str) or not proof_path:
        return None
    try:
        anchors = (root / "anchors").resolve()
        target = (root / proof_path).resolve()
        if not target.is_relative_to(anchors):
            return None
        return target.read_bytes()
    except (OSError, ValueError):  # ValueError: an embedded NUL byte
        return None


def _check_methods(methods: Iterable[str]) -> tuple[str, ...]:
    chosen = tuple(methods)
    unknown = [m for m in chosen if m not in ANCHOR_METHODS]
    if unknown:
        raise ValueError(f"unknown anchoring method(s) {unknown}; must be from {ANCHOR_METHODS}")
    if not chosen:
        raise ValueError("at least one anchoring method is required")
    return chosen


def timestamp_digest(
    digest: str,
    methods: Iterable[str] = ANCHOR_METHODS,
    *,
    subject: str | None = None,
    calendars: Sequence[str] = _anchor.DEFAULT_CALENDARS,
    timeout: float = 10.0,
) -> list[Attestation]:
    """Timestamp *digest* (``"sha256:<hex>"``) with each of *methods*, writing
    nothing to any ledger. Returns one :class:`Attestation` per method, with
    ``ledger_seq`` ``None`` and, for OpenTimestamps, the proof bytes in
    ``proof``. *subject* labels the attestations (default: the digest). Never
    raises for a network failure: that is a ``"failed"`` attestation."""
    chosen = _check_methods(methods)
    raw = _anchor.digest_bytes(digest)
    label = subject or digest
    out: list[Attestation] = []
    for method in chosen:
        if method == _LOCAL:
            att = _anchor._LocalClockAnchorer().anchor(raw, label, timeout=timeout)
            out.append(
                _from_internal(att, subject=label, digest=digest, op="anchor", ledger_seq=None,
                               proof=None)
            )
            continue
        with tempfile.TemporaryDirectory(prefix="athenaeum-witness-ts-") as tmp:
            ots = _anchor._OpenTimestampsAnchorer(tmp, calendars=calendars, block_source="offline")
            att = ots.anchor(raw, label, timeout=timeout)
            proof = _read_proof(Path(tmp), att.proof_path)
        out.append(
            _from_internal(att, subject=label, digest=digest, op="anchor", ledger_seq=None,
                           proof=proof)
        )
    return out


def verify_attestation(
    attestation: Attestation,
    digest: str | None = None,
    *,
    block_source: str | None = None,
    http_get: Callable[[str, float], bytes] | None = None,
) -> _anchor.VerifyResult:
    """Verify *attestation* against *digest* (default: ``attestation.digest``).

    OpenTimestamps: checks the proof in ``attestation.proof`` against the
    Bitcoin block header from *block_source* (an Esplora-compatible URL, or
    ``"offline"`` for no network; default ``ATHENAEUM_WITNESS_OTS_BLOCK_SOURCE`` or
    a public explorer). A pending attestation verifies as ``"pending"``. The
    local clock always verifies ``"complete"`` and carries no independent
    weight. An unknown source, or an OpenTimestamps attestation with no proof
    bytes, is ``"failed"``. Never raises.
    """
    target = _anchor.digest_bytes(digest or attestation.digest)
    if attestation.source == _LOCAL:
        return _anchor._LocalClockAnchorer().verify(attestation._to_internal(), target)
    if attestation.source != _OTS:
        return _anchor.VerifyResult(
            status="failed", verify_source="none", detail={"reason": "unknown-source"}
        )
    if attestation.status != "complete":
        return _anchor.VerifyResult(
            status=attestation.status, verify_source="none", detail={"reason": "not-complete"}
        )
    if attestation.proof is None:
        return _anchor.VerifyResult(
            status="failed", verify_source="none", detail={"reason": "no-proof"}
        )
    with tempfile.TemporaryDirectory(prefix="athenaeum-witness-verify-") as tmp:
        rel = f"anchors/{_anchor.subject_safe(attestation.subject)}.ots"
        path = Path(tmp) / rel
        path.parent.mkdir(parents=True)
        path.write_bytes(attestation.proof)
        ots = _anchor._OpenTimestampsAnchorer(
            tmp, block_source=_anchor.resolve_block_source(block_source), http_get=http_get
        )
        internal = _anchor.Attestation(
            source=attestation.source,
            status=attestation.status,
            claimed_time=attestation.claimed_time,
            proof_path=rel,
            detail=dict(attestation.detail),
        )
        return ots.verify(internal, target)


# ---------------------------------------------------------------------------
# Anchoring the chain head (shared with the ``anchor`` console command)
# ---------------------------------------------------------------------------


#: Matches a subject string that names an actual ledger line
#: (``witness:<ledger_id>:<seq>``), as opposed to an arbitrary caller-chosen
#: label. Used by :func:`_digest_for_subject` to resolve the digest from
#: that line's own hash rather than hashing the subject string itself.
_WITNESS_SUBJECT_RE = re.compile(r"^witness:(?P<ledger_id>[^:]+):(?P<seq>\d+)$")


def _digest_for_subject(ledger_dir: Any, subject: str) -> str:
    """The digest *subject* commits to.

    **Invariant: a subject's digest is a function of the subject, never of
    when it was resolved.** For a subject shaped like
    ``witness:<ledger_id>:<seq>`` that names an actual ledger line, the
    digest is that line's own ``line_hash()`` — the same value regardless
    of whether this line is still the chain head (anchoring itself appends
    lines, so by the time a second pass asks, it usually is not).
    Any other subject — including one shaped like a witness subject but
    naming a line that does not exist in THIS ledger — hashes the subject
    string itself via ``canon.digest``, same as always.
    """
    match = _WITNESS_SUBJECT_RE.match(subject)
    if match:
        target_ledger_id = match.group("ledger_id")
        target_seq = int(match.group("seq"))
        for line in _ledger._iter_lines(ledger_dir):
            if line.ledger_id == target_ledger_id and line.seq == target_seq:
                return line.line_hash()
    return canon.digest(subject)


def _resolve_subject_and_digest(
    ledger_dir: Any, subject_arg: str | None
) -> tuple[str, str] | tuple[None, None]:
    """``(subject, digest)`` to anchor.

    An explicit subject resolves its digest via :func:`_digest_for_subject`.
    The default anchors the chain head: ``witness:<ledger_id>:<seq>``
    committing to that line's own ``line_hash()`` — the same value
    :func:`_digest_for_subject` would compute for that same subject string
    later. Returns ``(None, None)`` when no subject was given and the ledger
    is empty — there is nothing to anchor yet.
    """
    if subject_arg:
        return subject_arg, _digest_for_subject(ledger_dir, subject_arg)
    head: _ledger.WitnessLine | None = None
    for line in _ledger._iter_lines(ledger_dir):
        head = line
    if head is None:
        return None, None
    return f"witness:{head.ledger_id}:{head.seq}", head.line_hash()


def _find_latest_attestation_by_source(
    ledger_dir: Any, subject: str, source_matches: Callable[[str], bool]
) -> _anchor.Attestation | None:
    """The most recent attestation recorded for *subject* whose ``source``
    satisfies *source_matches*, reconstructed from the ledger's own ``anchor``
    lines — the ledger is the persisted attestation history."""
    latest: _anchor.Attestation | None = None
    for line in _ledger._iter_lines(ledger_dir):
        if line.kind != "anchor" or line.extra.get("subject") != subject:
            continue
        raw_att = line.extra.get("attestation")
        if not isinstance(raw_att, dict) or not source_matches(str(raw_att.get("source", ""))):
            continue
        latest = _anchor.Attestation.from_dict(raw_att)
    return latest


def _find_latest_ots_attestation(ledger_dir: Any, subject: str) -> _anchor.Attestation | None:
    """The most recent OpenTimestamps attestation recorded for *subject*."""
    return _find_latest_attestation_by_source(ledger_dir, subject, lambda s: s == _OTS)


def _find_latest_pending_ots_attestation(
    ledger_dir: Any,
) -> tuple[str, str, _anchor.Attestation] | None:
    """``(subject, digest, attestation)`` of whichever subject was most
    recently touched by an OpenTimestamps anchor pass AND is still
    ``pending``, scanning every subject in the ledger — not just the
    current chain head.

    Used by an upgrade with no explicit subject: anchoring itself appends
    lines, which moves the chain head, so re-deriving "the subject to upgrade"
    from the (now different) head would target a subject that was never
    anchored and could never upgrade. Each subject's status is
    last-write-wins; among subjects currently pending, the one with the
    highest ``seq`` — the most recently touched — is returned.
    """
    latest_by_subject: dict[str, tuple[int, str, _anchor.Attestation]] = {}
    for line in _ledger._iter_lines(ledger_dir):
        if line.kind != "anchor":
            continue
        subject = line.extra.get("subject")
        digest_value = line.extra.get("digest")
        raw_att = line.extra.get("attestation")
        if not subject or not digest_value or not isinstance(raw_att, dict):
            continue
        if raw_att.get("source") != _OTS:
            continue
        latest_by_subject[subject] = (
            line.seq,
            digest_value,
            _anchor.Attestation.from_dict(raw_att),
        )

    pending = [
        (seq, subject, digest_value, att)
        for subject, (seq, digest_value, att) in latest_by_subject.items()
        if att.status == "pending"
    ]
    if not pending:
        return None
    pending.sort(key=lambda item: item[0])
    _, subject, digest_value, att = pending[-1]
    return subject, digest_value, att


def _anchor_signing(ledger_dir: Path, host_app: str) -> dict[str, Any]:
    """``append_line`` keyword arguments that sign one anchor line under
    :data:`ANCHOR_SESSION`, or leave it unsigned (with ``key.error`` when
    signing was wanted but could not be set up). Never raises."""
    if os.environ.get("ATHENAEUM_WITNESS_KEY_PROVIDER") == "none":
        return {}
    try:
        from athenaeum_witness import signing

        prepared = signing.prepare_hook_signing(
            ANCHOR_SESSION,
            ledger_dir,
            host_app=host_app,
            host_version="",
            hook_version=f"athenaeum-witness {__version__}",
        )
    except Exception as exc:  # noqa: BLE001 - signing never blocks an anchor line
        return {"key_error": type(exc).__name__}
    if prepared.ledger_busy:
        return {"key_error": "ledger-busy"}
    kwargs = prepared.append_kwargs()
    if prepared.key_provider is not None:
        kwargs["session"] = ANCHOR_SESSION
    return kwargs


def _append_anchor_line(
    ledger_dir: Any,
    *,
    harness: str,
    subject: str,
    digest: str,
    attestation: _anchor.Attestation,
    op: str,
    sign: bool = True,
) -> _ledger.WitnessLine:
    signing_kwargs = _anchor_signing(Path(ledger_dir), harness) if sign else {}
    return _ledger.append_line(
        ledger_dir,
        kind="anchor",
        host_app=harness,
        host_version="",
        hook_version=f"athenaeum-witness {__version__}",
        extra={
            "subject": subject,
            "digest": digest,
            "op": op,
            "attestation": attestation.to_dict(),
        },
        **signing_kwargs,
    )


@dataclass(frozen=True)
class _AnchorPass:
    subject: str
    digest: str
    #: ``(op, attestation, written line)`` per method, in run order.
    results: tuple[tuple[str, _anchor.Attestation, _ledger.WitnessLine], ...]
    #: The OpenTimestamps adapter used, for a follow-up verify; ``None`` when
    #: OpenTimestamps was not among the methods.
    ots: Any


def _anchor_pass(
    ledger_dir: Path,
    *,
    methods: Iterable[str] = ANCHOR_METHODS,
    subject: str | None = None,
    upgrade: bool = False,
    timeout: float = 10.0,
    block_source: str | None = None,
    calendars: Sequence[str] = _anchor.DEFAULT_CALENDARS,
    harness: str = "claude-code",
) -> _AnchorPass | None:
    """One anchoring pass: every method in *methods* anchors the subject (the
    chain head by default) and each result is written as an ``anchor`` line.
    ``None``, writing nothing, when no subject was given and the ledger is
    empty.

    *upgrade* with no *subject* targets whichever subject is still ``pending``
    from a previous OpenTimestamps pass — never the current chain head, which
    anchoring itself just moved. Upgrading a subject whose OpenTimestamps
    attestation is already ``complete`` re-records it without touching the
    proof: re-anchoring would discard a Bitcoin-confirmed proof.
    """
    chosen = _check_methods(methods)
    found = None
    pending: _anchor.Attestation | None = None
    if upgrade and not subject:
        found = _find_latest_pending_ots_attestation(ledger_dir)
    if found is not None:
        resolved_subject, resolved_digest, pending = found
    else:
        resolved_subject, resolved_digest = _resolve_subject_and_digest(ledger_dir, subject)
    if resolved_subject is None or resolved_digest is None:
        return None
    raw = _anchor.digest_bytes(resolved_digest)

    results: list[tuple[str, _anchor.Attestation, _ledger.WitnessLine]] = []
    ots = None
    for method in chosen:
        if method == _LOCAL:
            att = _anchor._LocalClockAnchorer().anchor(raw, resolved_subject, timeout=timeout)
            op = "anchor"
        else:
            ots = _anchor._OpenTimestampsAnchorer(
                ledger_dir,
                calendars=calendars,
                block_source=_anchor.resolve_block_source(block_source),
            )
            existing = (
                pending
                if pending is not None
                else _find_latest_ots_attestation(ledger_dir, resolved_subject)
            )
            if upgrade and existing is not None and existing.status == "complete":
                att, op = existing, "upgrade"
            elif upgrade and existing is not None and existing.status == "pending":
                att, op = ots.upgrade(existing), "upgrade"
            else:
                att, op = ots.anchor(raw, resolved_subject, timeout=timeout), "anchor"
        line = _append_anchor_line(
            ledger_dir,
            harness=harness,
            subject=resolved_subject,
            digest=resolved_digest,
            attestation=att,
            op=op,
        )
        results.append((op, att, line))
    return _AnchorPass(resolved_subject, resolved_digest, tuple(results), ots)


def _spawn_detached(argv: Sequence[str]) -> None:
    """Start *argv* detached from this process: own session, no stdio."""
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":  # pragma: no cover - Windows only
        kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(list(argv), **kwargs)


# ---------------------------------------------------------------------------
# ChainReport / Ledger
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainReport:
    """What :meth:`Ledger.verify` found.

    ``chain`` is the hash-chain result (:class:`athenaeum_witness.ledger.ChainVerification`):
    ``chain.ok`` is ``False`` from the first line whose ``prev`` does not match
    (``chain.first_break_seq``). ``verdicts`` maps each line's ``seq`` to its
    :class:`LineVerdict` against the enrolled keys; it is empty when
    :meth:`Ledger.verify` was given no keys. ``unsigned_seqs`` are lines with
    no signature (``gap`` lines, lines written with signing off or failed);
    they are reported, never counted as forged. ``failed_seqs`` are signed
    lines whose verdict is not ``ok``. ``ok`` is ``chain.ok`` and no failed
    signed line.
    """

    chain: _ledger.ChainVerification
    verdicts: Mapping[int, _verify.LineVerdict] = field(default_factory=dict)
    unsigned_seqs: tuple[int, ...] = ()
    failed_seqs: tuple[int, ...] = ()

    @property
    def ok(self) -> bool:
        return self.chain.ok and not self.failed_seqs

    @property
    def first_break_seq(self) -> int | None:
        return self.chain.first_break_seq

    @property
    def lines_checked(self) -> int:
        return self.chain.lines_checked


def _raw_lines(ledger_dir: Path) -> Iterator[bytes]:
    """Every complete line of every partition, in chain order, as raw bytes."""
    for name in _ledger.list_partitions(ledger_dir):
        try:
            data = (ledger_dir / name).read_bytes()
        except OSError:
            continue
        for raw in data.split(b"\n"):
            if raw.strip():
                yield raw


class Ledger:
    """One witness ledger directory. Get one from :func:`open_ledger`."""

    def __init__(self, path: str | os.PathLike[str], *, harness: str = "claude-code") -> None:
        self.path = Path(path)
        self.harness = harness

    def __repr__(self) -> str:
        return f"Ledger({str(self.path)!r})"

    def lines(self) -> Iterator[WitnessLine]:
        """Every line, in chain order. A torn tail is skipped."""
        return _ledger._iter_lines(self.path)

    def find(
        self,
        *,
        prompt_id: str | None = None,
        session: str | None = None,
        digest: str | None = None,
    ) -> list[WitnessLine]:
        """The ``turn`` lines matching every filter given, in chain order.

        *digest* matches either ``prompt_digest`` (``digest(normalize(text))``)
        or ``raw_digest`` (``digest(text)``). At least one filter is required.
        Several lines can share a ``prompt_id``: the harness reuses the previous
        prompt's id when a prompt is typed while a turn is still running.
        """
        if prompt_id is None and session is None and digest is None:
            raise TypeError("find() needs at least one of prompt_id=, session=, digest=")
        found: list[WitnessLine] = []
        for line in self.lines():
            if line.kind != "turn":
                continue
            if prompt_id is not None and line.prompt_id != prompt_id:
                continue
            if session is not None and line.session != session:
                continue
            if digest is not None and digest not in (line.prompt_digest, line.raw_digest):
                continue
            found.append(line)
        return found

    def verify(
        self,
        keys: Mapping[str, TrustedKey] | Iterable[TrustedKey] = (),
        *,
        policy: VerifierPolicy | None = None,
    ) -> ChainReport:
        """Check the hash chain and, given enrolled device *keys*, run
        :func:`verify_line` on every line (no prompt text, so the prompt digest
        is not checked). Lines are checked independently: a forged line is
        reported in ``failed_seqs`` and does not stop the others."""
        trusted = dict(keys) if isinstance(keys, Mapping) else {k.key_id: k for k in keys}
        chain = _ledger._verify_chain(self.path)
        if not trusted:
            return ChainReport(chain=chain)
        verdicts: dict[int, _verify.LineVerdict] = {}
        unsigned: list[int] = []
        failed: list[int] = []
        for raw in _raw_lines(self.path):
            try:
                obj = canon.loads_canonical(raw)
            except (ValueError, TypeError, RecursionError):
                obj = None
            if not isinstance(obj, dict) or not isinstance(obj.get("seq"), int):
                continue
            if obj.get("v") != _ledger.SCHEMA_VERSION:
                continue  # legacy v1: unsigned by definition, counted by the chain
            seq = obj["seq"]
            verdict = _verify.verify_line(raw, None, trusted, policy=policy)
            verdicts[seq] = verdict
            if "sig" not in obj:
                unsigned.append(seq)
            elif not verdict.ok:
                failed.append(seq)
        return ChainReport(
            chain=chain,
            verdicts=verdicts,
            unsigned_seqs=tuple(unsigned),
            failed_seqs=tuple(failed),
        )

    def anchor_head(
        self,
        methods: Iterable[str] = ANCHOR_METHODS,
        *,
        subject: str | None = None,
        upgrade: bool = False,
        timeout: float = 10.0,
        calendars: Sequence[str] = _anchor.DEFAULT_CALENDARS,
    ) -> list[Attestation]:
        """Anchor the chain head (or *subject*) with each of *methods* and
        write one signed ``anchor`` line per method. Returns the attestations,
        each with the ``ledger_seq`` of its line and, for OpenTimestamps, the
        proof bytes. An empty list when the ledger is empty and no *subject*
        was given. *upgrade* asks the OpenTimestamps calendar whether the
        most recent pending proof has been confirmed, instead of stamping
        anew. A network failure is a ``"failed"`` attestation, never an
        exception."""
        done = _anchor_pass(
            self.path,
            methods=methods,
            subject=subject,
            upgrade=upgrade,
            timeout=timeout,
            calendars=calendars,
            harness=self.harness,
        )
        if done is None:
            return []
        return [
            _from_internal(
                att,
                subject=done.subject,
                digest=done.digest,
                op=op,
                ledger_seq=line.seq,
                proof=_read_proof(self.path, att.proof_path),
            )
            for op, att, line in done.results
        ]

    def spawn_anchor_if_due(self, interval: int) -> bool:
        """Start one detached ``athenaeum-witness anchor`` for this ledger when the
        newest anchor activity is at least *interval* minutes old, and return
        ``True`` if it did. Concurrent callers (several sessions) start at most
        one per interval; the check reads only what was appended since the last
        one and never blocks. ``interval <= 0`` never spawns."""
        if not _schedule._claim_periodic_anchor_slot(self.path, interval):
            return False
        _spawn_detached(
            [
                sys.executable,
                "-m",
                "athenaeum_witness.cli",
                "anchor",
                "--harness",
                self.harness,
                "--dir",
                str(self.path),
            ]
        )
        return True

    def attestations(self) -> list[Attestation]:
        """Every attestation recorded in this ledger's ``anchor`` lines, in
        chain order, each with ``ledger_seq`` and, where there is one, the
        current proof bytes."""
        out: list[Attestation] = []
        for line in self.lines():
            if line.kind != "anchor":
                continue
            raw_att = line.extra.get("attestation")
            if not isinstance(raw_att, dict):
                continue
            att = _anchor.Attestation.from_dict(raw_att)
            out.append(
                _from_internal(
                    att,
                    subject=str(line.extra.get("subject", "")),
                    digest=str(line.extra.get("digest", "")),
                    op=str(line.extra.get("op", "anchor")),
                    ledger_seq=line.seq,
                    proof=_read_proof(self.path, att.proof_path),
                )
            )
        return out

    @staticmethod
    def is_witnessable_human(line: WitnessLine) -> bool:
        """``True`` for a ``turn`` line on the interactive channel whose
        ``prompt_kind`` counts as human in :data:`PROMPT_KINDS`."""
        return _ledger._LedgerIndex.is_witnessable_human(line)


def open_ledger(
    path: str | os.PathLike[str] | None = None, *, harness: str = "claude-code"
) -> Ledger:
    """The :class:`Ledger` at *path*; by default the one *harness* writes to
    (``ATHENAEUM_WITNESS_DIR``, else the per-user data directory). Creates
    nothing."""
    resolved = Path(path) if path is not None else _ledger._resolve_ledger_dir(harness)
    return Ledger(resolved, harness=harness)
