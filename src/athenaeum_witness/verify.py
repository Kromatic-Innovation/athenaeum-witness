# SPDX-License-Identifier: Apache-2.0
"""Harness-agnostic per-turn verification of a transcript against a witness
ledger.

Layering: L1.5 (depends only on :mod:`athenaeum_witness.ledger`,
:mod:`athenaeum_witness.canon` and, for :func:`verify_line`,
:mod:`athenaeum_witness.signing`; stdlib otherwise). Standard library only at
import time -- no ``athenaeum`` import anywhere (enforced by
``tests/test_athenaeum_witness_boundary.py``).

**Transcript record shape.** This module does not know about any particular
harness's native transcript format (Claude Code's JSONL, or anyone else's);
that is deliberate -- :func:`verify_transcript` is the harness-agnostic
library entry point. A transcript record is any
``Mapping`` with:

- ``role`` -- ``"human"`` for a prompt a person is claimed to have typed;
  anything else (``"machine"``, ``"task-notification"``, ...) is treated as
  machine-authored and never looked up in the ledger.
- ``text`` -- the exact prompt text, before normalization.
- ``session`` -- the session id the ledger line was recorded under
  (optional; needed only for the digest-fallback lookup below).
- ``prompt_id`` -- the id the harness's hook recorded on the witness line
  for this turn (optional; preferred lookup key when present).

:func:`load_transcript_records` reads this shape from a JSON file (a
top-level array of objects with those four keys) -- the format
``athenaeum-witness verify --transcript`` and ``athenaeum-witness demo
--transcript`` (real-transcript mode) both read.

**Verdict vocabulary.** The literal
string a :class:`TurnVerdict` carries in ``verdict`` is the terse,
machine-stable form; :func:`verdict_label` renders the fuller
display text for the HTML demo:

======================================= ===============================
``TurnVerdict.verdict``                 :func:`verdict_label` output
======================================= ===============================
``"witnessed"``                         ``"witnessed"``
``"not-witnessed(inserted)"``           ``"not witnessed (inserted)"``
``"digest-mismatch(edited)"``           ``"digest mismatch (edited)"``
``"machine-authored"``                  ``"machine-authored (task-notification)"`` [#]_
``"headless"``                          ``"headless"``
``"bridge"``                            ``"bridge"``
``"chain-broken-at-seq-<N>"``           ``"chain broken at seq <N>"``
======================================= ===============================

.. [#] The parenthetical names the matched witness line's actual
   ``prompt_kind`` (``task-notification``, ``subagent``,
   ``launch-argument``, ...) via :attr:`TurnVerdict.detail` --
   :func:`verdict_label` takes an optional *detail* argument for this. A
   transcript record whose own ``role`` is already non-human never reaches
   the ledger at all (see :func:`verify_transcript` step 1) and always
   renders the default ``"(task-notification)"`` (``detail=""``); a
   ``role="human"`` record whose MATCHED LINE turns out not to be
   witnessable-human (step 3 below) carries the line's real kind instead.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Container, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from athenaeum_witness import canon, ledger, signing

__all__ = [
    "VERDICT_WITNESSED",
    "VERDICT_MACHINE_AUTHORED",
    "VERDICT_NOT_WITNESSED_INSERTED",
    "VERDICT_DIGEST_MISMATCH_EDITED",
    "VERDICT_HEADLESS",
    "VERDICT_BRIDGE",
    "TurnVerdict",
    "chain_broken_verdict",
    "is_chain_broken_verdict",
    "verdict_label",
    "verify_transcript",
    "all_human_turns_witnessed",
    "load_transcript_records",
    "LINE_REASONS",
    "LineVerdict",
    "TrustedKey",
    "VerifierPolicy",
    "verify_line",
    "RECORD_VERDICTS",
    "RecordVerdict",
    "TranscriptReport",
    "load_claude_code_transcript",
    "load_trusted_keys",
    "verify_claude_code_transcript",
]

VERDICT_WITNESSED = "witnessed"
VERDICT_MACHINE_AUTHORED = "machine-authored"
VERDICT_NOT_WITNESSED_INSERTED = "not-witnessed(inserted)"
VERDICT_DIGEST_MISMATCH_EDITED = "digest-mismatch(edited)"
VERDICT_HEADLESS = "headless"
VERDICT_BRIDGE = "bridge"

_CHAIN_BROKEN_PREFIX = "chain-broken-at-seq-"

#: Full display text for the HTML demo's badges, keyed by the terse
#: ``TurnVerdict.verdict`` string. ``"chain broken at seq N"`` is not a fixed-N key here;
#: :func:`verdict_label` renders it from :data:`_CHAIN_BROKEN_PREFIX`.
_VERDICT_LABELS: Mapping[str, str] = {
    VERDICT_WITNESSED: "witnessed",
    VERDICT_NOT_WITNESSED_INSERTED: "not witnessed (inserted)",
    VERDICT_DIGEST_MISMATCH_EDITED: "digest mismatch (edited)",
    VERDICT_MACHINE_AUTHORED: "machine-authored (task-notification)",
    VERDICT_HEADLESS: "headless",
    VERDICT_BRIDGE: "bridge",
}


def chain_broken_verdict(first_break_seq: int) -> str:
    """The terse verdict string for a witness line at or after a hash-chain
    break first detected at *first_break_seq*."""
    return f"{_CHAIN_BROKEN_PREFIX}{first_break_seq}"


def is_chain_broken_verdict(verdict: str) -> bool:
    """``True`` iff *verdict* is one :func:`chain_broken_verdict` produced --
    the public test a sibling module (``athenaeum_witness.demo``'s badge-class
    lookup) uses instead of reaching into :data:`_CHAIN_BROKEN_PREFIX`."""
    return verdict.startswith(_CHAIN_BROKEN_PREFIX)


def verdict_label(verdict: str, detail: str = "") -> str:
    """The full display text for a terse ``TurnVerdict.verdict``
    string, for the HTML demo's badges. Returns *verdict* unchanged for any
    value this module did not itself produce (defensive; every value
    :func:`verify_transcript` can emit is handled).

    *detail* (normally ``turn_verdict.detail``) overrides the parenthetical
    for :data:`VERDICT_MACHINE_AUTHORED` with the matched line's actual
    ``prompt_kind`` (``"subagent"``, ``"launch-argument"``, ...) when given;
    the default ``""`` yields ``"(task-notification)"``.
    """
    if verdict == VERDICT_MACHINE_AUTHORED and detail:
        return f"machine-authored ({detail})"
    if verdict in _VERDICT_LABELS:
        return _VERDICT_LABELS[verdict]
    if verdict.startswith(_CHAIN_BROKEN_PREFIX):
        seq = verdict[len(_CHAIN_BROKEN_PREFIX) :]
        return f"chain broken at seq {seq}"
    return verdict


@dataclass(frozen=True)
class TurnVerdict:
    """One transcript record's verification result.

    ``index`` is the record's 0-based position in the *transcript_records*
    sequence passed to :func:`verify_transcript` -- the row this verdict
    aligns with in the demo's side-by-side rendering. ``is_human`` is
    ``True`` iff the record's own ``role`` was ``"human"``; it is what
    :func:`all_human_turns_witnessed` filters on, not the verdict string
    itself -- a ``role="human"`` record is held to the witnessed bar no
    matter what verdict it carries (including :data:`VERDICT_MACHINE_AUTHORED`,
    when the ledger's own evidence contradicts the transcript's claim), while
    a genuinely non-human record (``is_human=False``) always carries
    :data:`VERDICT_MACHINE_AUTHORED` and is exempt from the bar.

    ``detail`` is ``""`` except for a :data:`VERDICT_MACHINE_AUTHORED`
    verdict reached via a ledger-side ``prompt_kind`` mismatch (not via a
    non-human ``role``), where it carries that line's actual ``prompt_kind``
    (``"task-notification"``, ``"subagent"``, ``"launch-argument"``, ...)
    for :func:`verdict_label` to render.
    """

    index: int
    is_human: bool
    verdict: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "is_human": self.is_human,
            "verdict": self.verdict,
            "detail": self.detail,
        }


def _lookup_witness_line(
    ledger_index: ledger._LedgerIndex,
    *,
    prompt_id: str | None,
    session: str | None,
    text: str,
) -> ledger.WitnessLine | None:
    """Delegates to :meth:`~athenaeum_witness.ledger._LedgerIndex.resolve`, the
    one lookup rule (id first, disambiguated by digest; else session+digest)."""
    digest = canon.digest(canon.normalize(text))
    return ledger_index.resolve(
        str(prompt_id) if prompt_id else None, str(session) if session else None, digest
    )


def verify_transcript(
    transcript_records: Sequence[Mapping[str, Any]],
    ledger_index: ledger._LedgerIndex,
) -> list[TurnVerdict]:
    """Verify every record in *transcript_records* against *ledger_index*.

    For each record, in order:

    1. ``role != "human"`` -> :data:`VERDICT_MACHINE_AUTHORED`, no ledger
       lookup at all (a machine-authored turn is never held to the
       witnessed bar).
    2. No matching witness line found (by ``prompt_id``, then by
       ``(session, prompt_digest)``) -> :data:`VERDICT_NOT_WITNESSED_INSERTED`
       -- this is what a turn inserted into the transcript after the fact,
       with no corresponding ledger line, looks like.
    3. A matching line whose ``channel`` is ``"headless"`` or ``"bridge"``
       -> :data:`VERDICT_HEADLESS` / :data:`VERDICT_BRIDGE` (operator
       ruling: neither channel is ever human, independent of digest match).
    4. A matching line that is not witnessable-human by
       :meth:`~athenaeum_witness.ledger._LedgerIndex.is_witnessable_human`
       (``channel != "interactive"``, or ``prompt_kind`` not in ``("human",
       "slash-command")`` -- a task-notification, subagent, or
       launch-argument line, for instance) -> :data:`VERDICT_MACHINE_AUTHORED`
       with ``detail`` set to the line's actual ``prompt_kind``, so a
       transcript record that CLAIMS ``role="human"`` for a line the ledger
       itself never recorded as human cannot verify as witnessed just
       because some digest happens to match (``by_prompt_id``/
       ``by_session_digest`` index every ``kind == "turn"`` line regardless
       of kind, so this check cannot be skipped). Counted as ``is_human=True`` -- fail safe: the
       transcript's own claim governs whether this turn is held to the witnessed bar,
       not the ledger's (possibly wrong, possibly tampered) say-so.
    5. The matching line's ``prompt_digest`` does not equal
       ``canon.digest(canon.normalize(record["text"]))``
       -> :data:`VERDICT_DIGEST_MISMATCH_EDITED` -- the record was found,
       but its text was edited after the witness line was written.
    6. The ledger's hash chain is broken at this line's ``seq``, at any
       later ``seq``, or at the ``seq`` immediately preceding the break in
       on-disk order (:attr:`~athenaeum_witness.ledger._LedgerIndex.
       chain_verification`) -> :func:`chain_broken_verdict`. The
       "immediately preceding" half matters: per
       :class:`~athenaeum_witness.ledger.ChainVerification`'s own docstring, a
       content mutation of line N (anything other than N's own ``prev``)
       surfaces as a break reported at N+1, so a verifier that only flagged
       ``seq >= first_break_seq`` would exempt the one line that was
       actually tampered -- the exact forgery this function exists to catch
       Fail safe: a false "chain
       broken" costs a second look; a false "witnessed" is a forged
       provenance claim.
    7. Otherwise -> :data:`VERDICT_WITNESSED`.
    """
    verdicts: list[TurnVerdict] = []
    for index, record in enumerate(transcript_records):
        role = str(record.get("role") or "")
        text = str(record.get("text") or "")
        if role != "human":
            verdicts.append(
                TurnVerdict(index=index, is_human=False, verdict=VERDICT_MACHINE_AUTHORED)
            )
            continue

        session = record.get("session")
        prompt_id = record.get("prompt_id")
        line = _lookup_witness_line(
            ledger_index,
            prompt_id=str(prompt_id) if prompt_id else None,
            session=str(session) if session else None,
            text=text,
        )
        if line is None:
            verdicts.append(
                TurnVerdict(index=index, is_human=True, verdict=VERDICT_NOT_WITNESSED_INSERTED)
            )
            continue
        if line.channel == "headless":
            verdicts.append(TurnVerdict(index=index, is_human=True, verdict=VERDICT_HEADLESS))
            continue
        if line.channel == "bridge":
            verdicts.append(TurnVerdict(index=index, is_human=True, verdict=VERDICT_BRIDGE))
            continue
        if not ledger._LedgerIndex.is_witnessable_human(line):
            verdicts.append(
                TurnVerdict(
                    index=index,
                    is_human=True,
                    verdict=VERDICT_MACHINE_AUTHORED,
                    detail=str(line.prompt_kind or ""),
                )
            )
            continue

        expected_digest = canon.digest(canon.normalize(text))
        if line.prompt_digest != expected_digest:
            verdicts.append(
                TurnVerdict(index=index, is_human=True, verdict=VERDICT_DIGEST_MISMATCH_EDITED)
            )
            continue

        chain = ledger_index.chain_verification
        if chain is not None and not chain.ok and chain.first_break_seq is not None:
            is_suspect = line.seq >= chain.first_break_seq or (
                chain.first_break_prev_seq is not None
                and line.seq == chain.first_break_prev_seq
            )
            if is_suspect:
                verdicts.append(
                    TurnVerdict(
                        index=index,
                        is_human=True,
                        verdict=chain_broken_verdict(chain.first_break_seq),
                    )
                )
                continue

        verdicts.append(TurnVerdict(index=index, is_human=True, verdict=VERDICT_WITNESSED))
    return verdicts


def all_human_turns_witnessed(verdicts: Sequence[TurnVerdict]) -> bool:
    """``True`` iff every human-role record in *verdicts* carries
    :data:`VERDICT_WITNESSED` -- the exit-code rule ``athenaeum-witness
    verify`` implements. A transcript with no human turns at all is
    vacuously witnessed."""
    return all(v.verdict == VERDICT_WITNESSED for v in verdicts if v.is_human)


def load_transcript_records(path: str | Path) -> list[dict[str, Any]]:
    """Load a transcript JSON file: a top-level array of objects, each with
    ``role``/``text``/``session``/``prompt_id`` (the last two optional) --
    see the module docstring's "Transcript record shape". Raises
    :class:`ValueError` for anything else (not a JSON array, or an element
    that is not an object), so a malformed file fails loudly at the CLI
    rather than silently verifying nothing.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"{path}: expected a top-level JSON array of transcript records")
    records: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(f"{path}: every transcript record must be a JSON object")
        records.append(
            {
                "role": str(item.get("role") or "human"),
                "text": str(item.get("text") or ""),
                "session": item.get("session"),
                "prompt_id": item.get("prompt_id"),
            }
        )
    return records


# ---------------------------------------------------------------------------
# Single-line verification (docs/format.md, "Verifying a line")
# ---------------------------------------------------------------------------

#: Reason codes :func:`verify_line` can report. Stable and machine readable.
LINE_REASONS: tuple[str, ...] = (
    "not-canonical",
    "bad-version",
    "unsigned-line",
    "missing-cert",
    "unknown-device-key",
    "alg-mismatch",
    "bad-cert-id",
    "bad-cert-signature",
    "high-s-signature",
    "non-canonical-signature",
    "bad-line-signature",
    "bad-prior-signature",
    "key-id-mismatch",
    "cert-binding-mismatch",
    "bad-time",
    "cert-lifetime-exceeded",
    "ts-outside-cert-window",
    "prompt-digest-mismatch",
    "replayed-line",
    "key-revoked",
)

_P256_ALG = "ecdsa-p256-sha256"


@dataclass(frozen=True)
class TrustedKey:
    """A device key the verifier has enrolled.

    ``public_key``: raw Ed25519 (32 bytes) or, for ``"ecdsa-p256-sha256"``, the
    X9.63 uncompressed point (65 bytes), the encoding ``key_id`` is derived
    from. ``storage`` is the enrolled tier (``None`` when unknown);
    ``revoked_at`` an aware datetime, or ``None``.
    """

    key_id: str
    alg: str
    public_key: bytes
    storage: str | None = None
    revoked_at: datetime | None = None


@dataclass(frozen=True)
class VerifierPolicy:
    """Limits the verifier sets, not the signer."""

    max_cert_lifetime: timedelta = timedelta(hours=12)
    freshness_skew: timedelta = timedelta(minutes=10)


@dataclass(frozen=True)
class LineVerdict:
    """Result of :func:`verify_line`. ``ok`` iff ``reasons`` is empty.

    ``storage_declared`` is the certificate's own claim, ``storage_enrolled``
    the verifier's record; ``storage_mismatch`` is reported, never a rejection.
    ``human`` is what the line CLAIMS (interactive channel, human prompt kind);
    ``segments`` maps each segment kind to ``{"count", "chars"}``.
    ``prompt_checked`` is ``False`` when no prompt text was supplied.
    """

    ok: bool
    reasons: tuple[str, ...]
    time_bound: str
    storage_declared: str | None
    storage_enrolled: str | None
    storage_mismatch: bool
    human: bool
    channel: str | None
    segments: dict[str, dict[str, int]]
    line_hash: str | None
    cert_id: str | None
    prompt_checked: bool
    presence: str = "not-evaluated"


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _b64(value: Any) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except ValueError:
        return None


def _segment_summary(line: Mapping[str, Any]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    segs = line.get("segments")
    if not isinstance(segs, list):
        return out
    for seg in segs:
        if not isinstance(seg, dict) or not isinstance(seg.get("kind"), str):
            continue
        start, end = seg.get("start"), seg.get("end")
        chars = end - start if isinstance(start, int) and isinstance(end, int) else 0
        bucket = out.setdefault(seg["kind"], {"count": 0, "chars": 0})
        bucket["count"] += 1
        bucket["chars"] += chars
    return out


def _check_cert_signature(
    cert: Mapping[str, Any], device: TrustedKey, reasons: list[str]
) -> None:
    body = {k: v for k, v in cert.items() if k != "cert_id"}
    if cert.get("cert_id") != canon.object_digest(body):
        reasons.append("bad-cert-id")
    sig = _b64(cert.get("sig"))
    if sig is None:
        reasons.append("bad-cert-signature")
        return
    defect = signing.signature_defect(sig, device.alg)
    if defect is not None:
        reasons.append(defect)
    elif not signing.verify_signature(
        canon.signing_input("session-cert", cert), sig, device.public_key, device.alg
    ):
        reasons.append("bad-cert-signature")


def _check_cert_window(
    cert: Mapping[str, Any], policy: VerifierPolicy, reasons: list[str]
) -> tuple[datetime | None, datetime | None]:
    not_before, not_after = _parse_ts(cert.get("not_before")), _parse_ts(cert.get("not_after"))
    if not_before is None or not_after is None or not_after < not_before:
        reasons.append("bad-time")
        return None, None
    if not_after - not_before > policy.max_cert_lifetime:
        reasons.append("cert-lifetime-exceeded")
    return not_before, not_after


def verify_line(
    line: bytes | str,
    prompt_text: str | None,
    keys: Mapping[str, TrustedKey] | Iterable[TrustedKey],
    *,
    policy: VerifierPolicy | None = None,
    independent_time: datetime | None = None,
    cert_first_seen: datetime | None = None,
    anchor_time: datetime | None = None,
    seen: Container[str] = frozenset(),
) -> LineVerdict:
    """Verify ONE ledger line alone against enrolled device keys.

    Pure: the caller keeps the replay set (*seen*, a set of ``line_hash``) and
    the register of when each certificate was first seen. There is no sequence
    or ``prev`` check; lines may arrive in any order. *line* is the raw line
    (one trailing ``\\n`` is stripped). *keys* is a mapping ``key_id ->
    TrustedKey`` or any iterable of :class:`TrustedKey`. *prompt_text* is
    optional: ``None`` skips the prompt-digest step (``prompt_checked`` False).
    All steps that can still run after a failure run, so ``reasons`` lists every
    failed step; see ``docs/format.md`` for the checklist and the codes.

    Handles ``turn`` and other session-key lines, the device-signed
    ``session-cert`` line, and ``key-rotate`` lines.

    A line nested too deeply to re-encode (``RecursionError``) is rejected as
    ``not-canonical`` rather than raising: the line is untrusted input.
    """
    try:
        return _verify_line(
            line,
            prompt_text,
            keys,
            policy=policy,
            independent_time=independent_time,
            cert_first_seen=cert_first_seen,
            anchor_time=anchor_time,
            seen=seen,
        )
    except RecursionError:
        return LineVerdict(
            ok=False,
            reasons=("not-canonical",),
            time_bound="revocation-only",
            storage_declared=None,
            storage_enrolled=None,
            storage_mismatch=False,
            human=False,
            channel=None,
            segments={},
            line_hash=None,
            cert_id=None,
            prompt_checked=False,
        )


def _verify_line(
    line: bytes | str,
    prompt_text: str | None,
    keys: Mapping[str, TrustedKey] | Iterable[TrustedKey],
    *,
    policy: VerifierPolicy | None,
    independent_time: datetime | None,
    cert_first_seen: datetime | None,
    anchor_time: datetime | None,
    seen: Container[str],
) -> LineVerdict:
    policy = policy or VerifierPolicy()
    trusted = dict(keys) if isinstance(keys, Mapping) else {k.key_id: k for k in keys}
    raw = line.encode("utf-8") if isinstance(line, str) else bytes(line)
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    reasons: list[str] = []

    def verdict(**kw: Any) -> LineVerdict:
        base: dict[str, Any] = {
            "time_bound": "revocation-only",
            "storage_declared": None,
            "storage_enrolled": None,
            "storage_mismatch": False,
            "human": False,
            "channel": None,
            "segments": {},
            "line_hash": None,
            "cert_id": None,
            "prompt_checked": False,
        }
        base.update(kw)
        return LineVerdict(ok=not reasons, reasons=tuple(reasons), **base)

    # 1. canonical bytes, v == 2
    try:
        obj = canon.loads_canonical(raw)
    except (ValueError, TypeError, RecursionError):
        obj = None
    if not isinstance(obj, dict):
        reasons.append("not-canonical")
        return verdict()
    if not canon.is_canonical(raw):
        reasons.append("not-canonical")
    if obj.get("v") != 2:
        reasons.append("bad-version")
    line_hash = ledger._recompute_line_hash(obj)
    key = obj.get("key") if isinstance(obj.get("key"), dict) else {}
    kind = obj.get("kind")
    channel = obj.get("channel") if isinstance(obj.get("channel"), str) else None
    human = (
        kind == "turn"
        and channel == "interactive"
        and obj.get("prompt_kind") in ("human", "slash-command")
    )
    sig = _b64(obj.get("sig"))
    payload = ledger.signed_payload(obj)

    def line_sig_ok(public_key: bytes, alg: str) -> bool:
        if sig is None:
            reasons.append("unsigned-line" if "sig" not in obj else "bad-line-signature")
            return False
        defect = signing.signature_defect(sig, alg)
        if defect is not None:
            reasons.append(defect)
            return False
        if not signing.verify_signature(payload, sig, public_key, alg):
            reasons.append("bad-line-signature")
            return False
        return True

    ts = _parse_ts(obj.get("ts"))
    cert: Mapping[str, Any] | None = None
    device: TrustedKey | None = None
    revocable: list[TrustedKey] = []

    if kind == "key-rotate":
        new = trusted.get(str(key.get("id")))
        prior_key = obj.get("prior_key") if isinstance(obj.get("prior_key"), dict) else {}
        old = trusted.get(str(prior_key.get("id")))
        if new is None or old is None:
            reasons.append("unknown-device-key")
        else:
            if new.alg != key.get("alg") or old.alg != prior_key.get("alg"):
                reasons.append("alg-mismatch")
            new_ok, prior_ok = signing.verify_key_rotate(
                obj,
                old_public_key=old.public_key,
                old_alg=old.alg,
                new_public_key=new.public_key,
                new_alg=new.alg,
            )
            if not new_ok:
                reasons.append("bad-line-signature")
            if not prior_ok:
                reasons.append("bad-prior-signature")
            revocable = [new, old]
        return _finish(verdict, reasons, revocable, independent_time, seen, line_hash, obj,
                       channel, human, None, None, cert_first_seen, anchor_time, policy)

    if kind == "session-cert":
        cert = obj.get("cert") if isinstance(obj.get("cert"), dict) else None
        device = trusted.get(str(key.get("id")))
        if device is None:
            reasons.append("unknown-device-key")
        elif device.alg != key.get("alg"):
            reasons.append("alg-mismatch")
        else:
            line_sig_ok(device.public_key, device.alg)
        if cert is None:
            reasons.append("missing-cert")
        elif device is not None and device.alg == key.get("alg"):
            if cert.get("device_key_id") != device.key_id:
                reasons.append("cert-binding-mismatch")
            _check_cert_signature(cert, device, reasons)
    else:
        cert = key.get("cert") if isinstance(key.get("cert"), dict) else None
        if cert is None:
            reasons.append("unsigned-line" if "sig" not in obj else "missing-cert")
        else:
            # 2. device key known, alg matches, certificate signature valid
            device = trusted.get(str(cert.get("device_key_id")))
            if device is None:
                reasons.append("unknown-device-key")
            elif device.alg != cert.get("device_alg"):
                reasons.append("alg-mismatch")
            else:
                _check_cert_signature(cert, device, reasons)
            # 3. line signature under the session key, key.id matches it
            session_pub = _b64(cert.get("session_key"))
            if session_pub is None:
                reasons.append("bad-line-signature")
            else:
                if key.get("id") != signing.derive_key_id(session_pub, "ed25519") or (
                    key.get("alg") != "ed25519"
                ):
                    reasons.append("key-id-mismatch")
                line_sig_ok(session_pub, "ed25519")
            # 4. certificate bound to this ledger and session
            if cert.get("ledger_id") != obj.get("ledger_id") or cert.get(
                "session"
            ) != obj.get("session"):
                reasons.append("cert-binding-mismatch")

    not_before: datetime | None = None
    if cert is not None:
        if kind == "session-cert" and cert.get("ledger_id") != obj.get("ledger_id"):
            reasons.append("cert-binding-mismatch")
        # 5. lifetime, 6. ts within the window
        not_before, not_after = _check_cert_window(cert, policy, reasons)
        if not_before is not None and not_after is not None:
            if ts is None:
                reasons.append("bad-time")
            elif not not_before <= ts <= not_after:
                reasons.append("ts-outside-cert-window")
    if device is not None:
        revocable = [device]

    # 7. prompt digest
    prompt_checked = False
    if kind == "turn" and prompt_text is not None:
        prompt_checked = True
        if canon.digest(canon.normalize(prompt_text)) != obj.get("prompt_digest"):
            reasons.append("prompt-digest-mismatch")

    declared = None
    if cert is not None and isinstance(cert.get("storage"), dict):
        tier = cert["storage"].get("tier")
        declared = tier if isinstance(tier, str) else None
    enrolled = device.storage if device is not None else None
    return _finish(verdict, reasons, revocable, independent_time, seen, line_hash, obj,
                   channel, human, declared, enrolled, cert_first_seen, anchor_time, policy,
                   not_before=not_before, cert=cert, prompt_checked=prompt_checked)


def _finish(
    verdict: Any,
    reasons: list[str],
    revocable: list[TrustedKey],
    independent_time: datetime | None,
    seen: Container[str],
    line_hash: str,
    obj: Mapping[str, Any],
    channel: str | None,
    human: bool,
    declared: str | None,
    enrolled: str | None,
    cert_first_seen: datetime | None,
    anchor_time: datetime | None,
    policy: VerifierPolicy,
    *,
    not_before: datetime | None = None,
    cert: Mapping[str, Any] | None = None,
    prompt_checked: bool = False,
) -> LineVerdict:
    # 8. replay
    if line_hash in seen:
        reasons.append("replayed-line")
    # 9. revoked key
    if any(signing.is_revoked_at(k.revoked_at, independent_time) for k in revocable):
        reasons.append("key-revoked")
    time_bound = "revocation-only"
    if not_before is not None:
        for observed in (cert_first_seen, anchor_time):
            if observed is not None and abs(observed - not_before) <= policy.freshness_skew:
                time_bound = "window"
    return verdict(
        time_bound=time_bound,
        storage_declared=declared,
        storage_enrolled=enrolled,
        storage_mismatch=declared is not None and enrolled is not None and declared != enrolled,
        human=human,
        channel=channel,
        segments=_segment_summary(obj),
        line_hash=line_hash,
        cert_id=cert.get("cert_id") if cert is not None else None,
        prompt_checked=prompt_checked,
    )


# ---------------------------------------------------------------------------
# Claude Code transcripts (``athenaeum-witness verify --transcript <jsonl>``)
# ---------------------------------------------------------------------------

#: The verdicts :func:`verify_claude_code_transcript` gives a user record:
#:
#: - ``signed``: a ledger line matches the record and :func:`verify_line`
#:   accepts it, prompt digest included, under an enrolled device key.
#: - ``unsigned``: a ledger line matches and its digest agrees, but the line
#:   carries no signature (signing was off or failed; ``key.error`` says why).
#: - ``unknown-key``: a matching, internally consistent line signed under a
#:   device key the verifier has not enrolled. Not evidence of tampering, and
#:   not evidence of anything else either.
#: - ``tampered``: a ledger line matches the record but a check failed: the
#:   prompt text was edited, a signature does not verify, the certificate is
#:   wrong for the line, or the record repeats a line already counted.
#: - ``not-witnessed``: no ledger line matches the record at all.
RECORD_VERDICTS: tuple[str, ...] = (
    "signed",
    "unsigned",
    "unknown-key",
    "tampered",
    "not-witnessed",
)

#: Content prefixes of ``user`` records Claude Code writes itself (local
#: command output, caveats). No prompt hook ran for them, so they are skipped.
_LOCAL_RECORD_PREFIXES: tuple[str, ...] = (
    "<local-command-stdout>",
    "<local-command-stderr>",
    "<local-command-caveat>",
)

_CMD_NAME_RE = re.compile(r"<command-name>(.*?)</command-name>", re.DOTALL)
_CMD_ARGS_RE = re.compile(r"<command-args>(.*?)</command-args>", re.DOTALL)


@dataclass(frozen=True)
class RecordVerdict:
    """One user record of a Claude Code transcript and its verdict.

    ``index`` is the record's 0-based position among the user prompt records;
    ``line_no`` its 1-based line in the JSONL file. ``seq`` is the matched
    ledger line (``None`` for ``not-witnessed``) and ``line`` its
    :class:`LineVerdict` (``None`` when nothing matched).
    """

    index: int
    line_no: int
    prompt_id: str | None
    session: str | None
    verdict: str
    seq: int | None = None
    line: LineVerdict | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "index": self.index,
            "line_no": self.line_no,
            "prompt_id": self.prompt_id,
            "session": self.session,
            "verdict": self.verdict,
            "seq": self.seq,
        }
        if self.line is not None:
            out["reasons"] = list(self.line.reasons)
            out["time_bound"] = self.line.time_bound
            out["storage_declared"] = self.line.storage_declared
            out["storage_enrolled"] = self.line.storage_enrolled
            out["storage_mismatch"] = self.line.storage_mismatch
            out["human"] = self.line.human
            out["channel"] = self.line.channel
            out["cert_id"] = self.line.cert_id
        return out


@dataclass(frozen=True)
class TranscriptReport:
    """What :func:`verify_claude_code_transcript` found. ``ok`` iff the hash
    chain is intact and every record is ``signed``."""

    records: tuple[RecordVerdict, ...]
    chain: ledger.ChainVerification

    @property
    def ok(self) -> bool:
        return self.chain.ok and all(r.verdict == "signed" for r in self.records)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "chain_ok": self.chain.ok,
            "first_break_seq": self.chain.first_break_seq,
            "records": [r.to_dict() for r in self.records],
        }


def _record_text(message: Any) -> str | None:
    """The prompt text of a ``user`` record's ``message``, or ``None`` when the
    record is not a prompt (a tool result, or no text at all)."""
    if not isinstance(message, dict) or message.get("role") != "user":
        return None
    content = message.get("content")
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return None
    texts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            return None
        if block.get("type") == "tool_result":
            return None
        if block.get("type") == "text" and isinstance(block.get("text"), str):
            texts.append(block["text"])
    return "\n".join(texts) if texts else None


def _candidate_texts(text: str) -> list[str]:
    """*text*, then the raw ``/name args`` line a slash command was typed as.

    Claude Code stores a slash command in the transcript expanded into
    ``<command-name>``/``<command-args>`` tags, while the prompt hook saw the
    line the user typed. The second candidate rebuilds that line."""
    out = [text]
    name = _CMD_NAME_RE.search(text)
    if name:
        args = _CMD_ARGS_RE.search(text)
        typed = name.group(1).strip()
        arg_text = args.group(1).strip() if args else ""
        if arg_text:
            typed = f"{typed} {arg_text}"
        if typed and typed != text:
            out.append(typed)
    return out


def load_claude_code_transcript(path: str | Path) -> list[dict[str, Any]]:
    """The user prompt records of a Claude Code session transcript (JSONL).

    A prompt record is a line with ``type: "user"`` whose message is the
    user's own text: not a tool result, not ``isMeta``, not a sidechain
    (sub-agent) record, not a compact summary, and not local command output.
    Each comes back as ``{line_no, text, session, prompt_id, uuid}``. Lines that
    are not JSON objects are skipped (a transcript can end in a torn line).
    Raises :class:`OSError` when the file cannot be read.
    """
    records: list[dict[str, Any]] = []
    data = Path(path).read_text(encoding="utf-8", errors="replace")
    for line_no, raw in enumerate(data.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "user":
            continue
        if obj.get("isMeta") or obj.get("isSidechain") or obj.get("isCompactSummary"):
            continue
        text = _record_text(obj.get("message"))
        if text is None or text.lstrip().startswith(_LOCAL_RECORD_PREFIXES):
            continue
        prompt_id = obj.get("promptId")
        session = obj.get("sessionId")
        records.append(
            {
                "line_no": line_no,
                "text": text,
                "session": session if isinstance(session, str) else None,
                "prompt_id": prompt_id if isinstance(prompt_id, str) else None,
                "uuid": obj.get("uuid") if isinstance(obj.get("uuid"), str) else None,
            }
        )
    return records


def _trusted_key_from_enrolment(enrolment: Any) -> TrustedKey:
    from athenaeum_witness import statements

    if not isinstance(enrolment, dict) or not statements.verify_enrolment(enrolment):
        raise ValueError("not a valid enrolment statement")
    device = enrolment["device"]
    storage = device.get("storage")
    tier = storage.get("tier") if isinstance(storage, dict) else None
    return TrustedKey(
        key_id=device["key_id"],
        alg=device["alg"],
        public_key=base64.b64decode(device["public_key"]),
        storage=tier if isinstance(tier, str) else None,
    )


def load_trusted_keys(path: str | Path) -> list[TrustedKey]:
    """Enrolled device keys from a file of enrolment statements (the JSON
    ``athenaeum-witness enrol`` prints): one statement, a JSON array of them, or
    one per line. Every statement must verify
    (:func:`athenaeum_witness.statements.verify_enrolment`); :class:`ValueError`
    names the first that does not. An enrolment proves possession of the key,
    not who holds it: deciding to trust it is the verifier's call."""
    text = Path(path).read_text(encoding="utf-8")
    try:
        parsed: Any = json.loads(text)
        items = parsed if isinstance(parsed, list) else [parsed]
    except ValueError:
        items = []
        for n, raw in enumerate(text.splitlines(), start=1):
            if not raw.strip():
                continue
            try:
                items.append(json.loads(raw))
            except ValueError as exc:
                raise ValueError(f"{path}: line {n} is not JSON") from exc
    keys: list[TrustedKey] = []
    for n, item in enumerate(items, start=1):
        try:
            keys.append(_trusted_key_from_enrolment(item))
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"{path}: statement {n}: {exc}") from exc
    return keys


_Entry = tuple[dict[str, Any], bytes, str]


class _RawIndex:
    """``turn`` lines of a ledger, by prompt id and by (session, digest), as
    ``(parsed object, raw bytes, line_hash)`` (``verify_line`` needs the bytes)."""

    def __init__(self, ledger_dir: Path) -> None:
        self.by_prompt_id: dict[str, list[_Entry]] = {}
        self.by_session_digest: dict[tuple[str, str], list[_Entry]] = {}
        for name in ledger.list_partitions(ledger_dir):
            try:
                data = (ledger_dir / name).read_bytes()
            except OSError:
                continue
            for raw in data.split(b"\n"):
                if not raw.strip():
                    continue
                try:
                    obj = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(obj, dict) or obj.get("kind") != "turn":
                    continue
                entry = (obj, raw, ledger._recompute_line_hash(obj))
                pid = obj.get("prompt_id")
                if isinstance(pid, str) and pid:
                    self.by_prompt_id.setdefault(pid, []).append(entry)
                sess, dig = obj.get("session"), obj.get("prompt_digest")
                if isinstance(sess, str) and isinstance(dig, str):
                    self.by_session_digest.setdefault((sess, dig), []).append(entry)

    def match(
        self,
        prompt_id: str | None,
        session: str | None,
        texts: Sequence[str],
        used: Container[str] = frozenset(),
    ) -> tuple[dict[str, Any], bytes, str] | None:
        """``(line, raw, text)`` for the line that witnesses one of *texts*,
        preferring the prompt id. When the id has lines but none has a matching
        digest, the id's last line is returned with ``texts[0]`` so the
        mismatch is reported rather than hidden.

        Lines whose hash is in *used* (already matched to an earlier record)
        are taken only when no unused line fits: two records of the same
        prompt typed twice each get their own line, while a record copied
        with no second line behind it still lands on a used one and is
        reported as a replay."""

        def first(entries: Sequence[_Entry]) -> _Entry | None:
            fresh = [e for e in entries if e[2] not in used]
            return (fresh or list(entries) or [None])[0]

        digests = {canon.digest(canon.normalize(t)): t for t in texts}
        lines = self.by_prompt_id.get(prompt_id, []) if prompt_id else []
        if session is not None:
            same = [e for e in lines if e[0].get("session") == session]
            lines = same or lines
        hits = [e for e in lines if str(e[0].get("prompt_digest")) in digests]
        hit = first(hits)
        if hit is not None:
            return hit[0], hit[1], digests[str(hit[0].get("prompt_digest"))]
        if lines:
            obj, raw, _ = lines[-1]
            return obj, raw, texts[0]
        if session is not None:
            for dig, text in digests.items():
                hit = first(self.by_session_digest.get((session, dig), []))
                if hit is not None:
                    return hit[0], hit[1], text
        return None


def _classify(obj: Mapping[str, Any], verdict: LineVerdict) -> str:
    if verdict.ok:
        return "signed"
    reasons = set(verdict.reasons)
    if "prompt-digest-mismatch" in reasons or "replayed-line" in reasons:
        return "tampered"
    if "sig" not in obj:
        return "unsigned"
    if reasons == {"unknown-device-key"}:
        return "unknown-key"
    return "tampered"


def verify_claude_code_transcript(
    records: Sequence[Mapping[str, Any]],
    ledger_dir: str | Path,
    keys: Mapping[str, TrustedKey] | Iterable[TrustedKey],
    *,
    policy: VerifierPolicy | None = None,
) -> TranscriptReport:
    """Verify each record from :func:`load_claude_code_transcript` against
    the ledger at *ledger_dir* with :func:`verify_line`, prompt text included,
    and give it one of :data:`RECORD_VERDICTS`.

    The ledger line for a record is found by ``prompt_id`` first, then by
    ``(session, prompt digest)``. A record whose line was already matched by an
    earlier record is ``tampered`` (``replayed-line``): one witnessed prompt
    cannot vouch for two transcript records. The hash chain is checked once
    for the whole ledger and reported in :attr:`TranscriptReport.chain`.
    """
    ledger_path = Path(ledger_dir)
    trusted = dict(keys) if isinstance(keys, Mapping) else {k.key_id: k for k in keys}
    index = _RawIndex(ledger_path)
    seen: set[str] = set()
    out: list[RecordVerdict] = []
    for n, record in enumerate(records):
        text = str(record.get("text") or "")
        prompt_id = record.get("prompt_id")
        session = record.get("session")
        pid = str(prompt_id) if prompt_id else None
        sess = str(session) if session else None
        line_no = int(record.get("line_no") or 0)
        found = index.match(pid, sess, _candidate_texts(text), seen)
        if found is None:
            out.append(RecordVerdict(n, line_no, pid, sess, "not-witnessed"))
            continue
        obj, raw, matched_text = found
        line_verdict = verify_line(raw, matched_text, trusted, policy=policy, seen=seen)
        if line_verdict.line_hash is not None:
            seen.add(line_verdict.line_hash)
        seq = obj.get("seq") if isinstance(obj.get("seq"), int) else None
        out.append(
            RecordVerdict(n, line_no, pid, sess, _classify(obj, line_verdict), seq, line_verdict)
        )
    return TranscriptReport(records=tuple(out), chain=ledger._verify_chain(ledger_path))
