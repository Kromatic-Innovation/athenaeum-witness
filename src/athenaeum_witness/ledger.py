# SPDX-License-Identifier: Apache-2.0
"""The hash-chained witness ledger: v1 line schema, appender, tolerant reader,
chain verifier, and the ``_LedgerIndex`` lookup.

Layering: L1 (depends only on :mod:`athenaeum_witness.canon`, stdlib). Standard
library only at import time — no ``athenaeum`` import anywhere (enforced by
``tests/test_athenaeum_witness_boundary.py``).

See ``README.md`` for the full design, the security
boundary, and the design rulings this module implements.

**Directory layout** (one per harness, under :func:`_resolve_ledger_dir`)::

    <ledger_dir>/
        ledger.lock        # exclusive-lock file guarding every append
        ledger_id          # random 128-bit hex id, created on first v2 write
        <YYYY-MM>.jsonl     # monthly partitions, one continuous hash chain
        anchors/            # populated by the anchoring layer (anchoring)
        state/              # non-authoritative per-session caches

**Line schema v2.** The normative specification is ``docs/format.md``; this
is a summary. One ``canon.canonical_json`` object per line, UTF-8, terminated
by ``\\n``. Common fields on every line: ``v`` (``2``), ``ledger_id``,
``seq``, ``kind``, ``ts``, ``host`` (``{app, version}``), ``hook_version``,
``prev``, ``key``, and ``sig`` (omitted when unsigned). ``key.cert`` carries
the session certificate on a line a session key signed; ``presence`` is
reserved. ``kind`` is one of ``"turn"``, ``"session-close"``, ``"anchor"``,
``"key-rotate"``, ``"gap"``, ``"session-cert"`` (a ``cert`` field).
Turn-only fields (``session``, ``turn``, ``prompt_id``, ``prompt_kind``,
``prompt_digest``, ``raw_digest``, ``prompt_chars``, ``segments``,
``channel``, ``resumed``, ``signals``) are present ONLY on ``kind == "turn"``
lines. ``session-close`` carries ``turns``/``last_seq``/``turns_witnessed``;
``gap`` carries ``reason``. A signed ``anchor`` line also carries
``session`` (its signing session). ``anchor`` and ``key-rotate`` carry whatever
``extra`` fields their caller passes
through :func:`append_line`'s ``extra`` parameter — this module does not
know their shape, per the additive-schema rule ("readers ignore unknown
fields").

**Legacy v1 lines** (``v`` below 2, carrying ``harness``/``harness_version``)
are read, never rewritten, and reported as unsigned legacy
(:attr:`WitnessLine.legacy`); see :func:`_verify_chain` for how a ledger that
holds both is checked.

**No prompt text, ever.** Only digests, lengths, offsets and kind labels are
recorded — never prompt text. :func:`find_oversized_fields` is the
mechanical check (see ``tests/test_athenaeum_witness_ledger.py``).

**Chain.** ``line_hash = sha256(canonical_json(line_with_sig))``; ``prev``
is the previous line's ``line_hash``; the genesis ``prev`` (the very first
v2 line) is :func:`athenaeum_witness.canon.genesis_prev` of the ``ledger_id``.
``sig`` covers ``canon.signing_input("line", line_without_sig)`` (including
``prev``).

**Ledger identity.** ``ledger_id`` is 128 random bits (32 lowercase hex),
created with an exclusive create on first write and stored in the
``ledger_id`` file beside the partitions, so it is unique across machines
(it was a hash of the directory path in v1).
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from athenaeum_witness import __version__, canon

# Windows opens an os.open() descriptor in text mode unless O_BINARY is
# given, which turns every b"\n" written into b"\r\n".
_O_BINARY = getattr(os, "O_BINARY", 0)

__all__ = [
    "SCHEMA_VERSION",
    "LEDGER_ID_FILENAME",
    "LEGACY_STATUS",
    "Host",
    "read_ledger_id",
    "ensure_ledger_id",
    "KINDS",
    "TURN_ONLY_FIELDS",
    "Segment",
    "KeyInfo",
    "KeyProviderLike",
    "KeyUnavailable",
    "WitnessLine",
    "ChainVerification",
    "append_line",
    "try_append_line",
    "LedgerLocked",
    "HOOK_LOCK_TIMEOUT",
    "find_oversized_fields",
    "signed_payload",
    "list_partitions",
    "protected_paths",
    "cleared_paths",
    "clear_append_only_protection",
    "clear_append_only_protection_under",
]

SCHEMA_VERSION = 2

#: Name of the file, beside the partitions, that holds the ledger id.
LEDGER_ID_FILENAME = "ledger_id"

#: Reported status of a v1 line: read, not verified, never migrated.
LEGACY_STATUS = "unsigned-legacy"

_LEDGER_ID_RE = re.compile(r"^[0-9a-f]{32}$")

KINDS: frozenset[str] = frozenset(
    {"turn", "session-close", "anchor", "key-rotate", "gap", "session-cert"}
)

TURN_ONLY_FIELDS: frozenset[str] = frozenset(
    {
        "session",
        "turn",
        "prompt_id",
        "prompt_kind",
        "prompt_digest",
        "raw_digest",
        "prompt_chars",
        "segments",
        "channel",
        "resumed",
        "signals",
    }
)

_SESSION_CLOSE_FIELDS: frozenset[str] = frozenset({"turns", "last_seq", "turns_witnessed"})
_GAP_FIELDS: frozenset[str] = frozenset({"reason"})

_PARTITION_RE = re.compile(r"^\d{4}-\d{2}\.jsonl$")
_DIGEST_LEN = len("sha256:" + "0" * 64)  # 71

#: Dotted "label field" paths allowed to exceed digest length — short,
#: enumerated, bounded-cardinality strings, never free text. Anything else
#: longer than a digest is presumed to be (or to risk leaking) prompt text.
_LABEL_FIELD_PATHS: frozenset[str] = frozenset(
    {
        "ledger_id",
        "kind",
        "ts",
        "harness",
        "harness_version",
        "host.app",
        "host.version",
        "hook_version",
        "session",
        "prompt_id",
        "prompt_kind",
        "channel",
        "reason",
        "sig",  # a signature is opaque bytes, not text, but can exceed 71 chars
        # The session certificate: embedded in turn lines as `key.cert`, and
        # carried as `cert` by a `session-cert` line. Its signature is opaque
        # bytes and its session id is the same label as the line's `session`.
        "key.cert.sig",
        "key.cert.session",
        "cert.sig",
        "cert.session",
        "key.id",
        "key.alg",
        "key.strength",
        "key.error",
        "ledger_meta.protection",
        "ledger_meta.detail",
    }
)


# ---------------------------------------------------------------------------
# Locking — POSIX fcntl.flock, Windows msvcrt.locking (mock-tested)
# ---------------------------------------------------------------------------


def _lock_exclusive(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)


def _unlock_exclusive(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        with contextlib.suppress(OSError):
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


def _try_lock_exclusive(fd: int) -> bool:
    """Non-blocking :func:`_lock_exclusive`: ``True`` when the lock was
    taken, ``False`` when another descriptor holds it."""
    if sys.platform == "win32":
        import msvcrt

        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


#: Seconds the per-prompt hook waits for ``ledger.lock`` before it skips the
#: witness line. A witness must never block a prompt, and an
#: append holds the lock only for a tail read, one write and an fsync, so a
#: wait this long means a stuck holder, not ordinary contention.
HOOK_LOCK_TIMEOUT = 2.0

_LOCK_POLL_INTERVAL = 0.02


class LedgerLocked(TimeoutError):
    """``ledger.lock`` could not be taken within the caller's deadline."""


@contextlib.contextmanager
def _exclusive_lock(lock_path: Path, timeout: float | None = None) -> Iterator[None]:
    """Hold an exclusive lock on *lock_path* for the duration of the block.

    Required because concurrent sessions append to one chain (unlike
    ``athenaeum.store.append_line_durable``'s single-appender assumption) —
    see ``tests/test_athenaeum_witness_ledger.py``'s eight-concurrent-appenders
    test.

    ``timeout=None`` waits indefinitely. Otherwise the lock is polled
    without blocking until *timeout* seconds have passed, and
    :class:`LedgerLocked` is raised if it was never taken.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | _O_BINARY, 0o644)
    try:
        if timeout is None:
            _lock_exclusive(fd)
        else:
            deadline = time.monotonic() + timeout
            while not _try_lock_exclusive(fd):
                if time.monotonic() >= deadline:
                    raise LedgerLocked(f"{lock_path} not acquired within {timeout:g}s")
                time.sleep(_LOCK_POLL_INTERVAL)
    except BaseException:
        os.close(fd)
        raise
    try:
        yield
    finally:
        _unlock_exclusive(fd)
        os.close(fd)


# ---------------------------------------------------------------------------
# Directory resolution
# ---------------------------------------------------------------------------


def _resolve_ledger_dir(
    harness: str, *, override: str | os.PathLike[str] | None = None
) -> Path:
    """Resolve the ledger directory for *harness*.

    Precedence: ``override`` argument (if given) > ``ATHENAEUM_WITNESS_DIR`` env
    (a full override — already the harness-specific directory, like
    ``ATHENAEUM_CACHE_DIR``'s own full-override precedent in
    ``athenaeum.config.resolve_cache_dir``) > ``$XDG_STATE_HOME/athenaeum-witness/
    <harness>`` > ``$HOME/.local/state/athenaeum-witness/<harness>``.

    Builds every path from :data:`os.environ` / :meth:`pathlib.Path.home`,
    never from a hardcoded machine-specific home-directory literal (the
    public-safe-lint gate rejects exactly that shape, including in test
    fixtures).
    """
    if override is not None:
        return Path(override).expanduser()
    env_dir = os.environ.get("ATHENAEUM_WITNESS_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    xdg_state = os.environ.get("XDG_STATE_HOME")
    if xdg_state:
        base = Path(xdg_state).expanduser()
    else:
        base = Path.home() / ".local" / "state"
    return base / "athenaeum-witness" / harness


# ---------------------------------------------------------------------------
# Segment / KeyInfo
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Segment:
    """One typed/pasted/slash-args span within a turn's prompt text."""

    kind: str  # "typed" | "pasted" | "slash-args"
    start: int
    end: int
    digest: str
    paste_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "start": self.start,
            "end": self.end,
            "digest": self.digest,
        }
        if self.paste_id is not None:
            out["paste_id"] = self.paste_id
        return out

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Segment:
        return cls(
            kind=str(d.get("kind", "")),
            start=int(d.get("start", 0)),
            end=int(d.get("end", 0)),
            digest=str(d.get("digest", "")),
            paste_id=d.get("paste_id"),
        )


@dataclass(frozen=True)
class Host:
    """``host {app, version}`` -- the application that produced the line
    (replaces v1's ``harness`` / ``harness_version``)."""

    app: str = ""
    version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"app": self.app, "version": self.version}

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Host:
        return cls(app=str(d.get("app", "")), version=str(d.get("version", "")))


@dataclass(frozen=True)
class KeyInfo:
    """``key.{id, alg, strength, presence}`` — see the signing layer.

    ``strength: "none"`` (the default) is what a line written with no key
    provider carries; ``sig`` is omitted entirely in that case.
    """

    id: str | None = None
    alg: str | None = None
    strength: str = "none"
    presence: bool = False
    error: str | None = None
    #: ``key.cert``: the session certificate (see ``docs/format.md``), set by
    #: the caller of :func:`append_line` and carried through unchanged.
    cert: Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "alg": self.alg,
            "strength": self.strength,
            "presence": self.presence,
        }
        if self.error is not None:
            out["error"] = self.error
        if self.cert is not None:
            out["cert"] = dict(self.cert)
        return out

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> KeyInfo:
        return cls(
            id=d.get("id"),
            alg=d.get("alg"),
            strength=str(d.get("strength", "none")),
            presence=bool(d.get("presence", False)),
            error=d.get("error"),
            cert=d.get("cert"),
        )


@runtime_checkable
class KeyProviderLike(Protocol):
    """The signing seam the signing layer implements. Duck-typed on purpose —
    any object with this shape works, whichever module defines it."""

    def key_id(self) -> str: ...

    def algorithm(self) -> str: ...

    def strength(self) -> str: ...

    def presence_required(self) -> bool: ...

    def sign(self, payload: bytes) -> bytes: ...


class KeyUnavailable(Exception):
    """Raised by a :class:`KeyProviderLike` when it cannot sign right now."""


# ---------------------------------------------------------------------------
# WitnessLine
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WitnessLine:
    """A parsed (or about-to-be-written) line of the witness ledger.

    This is an ergonomic, typed VIEW. It is not the integrity-critical
    representation — :func:`_verify_chain` recomputes hashes over the raw
    parsed JSON object exactly as read from disk, never through this
    dataclass, so an unrecognized future field can never silently change
    what a line hashes to from this class's point of view. ``extra`` holds
    every field this dataclass does not itself model (e.g. an
    ``anchor``/``key-rotate`` payload), so round-tripping through
    :meth:`from_dict` / :meth:`to_dict` is still lossless for display.

    :meth:`line_hash` is a convenience for a line you just built (its
    ``to_dict()`` output is exactly what will be — or was — written); it is
    NOT guaranteed byte-stable for an arbitrary line parsed off disk whose
    ``extra`` fields were written in a different key order than this class
    reconstructs them in. Use :func:`_verify_chain` for integrity checks.
    """

    v: int
    ledger_id: str
    seq: int
    kind: str
    ts: str
    host: Host
    hook_version: str
    prev: str
    key: KeyInfo = field(default_factory=KeyInfo)
    sig: str | None = None
    session: str | None = None
    turn: int | None = None
    prompt_id: str | None = None
    prompt_kind: str | None = None
    prompt_digest: str | None = None
    raw_digest: str | None = None
    prompt_chars: int | None = None
    segments: tuple[Segment, ...] = ()
    channel: str | None = None
    resumed: bool | None = None
    signals: Mapping[str, Any] = field(default_factory=dict)
    turns: int | None = None
    last_seq: int | None = None
    turns_witnessed: int | None = None
    reason: str | None = None
    ledger_meta: Mapping[str, Any] | None = None
    #: Reserved: a verifier that does not evaluate it reports ``not-evaluated``.
    presence: Mapping[str, Any] | None = None
    extra: Mapping[str, Any] = field(default_factory=dict)

    @property
    def legacy(self) -> bool:
        """``True`` for a v1 line: unsigned legacy, read but never verified."""
        return self.v < SCHEMA_VERSION

    @property
    def status(self) -> str:
        """``"unsigned-legacy"`` for a v1 line, else ``"v2"``."""
        return LEGACY_STATUS if self.legacy else "v2"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "v": self.v,
            "ledger_id": self.ledger_id,
            "seq": self.seq,
            "kind": self.kind,
            "ts": self.ts,
            "hook_version": self.hook_version,
            "prev": self.prev,
            "key": self.key.to_dict(),
        }
        if not self.legacy:
            out["host"] = self.host.to_dict()
        if self.kind == "turn":
            out["session"] = self.session
            out["turn"] = self.turn
            out["prompt_id"] = self.prompt_id
            out["prompt_kind"] = self.prompt_kind
            out["prompt_digest"] = self.prompt_digest
            out["raw_digest"] = self.raw_digest
            out["prompt_chars"] = self.prompt_chars
            out["segments"] = [s.to_dict() for s in self.segments]
            out["channel"] = self.channel
            out["resumed"] = self.resumed
            out["signals"] = dict(self.signals)
        elif self.kind == "session-close":
            out["session"] = self.session
            out["turns"] = self.turns
            out["last_seq"] = self.last_seq
            out["turns_witnessed"] = self.turns_witnessed
        elif self.kind == "gap":
            out["reason"] = self.reason
        elif self.kind == "anchor" and self.session is not None:
            out["session"] = self.session
        if self.ledger_meta is not None:
            out["ledger_meta"] = dict(self.ledger_meta)
        if self.presence is not None:
            out["presence"] = dict(self.presence)
        out.update(self.extra)
        if self.sig is not None:
            out["sig"] = self.sig
        return out

    def line_hash(self) -> str:
        return _recompute_line_hash(self.to_dict())

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> WitnessLine:
        known = {
            "v",
            "ledger_id",
            "seq",
            "kind",
            "ts",
            "host",
            "hook_version",
            "prev",
            "key",
            "sig",
            "session",
            "turn",
            "prompt_id",
            "prompt_kind",
            "prompt_digest",
            "raw_digest",
            "prompt_chars",
            "segments",
            "channel",
            "resumed",
            "signals",
            "turns",
            "last_seq",
            "turns_witnessed",
            "reason",
            "ledger_meta",
            "presence",
        }
        # v1 lines keep `harness`/`harness_version` in `extra` so that
        # to_dict() reproduces them; `host` is derived for display.
        extra = {k: v for k, v in d.items() if k not in known}
        raw_v = d.get("v", 1)  # a line with no `v` predates v2
        if not isinstance(raw_v, int) or isinstance(raw_v, bool):
            raise ValueError(f"v must be an integer, got {type(raw_v).__name__}")
        v = raw_v
        if isinstance(d.get("host"), Mapping):
            host = Host.from_dict(d["host"])
        else:
            host = Host(str(d.get("harness", "")), str(d.get("harness_version", "")))
        segments_raw = d.get("segments") or []
        return cls(
            v=v,
            ledger_id=str(d.get("ledger_id", "")),
            seq=int(d.get("seq", 0)),
            kind=str(d.get("kind", "")),
            ts=str(d.get("ts", "")),
            host=host,
            hook_version=str(d.get("hook_version", "")),
            prev=str(d.get("prev", "")),
            key=KeyInfo.from_dict(d.get("key") or {}),
            sig=d.get("sig"),
            session=d.get("session"),
            turn=d.get("turn"),
            prompt_id=d.get("prompt_id"),
            prompt_kind=d.get("prompt_kind"),
            prompt_digest=d.get("prompt_digest"),
            raw_digest=d.get("raw_digest"),
            prompt_chars=d.get("prompt_chars"),
            segments=tuple(Segment.from_dict(s) for s in segments_raw),
            channel=d.get("channel"),
            resumed=d.get("resumed"),
            signals=dict(d.get("signals") or {}),
            turns=d.get("turns"),
            last_seq=d.get("last_seq"),
            turns_witnessed=d.get("turns_witnessed"),
            reason=d.get("reason"),
            ledger_meta=d.get("ledger_meta"),
            presence=d.get("presence"),
            extra=extra,
        )


# ---------------------------------------------------------------------------
# No-prompt-text schema check
# ---------------------------------------------------------------------------


def find_oversized_fields(line: Mapping[str, Any], *, _path: str = "") -> list[str]:
    """Return the dotted paths of every string field longer than a digest
    (71 chars, ``"sha256:" + 64 hex``) that is not an enumerated label field.

    Walks dicts and lists recursively. List items are checked under the same
    parent path (e.g. ``segments`` items share the ``segments`` path) so a
    stray long string in any position is caught, not just index 0.
    """
    hits: list[str] = []
    for key, value in line.items():
        path = f"{_path}.{key}" if _path else key
        if isinstance(value, str):
            if len(value) > _DIGEST_LEN and path not in _LABEL_FIELD_PATHS:
                hits.append(path)
        elif isinstance(value, Mapping):
            hits.extend(find_oversized_fields(value, _path=path))
        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, Mapping):
                    hits.extend(find_oversized_fields(item, _path=path))
                elif (
                    isinstance(item, str)
                    and len(item) > _DIGEST_LEN
                    and path not in _LABEL_FIELD_PATHS
                ):
                    hits.append(path)
    return hits


# ---------------------------------------------------------------------------
# Hashing helpers
# ---------------------------------------------------------------------------


def _genesis_prev_v1(ledger_id: str) -> str:
    """The v1 genesis ``prev`` -- kept only to check legacy lines."""
    return "sha256:" + hashlib.sha256(
        b"promptwitness-genesis\x00" + ledger_id.encode("utf-8")
    ).hexdigest()


def _lax_json(raw: Mapping[str, Any]) -> bytes:
    """The v1 encoding: sorted keys and fixed separators, with no value checks."""
    import json

    return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _is_strictly_encodable(raw: Mapping[str, Any]) -> bool:
    try:
        canon.canonical_json(raw)
    except (ValueError, TypeError):
        return False
    return True


def _recompute_line_hash(raw: Mapping[str, Any]) -> str:
    """``line_hash`` of a line read back from disk.

    Read-back data is untrusted and may hold values the v2 encoding refuses
    (a float, an out-of-range integer). Such a line must not crash a reader:
    it is hashed with the lax v1 encoding instead. For a v1 line that is
    exactly the hash its writer computed. A v2 writer never produces such a
    line, so for v2 the result chains to nothing honest and
    :func:`_verify_chain` reports the line as a break.
    """
    try:
        body = canon.canonical_json(raw)
    except (ValueError, TypeError):
        body = _lax_json(raw)
    return "sha256:" + hashlib.sha256(body).hexdigest()


def _is_legacy_raw(raw: Mapping[str, Any]) -> bool:
    v = raw.get("v")
    return not (isinstance(v, int) and not isinstance(v, bool) and v >= SCHEMA_VERSION)


def read_ledger_id(ledger_dir: str | os.PathLike[str]) -> str | None:
    """The ledger id stored in *ledger_dir*, or ``None`` when the directory
    has none yet (a fresh or v1-only ledger). Raises :class:`ValueError` when
    the file exists but does not hold 32 lowercase hex characters."""
    try:
        text = (Path(ledger_dir) / LEDGER_ID_FILENAME).read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    value = text.strip()
    if not value:
        return None  # created but not yet written by a racing writer
    if not _LEDGER_ID_RE.match(value):
        raise ValueError(f"{LEDGER_ID_FILENAME} in {ledger_dir} is not 32 lowercase hex characters")
    return value


def _get_or_create_ledger_id(ledger_dir: Path) -> str:
    """Return the ledger id, creating it on first use.

    Creation is an exclusive create (``O_EXCL``): of several racing writers
    exactly one creates the file, and the rest read the winner's value.
    """
    existing = read_ledger_id(ledger_dir)
    if existing is not None:
        return existing
    candidate = secrets.token_hex(16)
    path = ledger_dir / LEDGER_ID_FILENAME
    # Write the full value to a private temporary file, then hard-link it into
    # place. ``os.link`` fails if the target exists, so this is an exclusive
    # create that never exposes a partly written file to another reader.
    tmp = ledger_dir / f".{LEDGER_ID_FILENAME}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_BINARY, 0o644)
    try:
        try:
            os.write(fd, (candidate + "\n").encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, path)
        except FileExistsError:
            winner = read_ledger_id(ledger_dir)
            if winner is not None:
                return winner
            # An empty file: left by an interrupted writer from before ids
            # were linked into place. Callers hold the ledger lock, so no
            # live writer owns it; replace it.
            os.replace(tmp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
    return candidate


def ensure_ledger_id(ledger_dir: str | os.PathLike[str]) -> str:
    """The ledger id of *ledger_dir*, created (exclusively) on first use.

    Call without holding ``ledger.lock``. An existing id is returned without
    locking. Creation takes ``ledger.lock`` (bounded by
    :data:`HOOK_LOCK_TIMEOUT`), because replacing an empty id file left by an
    interrupted writer is safe only while no other writer can be creating it.
    """
    path = Path(ledger_dir)
    path.mkdir(parents=True, exist_ok=True)
    existing = read_ledger_id(path)
    if existing is not None:
        return existing
    with _exclusive_lock(path / "ledger.lock", timeout=HOOK_LOCK_TIMEOUT):
        return _get_or_create_ledger_id(path)


def _now_iso_ms(when: datetime | None = None) -> str:
    dt = when if when is not None else datetime.now(timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _partition_name_for(ts: str) -> str:
    return ts[:7] + ".jsonl"


# ---------------------------------------------------------------------------
# Append-only protection (best effort; defence against accidents, not the
# model — see README.md's security boundary)
# ---------------------------------------------------------------------------


# What this process has asked the OS to do about each path's append-only
# protection: ``True`` once it asked to protect, ``False`` once it asked to
# clear. A path absent from the mapping is one this process never touched --
# which is NOT the same as an unprotected one, because a ledger written by a
# child process was registered in that child's mapping and died with it.
#
# Both directions are recorded on the *attempt*, not on success, and that is
# load-bearing. On macOS ``chflags uappnd`` succeeds for an
# ordinary user, so the flag really is set and really does block deleting the
# file. On Linux ``chattr +a`` needs ``CAP_LINUX_IMMUTABLE``, which an ordinary
# CI or dev process does not hold, so the same call fails and nothing is
# protected -- and ``chattr -a`` fails identically. A success-only mapping
# would therefore be empty on the Linux CI runner and could not back a guard
# that has to run there, and a success-only clear would report every Linux
# caller as leaking something it had in fact done everything available to
# release. Intent is identical on every platform; kernel effect is not.
_PROTECTION_STATE: dict[Path, bool] = {}
_PROTECTION_STATE_LOCK = threading.Lock()


def _protection_commands(action: str) -> tuple[list[str], str] | None:
    """The argv prefix and label for *action* (``"set"``/``"clear"``) on this
    platform, or ``None`` where no append-only mechanism exists."""
    if sys.platform == "darwin":
        return (["chflags", "uappnd" if action == "set" else "nouappnd"], "chflags")
    if sys.platform.startswith("linux"):
        return (["chattr", "+a" if action == "set" else "-a"], "chattr")
    return None


def _apply_append_only_protection(path: Path) -> dict[str, Any]:
    commands = _protection_commands("set")
    if commands is None:
        return {
            "protection": "unsupported",
            "detail": f"no append-only mechanism for {sys.platform!r}",
        }
    prefix, label = commands
    with _PROTECTION_STATE_LOCK:
        _PROTECTION_STATE[path] = True
    try:
        result = subprocess.run(
            [*prefix, str(path)], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"protection": f"{label}:failed", "detail": str(exc)}
    if result.returncode == 0:
        return {"protection": f"{label}:applied"}
    detail = (result.stderr or result.stdout).strip()[:200]
    return {"protection": f"{label}:failed", "detail": detail}


def protected_paths() -> frozenset[Path]:
    """Every path :func:`append_line` has asked the OS to protect append-only
    in this process and that no caller has cleared yet.

    Intended for teardown and for leak guards: an append-only ledger partition
    cannot be *deleted* on a host that enforces the flag, so a throwaway ledger
    whose protection is never cleared leaves an undeletable directory behind.
    Because entries are recorded on the attempt rather than on
    kernel success — see ``_PROTECTION_STATE`` — this set is identical on a Linux
    runner that cannot enforce the flag and a macOS host that can, which is what
    lets one portable check cover both.
    """
    with _PROTECTION_STATE_LOCK:
        return frozenset(path for path, protected in _PROTECTION_STATE.items() if protected)


def cleared_paths() -> frozenset[Path]:
    """Every path this process has asked the OS to clear append-only protection
    from, whether or not it was ever protected here.

    The counterpart to :func:`protected_paths`, for a leak guard that must
    distinguish "nobody ever released this" from "a caller released it directly
    rather than leaving it for a teardown hook to find". Both are needed because
    a caller that tampers with a ledger on purpose has to clear the flag inside
    the test body, before the rewrite -- so by teardown there is nothing left in
    :func:`protected_paths` to see, and only this set records that it happened.
    """
    with _PROTECTION_STATE_LOCK:
        return frozenset(path for path, protected in _PROTECTION_STATE.items() if not protected)


def clear_append_only_protection(path: Path) -> bool:
    """Clear the append-only protection :func:`append_line` applied to *path*,
    and drop it from :func:`protected_paths`.

    Returns whether the clear command reported success — ``True`` also when
    there was nothing to do (an unsupported platform, or *path* already gone),
    because in both cases the file is not append-only afterwards.

    *path* leaves :func:`protected_paths` either way. The registry records what
    this library has been *asked* to unprotect, so that a caller which did
    everything available to it is not reported as a leak on a host where the
    clear itself cannot succeed — the mirror of why protection is registered on
    the attempt. Best-effort and silent by construction: a missing
    ``chattr``/``chflags`` binary must never raise into a teardown path.
    """
    with _PROTECTION_STATE_LOCK:
        _PROTECTION_STATE[path] = False
    commands = _protection_commands("clear")
    if commands is None:
        return True
    prefix, _label = commands
    if not path.exists():
        return True
    try:
        result = subprocess.run(
            [*prefix, str(path)], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def clear_append_only_protection_under(root: Path) -> int:
    """Clear append-only protection from every file under *root*, returning how
    many files were visited.

    :func:`clear_append_only_protection` is the precise tool and should be
    preferred; this one exists for the case the registry provably cannot cover —
    a ledger written by a **child process**, whose protected paths were recorded
    in that process's registry and died with it. Walking the tree is the only
    way the parent can unprotect those before removing *root*.

    Best-effort and silent, for the same reason: the caller's own
    ``shutil.rmtree(..., ignore_errors=True)`` is the actual safety net.
    """
    visited = 0
    if not root.exists():
        return visited
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        visited += 1
        clear_append_only_protection(path)
    return visited


# ---------------------------------------------------------------------------
# Raw tolerant reading
# ---------------------------------------------------------------------------


def _existing_partitions(ledger_dir: Path) -> list[str]:
    if not ledger_dir.is_dir():
        return []
    return sorted(p.name for p in ledger_dir.glob("*.jsonl") if _PARTITION_RE.match(p.name))


def list_partitions(ledger_dir: str | os.PathLike[str]) -> list[str]:
    """Sorted partition filenames (``<YYYY-MM>.jsonl``) actually present
    under *ledger_dir* — the public form of :func:`_existing_partitions`,
    for callers like ``athenaeum_witness.cli``'s ``status`` command."""
    return _existing_partitions(Path(ledger_dir))


def _iter_raw_bytes_lines(raw: bytes) -> Iterator[dict[str, Any]]:
    import json

    for chunk in raw.split(b"\n"):
        if not chunk.strip():
            continue
        try:
            obj = json.loads(chunk.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue  # tolerant reader: skip torn/garbage physical lines
        if isinstance(obj, dict):
            yield obj


def _iter_raw(ledger_dir: Path) -> Iterator[dict[str, Any]]:
    for name in _existing_partitions(ledger_dir):
        raw = (ledger_dir / name).read_bytes()
        yield from _iter_raw_bytes_lines(raw)


def _iter_lines(ledger_dir: str | os.PathLike[str]) -> Iterator[WitnessLine]:
    """Tolerant reader: every well-formed line across all partitions, in
    chain order.

    Skips a physically torn or unparseable line (``_iter_raw_bytes_lines``
    handles that) AND a line that parses as JSON but whose field TYPES are
    not the v1 schema's — ``{"seq": "nope"}``, a string where ``key`` should
    be an object, and so on. :meth:`WitnessLine.from_dict` coerces, so it
    raises on those; a reader over a file that corruption and tampering can
    both reach must degrade to "skip the line", never to a crashed caller
    (:meth:`_LedgerIndex.build` and ``athenaeum-witness status`` are both callers).

    This cannot be used to HIDE a line from verification: :func:`_verify_chain`
    reads the raw dicts, not ``WitnessLine`` objects, so a line skipped here
    is still hashed there and still breaks the chain at its ``seq``.
    """
    for raw in _iter_raw(Path(ledger_dir)):
        try:
            line = WitnessLine.from_dict(raw)
        except (TypeError, ValueError, AttributeError, KeyError):
            continue
        yield line


def _split_tail(raw: bytes) -> tuple[bytes, bytes]:
    """``(well_terminated_region, torn_fragment)``. ``torn_fragment`` is the
    trailing bytes after the last ``\\n`` when *raw* does not itself end in
    ``\\n`` (empty bytes when the tail is clean or *raw* is empty)."""
    if not raw or raw.endswith(b"\n"):
        return raw, b""
    idx = raw.rfind(b"\n")
    if idx == -1:
        return b"", raw
    return raw[: idx + 1], raw[idx + 1 :]


def _scan_last_good(good: bytes) -> tuple[int, str, bool] | tuple[None, None, None]:
    """``(seq, line_hash, is_legacy)`` of the last parseable line, or Nones."""
    lines = [ln for ln in good.split(b"\n") if ln.strip()]
    for chunk in reversed(lines):
        for obj in _iter_raw_bytes_lines(chunk + b"\n"):
            seq = obj.get("seq")
            if isinstance(seq, int):
                return seq, _recompute_line_hash(obj), _is_legacy_raw(obj)
    return None, None, None


# ---------------------------------------------------------------------------
# Append
# ---------------------------------------------------------------------------


#: Field names that are NEVER part of the signed payload. ``sig`` is the
#: primary signature itself; a ``*_sig`` field is a COUNTERSIGNATURE written by
#: an ``extra_signers`` entry (the signing layer's ``prior_sig``), and a
#: ``*_sig_error`` field records that one failed. All three are written AFTER
#: the payload is serialized, so none can be inside it.
#:
#: Excluding countersignatures is the normal shape -- the primary key signs the
#: CONTENT, and a countersignature is additional; covering each other is
#: circular. What matters is that the sign side and the verify side agree, and
#: they did not: the appender excluded ``prior_sig`` by construction (it did
#: not exist yet) while ``_verify_chain`` rebuilt the payload dropping only
#: ``sig``, so a perfectly valid ``key-rotate`` line's own signature could
#: never verify. Every side now goes through :func:`signed_payload`, so the rule
#: lives in exactly one place and cannot drift again.
_COUNTERSIG_SUFFIXES = ("_sig", "_sig_error")


def _is_signature_field(name: str) -> bool:
    return name == "sig" or name.endswith(_COUNTERSIG_SUFFIXES)


def signed_payload(line: Mapping[str, Any]) -> bytes:
    """The exact bytes a signature over *line* covers.

    For a v2 line, ``canon.signing_input(kind, line_without_sig)`` with kind
    ``"key-rotate"`` for a ``key-rotate`` line and ``"line"`` for every other;
    for a v1 line, the bare ``canonical_json(line_without_sig)`` it was always
    signed over. "Without sig" means without the primary signature and without any
    countersignature -- see :data:`_COUNTERSIG_SUFFIXES`.
    """
    body = {k: v for k, v in line.items() if not _is_signature_field(k)}
    if _is_legacy_raw(line):
        return canon.canonical_json(body)
    kind = "key-rotate" if line.get("kind") == "key-rotate" else "line"
    return canon.signing_input(kind, body)


def _run_sign_with_timeout(
    key_provider: KeyProviderLike, payload: bytes, timeout: float
) -> bytes:
    """``key_provider.sign(payload)``, abandoned after *timeout* seconds.

    Deliberately a bare DAEMON thread rather than a ``ThreadPoolExecutor``:
    the executor's context manager calls ``shutdown(wait=True)`` on the way
    out, so a timeout would raise and then BLOCK until the slow signer
    returned anyway — with the ledger lock still held, which is the one
    thing the timeout exists to prevent (a hook must never wait on a key).
    ``shutdown(wait=False, cancel_futures=True)`` would fix the blocking but
    not the exit: a pool's worker threads are non-daemon and the interpreter
    joins them at shutdown, so a hung signer would hold up the hook process
    on its way out instead. A daemon thread is abandoned on both paths.

    Abandoning a thread mid-``sign`` is safe here because the signer is
    handed an immutable ``bytes`` payload and its return value is dropped;
    nothing it can still do is observable. Signing is not retried — the
    caller degrades the line to unsigned.
    """
    result: list[bytes] = []
    failure: list[BaseException] = []
    done = threading.Event()

    def _sign() -> None:
        try:
            result.append(key_provider.sign(payload))
        except BaseException as exc:  # noqa: BLE001 - re-raised on the caller's thread
            failure.append(exc)
        finally:
            done.set()

    threading.Thread(target=_sign, name="athenaeum-witness-sign", daemon=True).start()
    if not done.wait(timeout):
        raise TimeoutError(f"signing exceeded {timeout}s")
    if failure:
        raise failure[0]
    return result[0]


def _apply_key_and_sig(
    line: dict[str, Any],
    key_provider: KeyProviderLike | None,
    timeout: float,
    extra_signers: Mapping[str, KeyProviderLike] | None = None,
    key_cert: Mapping[str, Any] | None = None,
    key_error: str | None = None,
) -> None:
    """Mutate *line* in place: add ``key`` always, ``sig`` only when signed.

    A line written with no key provider carries ``key.strength: "none"`` and
    omits ``sig`` entirely (the initial package AC). A key provider that raises,
    times out, or is otherwise unavailable degrades to the same unsigned
    shape plus ``key.error`` — the append never blocks or fails because
    signing failed (the signing layer's "the hook never blocks" rule).

    The signed payload is ``canonical_json(line_without_sig)``, so ``key`` is
    written into *line* BEFORE the payload is serialized. Signing the
    pre-``key`` dict instead would leave ``key.strength`` outside the
    signature, and a custody claim could then be upgraded (or a key id
    swapped) on an otherwise valid line — the one field the later trust
    graph reads. Nothing forces that ordering: every field the provider
    contributes is knowable without signing (``key_id``/``algorithm``/
    ``strength``/``presence_required`` are plain queries). See
    ``TestSigningSeam::test_sig_covers_the_key_block``.

    *key_cert* is embedded as ``key.cert`` (inside the signed bytes) on a line a
    key provider signs; a line that degrades to unsigned drops it. *key_error*
    is the ``key.error`` of a line written with no provider because the caller
    could not build one.

    *extra_signers* (the signing layer's key-rotate seam — ``None``
    for every caller except :func:`athenaeum_witness.signing.
    append_key_rotate_line`): each ``{field_name: provider}`` entry signs
    the SAME payload the primary key signs (computed once, before ``sig``
    is added) and writes ``line[field_name]``. A failing extra signer never
    blocks the append either — it just omits that field and records
    ``line[f"{field_name}_error"]``, leaving the primary ``key``/``sig``
    untouched.
    """
    if key_provider is None:
        line["key"] = KeyInfo(error=key_error).to_dict()
        return
    try:
        key_info = KeyInfo(
            id=key_provider.key_id(),
            alg=key_provider.algorithm(),
            strength=key_provider.strength(),
            presence=key_provider.presence_required(),
            cert=key_cert,
        )
        line["key"] = key_info.to_dict()
        payload = signed_payload(line)
        sig_bytes = _run_sign_with_timeout(key_provider, payload, timeout)
        import base64

        line["sig"] = base64.b64encode(sig_bytes).decode("ascii")
    except Exception as exc:  # noqa: BLE001 - signing must never block an append
        line["key"] = KeyInfo(strength="none", error=type(exc).__name__).to_dict()
        line.pop("sig", None)
        return
    for field_name, extra_provider in (extra_signers or {}).items():
        import base64

        try:
            extra_sig_bytes = _run_sign_with_timeout(extra_provider, payload, timeout)
            line[field_name] = base64.b64encode(extra_sig_bytes).decode("ascii")
        except Exception as exc:  # noqa: BLE001 - an extra signer never blocks either
            line.pop(field_name, None)
            line[f"{field_name}_error"] = type(exc).__name__


def _write_line_bytes(path: Path, line: Mapping[str, Any]) -> None:
    payload = canon.canonical_json(line) + b"\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | _O_BINARY, 0o644)
    try:
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)


def _ensure_trailing_newline(path: Path) -> None:
    fd = os.open(path, os.O_APPEND | os.O_WRONLY | _O_BINARY)
    try:
        os.write(fd, b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass
class _TailState:
    last_seq: int
    last_hash: str
    is_genesis: bool  # True iff no line has ever existed before this point


def _tail_state_before(ledger_dir: Path, ledger_id: str, before_name: str) -> _TailState:
    """Chain state immediately before partition *before_name* would start,
    repairing a torn tail on the latest existing partition at or before it.

    A v1 (legacy) last line is not chained onto: the v2 chain starts at the
    v2 genesis of *ledger_id* with ``seq`` 1, and v1 lines are left as they
    are.
    """
    genesis = canon.genesis_prev(ledger_id)
    existing = [n for n in _existing_partitions(ledger_dir) if n <= before_name]
    if not existing:
        return _TailState(0, genesis, True)
    latest_name = max(existing)
    latest_path = ledger_dir / latest_name
    raw = latest_path.read_bytes()
    good, torn = _split_tail(raw)
    last_seq, last_hash, legacy = _scan_last_good(good)
    is_genesis = last_seq is None
    if last_seq is None:
        earlier = [n for n in existing if n < latest_name]
        if earlier:
            prev_path = ledger_dir / max(earlier)
            prev_raw = prev_path.read_bytes()
            prev_good, _prev_torn = _split_tail(prev_raw)
            last_seq, last_hash, legacy = _scan_last_good(prev_good)
            is_genesis = last_seq is None
        if last_seq is None:
            last_seq, last_hash, legacy = 0, genesis, False
    assert last_hash is not None
    if legacy:
        last_seq, last_hash = 0, genesis
    if torn:
        _ensure_trailing_newline(latest_path)
        gap_line: dict[str, Any] = {
            "v": SCHEMA_VERSION,
            "ledger_id": ledger_id,
            "seq": last_seq + 1,
            "kind": "gap",
            "ts": _now_iso_ms(),
            "host": Host(app="athenaeum-witness").to_dict(),
            "hook_version": f"athenaeum-witness {__version__}",
            "prev": last_hash,
            "reason": "torn-tail",
        }
        if is_genesis:
            gap_line["ledger_meta"] = _apply_append_only_protection(latest_path)
        _apply_key_and_sig(gap_line, None, 2.0)
        _write_line_bytes(latest_path, gap_line)
        return _TailState(gap_line["seq"], _recompute_line_hash(gap_line), False)
    return _TailState(last_seq, last_hash, is_genesis)


def append_line(
    ledger_dir: str | os.PathLike[str],
    *,
    kind: str,
    host_app: str,
    host_version: str,
    hook_version: str,
    ts: str | None = None,
    key_provider: KeyProviderLike | None = None,
    sign_timeout: float = 2.0,
    session: str | None = None,
    turn: int | None = None,
    prompt_id: str | None = None,
    prompt_kind: str | None = None,
    prompt_digest: str | None = None,
    raw_digest: str | None = None,
    prompt_chars: int | None = None,
    segments: Sequence[Segment] | None = None,
    channel: str | None = None,
    resumed: bool | None = None,
    signals: Mapping[str, Any] | None = None,
    turns: int | None = None,
    last_seq: int | None = None,
    turns_witnessed: int | None = None,
    reason: str | None = None,
    extra: Mapping[str, Any] | None = None,
    extra_signers: Mapping[str, KeyProviderLike] | None = None,
    key_cert: Mapping[str, Any] | None = None,
    key_error: str | None = None,
    lock_timeout: float | None = None,
) -> WitnessLine:
    """Append one witness line to the ledger under *ledger_dir*.

    Takes an exclusive lock on ``ledger.lock`` for the duration of the call
    (read tail, write, fsync) because concurrent sessions append to one
    chain. A torn tail on the current (or, failing that, the immediately
    preceding) partition is repaired first — terminated with ``\\n``, then
    bridged by a ``gap`` line — and this append always chains onto that
    repaired state, never onto a torn line.

    Raises :class:`ValueError` for an unknown *kind*, or for a field that
    belongs to a different ``kind`` than the one given (turn-only fields on
    a non-turn line, etc.) — the schema's "fields are omitted on non-turn
    lines" rule is enforced, not merely documented.

    *extra_signers*: additional ``{field_name: provider}``
    signatures over the same payload *key_provider* signs — see
    :func:`athenaeum_witness.signing.append_key_rotate_line`, the only caller
    that passes this. ``None`` for every other caller, with zero behaviour
    change.

    *key_cert*: the session certificate to embed as ``key.cert``; *key_error*:
    the ``key.error`` to record when *key_provider* is ``None`` because signing
    could not be set up. See :func:`_apply_key_and_sig`.

    *lock_timeout*: ``None`` (the default) waits for ``ledger.lock``
    indefinitely; a number of seconds raises :class:`LedgerLocked`, with
    nothing written, if the lock is not taken in time. See
    :func:`try_append_line` for the non-raising form the hook uses.
    """
    if kind not in KINDS:
        raise ValueError(f"unknown ledger line kind {kind!r}; must be one of {sorted(KINDS)}")

    # `session` is deliberately checked separately from the rest of
    # `turn_kwargs` (the Claude Code adapter fix): `WitnessLine.to_dict()` already
    # writes a `session` field for BOTH `kind="turn"` and
    # `kind="session-close"` (a session-close line has to name which session
    # it closes), but bucketing `session` inside `turn_kwargs` unconditionally
    # rejected it on a session-close line before this fix -- the one call
    # shape a `SessionEnd` hook adapter actually needs. An `anchor` line may
    # carry it too, naming the session whose certificate signs it
    # (`athenaeum_witness.api.ANCHOR_SESSION`). `gap`/`key-rotate` still reject
    # it, with the same "turn-only fields" message,
    # so `TestAppendLineValidation::test_rejects_turn_fields_on_non_turn_kind`
    # (a `gap` line) is unaffected.
    turn_kwargs = {
        "turn": turn,
        "prompt_id": prompt_id,
        "prompt_kind": prompt_kind,
        "prompt_digest": prompt_digest,
        "raw_digest": raw_digest,
        "prompt_chars": prompt_chars,
        "segments": segments,
        "channel": channel,
        "resumed": resumed,
        "signals": signals,
    }
    close_kwargs = {"turns": turns, "last_seq": last_seq, "turns_witnessed": turns_witnessed}
    gap_kwargs = {"reason": reason}

    if kind != "turn" and any(v is not None for v in turn_kwargs.values()):
        raise ValueError(f"turn-only fields were given for kind={kind!r}")
    if kind not in ("turn", "session-close", "anchor") and session is not None:
        raise ValueError(f"turn-only fields were given for kind={kind!r}")
    if kind != "session-close" and any(v is not None for v in close_kwargs.values()):
        raise ValueError(f"session-close-only fields were given for kind={kind!r}")
    if kind != "gap" and any(v is not None for v in gap_kwargs.values()):
        raise ValueError(f"gap-only fields were given for kind={kind!r}")

    ledger_dir_p = Path(ledger_dir)
    ledger_dir_p.mkdir(parents=True, exist_ok=True)
    ts_value = ts or _now_iso_ms()
    partition_name = _partition_name_for(ts_value)
    partition_path = ledger_dir_p / partition_name
    lock_path = ledger_dir_p / "ledger.lock"

    with _exclusive_lock(lock_path, timeout=lock_timeout):
        ledger_id = _get_or_create_ledger_id(ledger_dir_p)
        tail = _tail_state_before(ledger_dir_p, ledger_id, partition_name)
        seq = tail.last_seq + 1

        line: dict[str, Any] = {
            "v": SCHEMA_VERSION,
            "ledger_id": ledger_id,
            "seq": seq,
            "kind": kind,
            "ts": ts_value,
            "host": Host(app=host_app, version=host_version).to_dict(),
            "hook_version": hook_version,
            "prev": tail.last_hash,
        }
        if kind == "turn":
            line.update(
                {
                    "session": session,
                    "turn": turn,
                    "prompt_id": prompt_id,
                    "prompt_kind": prompt_kind,
                    "prompt_digest": prompt_digest,
                    "raw_digest": raw_digest,
                    "prompt_chars": prompt_chars,
                    "segments": [s.to_dict() for s in (segments or ())],
                    "channel": channel,
                    "resumed": resumed,
                    "signals": dict(signals or {}),
                }
            )
        elif kind == "session-close":
            line.update(
                {
                    "session": session,
                    "turns": turns,
                    "last_seq": last_seq,
                    "turns_witnessed": turns_witnessed,
                }
            )
        elif kind == "gap":
            line["reason"] = reason
        elif kind == "anchor" and session is not None:
            # Optional on an anchor line: names the signing session whose
            # certificate the line embeds (``athenaeum_witness.api.ANCHOR_SESSION``).
            line["session"] = session

        if extra:
            overlap = set(extra) & set(line)
            if overlap:
                raise ValueError(f"extra fields collide with reserved fields: {sorted(overlap)}")
            line.update(extra)

        canon.canonical_json(line)  # refuse a non-conforming value before any write

        newly_created = not partition_path.exists()
        if tail.is_genesis and newly_created:
            partition_path.touch(exist_ok=True)
            line["ledger_meta"] = _apply_append_only_protection(partition_path)

        _apply_key_and_sig(
            line, key_provider, sign_timeout, extra_signers, key_cert=key_cert, key_error=key_error
        )
        _write_line_bytes(partition_path, line)

    return WitnessLine.from_dict(line)


def try_append_line(
    ledger_dir: str | os.PathLike[str],
    *,
    lock_timeout: float | None = None,
    **fields: Any,
) -> WitnessLine | None:
    """:func:`append_line` with a deadline on ``ledger.lock``: returns
    ``None``, writing nothing and raising nothing, when the lock is not
    taken within *lock_timeout* seconds (default :data:`HOOK_LOCK_TIMEOUT`,
    read at call time). Every other failure still raises.
    *fields* are :func:`append_line`'s keyword arguments.
    """
    timeout = HOOK_LOCK_TIMEOUT if lock_timeout is None else lock_timeout
    try:
        return append_line(ledger_dir, lock_timeout=timeout, **fields)
    except LedgerLocked:
        return None


# ---------------------------------------------------------------------------
# Chain verification
# ---------------------------------------------------------------------------


def _verify_line_signature(
    payload: bytes, signature: bytes, public_key_raw: bytes, algorithm: str
) -> bool:
    """``True`` iff *signature* over *payload* verifies under
    *public_key_raw* -- the one piece of :mod:`athenaeum_witness.signing`'s
    verification logic :func:`_verify_chain` also needs.

    Deliberately NOT a call into :mod:`athenaeum_witness.signing`: that module
    imports :mod:`athenaeum_witness.ledger` (for :class:`KeyInfo` /
    :class:`KeyUnavailable`), so the reverse import would be a cycle. A
    dozen duplicated lines here are cheaper than restructuring either
    module, and this function only ever runs when a caller opts in by
    passing ``public_keys=`` — a ledger with no key provider never imports
    ``cryptography`` at all, exactly as the module docstring promises.

    **Every algorithm any shipped adapter produces must be dispatched
    here, or a VALID line is reported as a FORGED one.** This function
    dispatches ``"ed25519"`` and ``"ecdsa-p256-sha256"`` (the Secure
    Enclave and TPM adapters). An unrecognized algorithm returns ``False`` and a
    registered key then lands in
    :attr:`ChainVerification.invalid_signature_seqs` ("someone edited the
    ledger"), not ``unverified_signed_lines``, so an unsupported algorithm
    must never be left out of this dispatch. Keep it in step with
    :func:`signing.verify_signature`; ``tests/test_athenaeum_witness_secure_enclave.py``
    asserts the end-to-end behaviour through :func:`_verify_chain`.
    """
    if algorithm == "ed25519":
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(public_key_raw).verify(signature, payload)
        except InvalidSignature:
            return False
        except ValueError:
            return False
        return True
    if algorithm == "ecdsa-p256-sha256":
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            return False
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), public_key_raw
            ).verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        except ValueError:
            # Malformed point or signature -- not verifiable.
            return False
        return True
    return False


@dataclass(frozen=True)
class ChainVerification:
    """Result of :func:`_verify_chain`.

    ``first_break_seq`` is the ``seq`` of the first line, in on-disk order,
    whose ``prev`` does not match the recomputed hash of the line
    immediately preceding it in the file. A one-byte mutation of line N
    surfaces here as a break at N+1 (N's own ``prev`` is untouched by the
    mutation); a deleted line surfaces at the ``seq`` of the line that
    physically follows the gap; a reordered pair surfaces at the ``seq`` of
    whichever of the two now appears earlier in the file.

    ``first_break_prev_seq`` is the ``seq`` of whichever line physically
    precedes the break in on-disk order -- the line a content mutation (anything other than ``prev``
    itself) actually lands on, per the "break at N+1" note above. ``None``
    when ``ok`` is ``True``, or when the break is at the very first line in
    the file (a genesis-``prev`` mismatch has no preceding line to name; the
    first line IS the suspect one there, already covered by
    ``first_break_seq`` itself). Computed from on-disk iteration order, not
    from ``seq`` arithmetic (``seq - 1``) -- a deleted line leaves a gap, so
    the physically preceding line's own ``seq`` can differ from
    ``first_break_seq - 1``. A caller that treats ONLY
    ``seq >= first_break_seq`` as suspect exempts exactly the line that
    was actually tampered; ``athenaeum_witness.verify.verify_transcript``
    uses this field to flag that line too.

    **Signature-status fields** (all default to a neutral value when
    *public_keys* is omitted). ``ok``/``first_break_seq``/
    ``lines_checked`` are independent of signature status: a line with an
    invalid signature never breaks ``ok``; only the hash chain does.
    ``signed_lines`` + ``unsigned_lines`` always sum to
    ``lines_checked`` and need no *public_keys* to compute (a line either
    carries a ``sig`` or it does not). ``unverified_signed_lines`` counts a
    signed line whose ``key.id`` is not in *public_keys* (including every
    signed line when *public_keys* is ``None``, the default — "no signature
    checking"). ``invalid_signature_seqs`` lists the
    ``seq`` of every signed line WHOSE key *was* supplied in *public_keys*
    but whose signature does not verify against it.
    """

    ok: bool
    first_break_seq: int | None
    lines_checked: int
    signed_lines: int = 0
    unsigned_lines: int = 0
    unverified_signed_lines: int = 0
    invalid_signature_seqs: tuple[int, ...] = ()
    first_break_prev_seq: int | None = None
    #: v1 lines: read as unsigned legacy. ``signed_lines + unsigned_lines +
    #: legacy_lines == lines_checked``; a legacy line's ``sig`` is never
    #: counted or evaluated.
    legacy_lines: int = 0


def _verify_chain(
    ledger_dir: str | os.PathLike[str],
    *,
    public_keys: Mapping[str, bytes] | None = None,
) -> ChainVerification:
    """Verify the hash chain under *ledger_dir*, and report signature status.

    **Reversible default (recorded for the lane report):** *public_keys*
    defaults to ``None``, meaning "no signature checking" — exactly the
    behaviour this function had before the signing layer. Supplying a
    ``{key_id: raw_public_key_bytes}`` mapping additionally verifies every
    signed line whose ``key.id`` is a key in that mapping; a line whose
    ``key.id`` is absent from it is counted as ``unverified_signed_lines``
    rather than treated as a failure (an unknown key is not evidence of
    tampering — just a line verification was not asked to check). This was
    chosen over requiring a single ``KeyProvider`` (a ledger can rotate
    keys, so more than one public key may be live at once) and over making
    an unverifiable line fail ``ok`` (that would turn "I don't have this
    key" into the same signal as "the chain is broken", which a caller like
    ``athenaeum-witness status`` must be able to tell apart). It is a reversible
    default: additive fields, so a future caller can read
    ``unverified_signed_lines`` and decide for itself whether that counts as
    a problem.

    **Mixed ledgers.** A v1 line is *legacy*: counted in ``legacy_lines``,
    never signature-checked, and chained only to other v1 lines (against the
    v1 genesis). The first v2 line after zero or more v1 lines must carry the
    v2 genesis ``prev`` (:func:`athenaeum_witness.canon.genesis_prev`) -- the v1
    to v2 transition is not a break. A v1 line after a v2 line is.
    """
    first_break: int | None = None
    first_break_prev_seq: int | None = None
    checked = 0
    signed = 0
    unsigned = 0
    unverified = 0
    invalid: list[int] = []
    legacy = 0
    expected_prev: str | None = None
    prev_was_legacy: bool | None = None
    prev_seq: int | None = None
    for raw in _iter_raw(Path(ledger_dir)):
        checked += 1
        is_legacy = _is_legacy_raw(raw)
        if expected_prev is None or (prev_was_legacy and not is_legacy):
            ledger_id = str(raw.get("ledger_id", ""))
            expected_prev = (
                _genesis_prev_v1(ledger_id) if is_legacy else canon.genesis_prev(ledger_id)
            )
        prev_was_legacy = is_legacy
        actual_prev = raw.get("prev")
        raw_seq = raw.get("seq")
        non_canonical_v2 = not is_legacy and not _is_strictly_encodable(raw)
        if (actual_prev != expected_prev or non_canonical_v2) and first_break is None:
            first_break = raw_seq if isinstance(raw_seq, int) else -1
            # The line physically preceding this one in on-disk order --
            # NOT `first_break - 1`, which assumes contiguous `seq` and is
            # wrong across a deleted-line gap. `None` here means this break
            # line is the very first one in the file (no predecessor to
            # name; that line is itself the suspect one, already covered by
            # `first_break_seq`).
            first_break_prev_seq = prev_seq
        expected_prev = _recompute_line_hash(raw)
        if isinstance(raw_seq, int):
            prev_seq = raw_seq

        sig = raw.get("sig")
        if is_legacy:
            legacy += 1
        elif sig is None:
            unsigned += 1
        else:
            signed += 1
            key_block = raw.get("key")
            if not isinstance(key_block, dict):
                # A signed line whose `key` is not an object at all: the
                # ledger file is reachable by corruption and by tampering, so
                # this is untrusted input. It cannot be verified (there is no
                # key id to look up) and it must not raise -- an
                # `AttributeError` here would crash every caller of
                # `_verify_chain` on a one-byte edit, which is the opposite of
                # what a verifier is for. Same reasoning as `_iter_lines`'
                # tolerant skip; it is still counted, and still hashed above,
                # so the chain break is reported either way.
                unverified += 1
                continue
            key_id = key_block.get("id")
            if not public_keys or not isinstance(key_id, str) or key_id not in public_keys:
                unverified += 1
            else:
                payload = signed_payload(raw)
                try:
                    import base64

                    sig_bytes = base64.b64decode(sig)
                except (ValueError, TypeError):
                    seq = raw.get("seq")
                    invalid.append(seq if isinstance(seq, int) else -1)
                    continue
                if not _verify_line_signature(
                    payload, sig_bytes, public_keys[key_id], str(key_block.get("alg") or "")
                ):
                    seq = raw.get("seq")
                    invalid.append(seq if isinstance(seq, int) else -1)

    return ChainVerification(
        ok=first_break is None,
        first_break_seq=first_break,
        lines_checked=checked,
        signed_lines=signed,
        unsigned_lines=unsigned,
        unverified_signed_lines=unverified,
        invalid_signature_seqs=tuple(invalid),
        first_break_prev_seq=first_break_prev_seq,
        legacy_lines=legacy,
    )


# ---------------------------------------------------------------------------
# _LedgerIndex
# ---------------------------------------------------------------------------


class _LedgerIndex:
    """One-pass index over a ledger directory, by ``prompt_id`` and by
    ``(session, prompt_digest)``. Only ``kind == "turn"`` lines are indexed.

    ``chain_verification`` is the
    :func:`_verify_chain` result for the same ledger directory, computed once
    by :meth:`build` and cached here so a caller like
    ``athenaeum_witness.verify.verify_transcript`` -- which receives only this
    index, not the ledger directory itself -- can still tell a line at or
    after a hash-chain break apart from a genuinely witnessed one. ``None``
    only for an index built via the bare constructor rather than
    :meth:`build` (no production caller does this; it exists for tests that
    want an empty index with no disk access at all).
    """

    def __init__(self) -> None:
        self._by_prompt_id: dict[str, list[WitnessLine]] = {}
        self._turn_lines: list[WitnessLine] = []
        self._by_session_digest: dict[tuple[str, str], list[WitnessLine]] = {}
        self.chain_verification: ChainVerification | None = None

    @classmethod
    def build(cls, ledger_dir: str | os.PathLike[str]) -> _LedgerIndex:
        idx = cls()
        for line in _iter_lines(ledger_dir):
            if line.kind != "turn":
                continue
            idx._turn_lines.append(line)
            if line.prompt_id:
                idx._by_prompt_id.setdefault(line.prompt_id, []).append(line)
            if line.session and line.prompt_digest:
                key = (line.session, line.prompt_digest)
                idx._by_session_digest.setdefault(key, []).append(line)
        idx.chain_verification = _verify_chain(ledger_dir)
        return idx

    def by_prompt_id(self, prompt_id: str) -> WitnessLine | None:
        """The LAST line written for *prompt_id*, or ``None``.

        The id is a hint, not a key: the harness hands the hook the previous
        prompt's id when a prompt is typed while a turn is still running, so
        several lines can share one id. Use :meth:`resolve` to pick among
        them by digest.
        """
        lines = self._by_prompt_id.get(prompt_id)
        return lines[-1] if lines else None

    def resolve(
        self, prompt_id: str | None, session: str | None, prompt_digest: str
    ) -> WitnessLine | None:
        """The one lookup rule shared by intake and ``athenaeum-witness verify``.

        * no line for the id (or no id): the first ``(session, prompt_digest)``
          match, else ``None``;
        * exactly one line for the id: that line (an edited prompt still
          reports a digest mismatch downstream);
        * several lines for the id: the first whose ``prompt_digest`` equals
          *prompt_digest*; if none does, the last line.
        """
        lines = self._by_prompt_id.get(prompt_id) if prompt_id else None
        if lines:
            if len(lines) == 1:
                return lines[0]
            for line in lines:
                if line.prompt_digest == prompt_digest:
                    return line
            return lines[-1]
        if session:
            matches = self._by_session_digest.get((session, prompt_digest))
            if matches:
                return matches[0]
        return None

    def by_session_digest(self, session: str, prompt_digest: str) -> list[WitnessLine]:
        return list(self._by_session_digest.get((session, prompt_digest), ()))

    @staticmethod
    def is_witnessable_human(line: WitnessLine) -> bool:
        """``channel == "interactive"`` and ``prompt_kind`` human-countable.

        Headless and bridge channels are never human (design ruling) —
        this is the seam the Claude Code adapter's channel/kind classifier is tested
        against (``_LedgerIndex`` human filter rejects headless/bridge).
        """
        return (
            line.kind == "turn"
            and line.channel == "interactive"
            and line.prompt_kind in ("human", "slash-command")
        )

    def human_lines(self) -> list[WitnessLine]:
        return [line for line in self._turn_lines if self.is_witnessable_human(line)]
