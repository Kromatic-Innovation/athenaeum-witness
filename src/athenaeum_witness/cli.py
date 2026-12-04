# SPDX-License-Identifier: Apache-2.0
"""``athenaeum-witness`` console script.

Layering: L2 (CLI/presentation — depends on :mod:`athenaeum_witness.ledger`,
:mod:`athenaeum_witness.canon`, :mod:`athenaeum_witness.signing`,
:mod:`athenaeum_witness.secure_enclave`, :mod:`athenaeum_witness.tpm`,
:mod:`athenaeum_witness.anchor`, :mod:`athenaeum_witness.verify` and
:mod:`athenaeum_witness.demo`). Standard library only at import time; no
``athenaeum`` import, and no ``cryptography`` or ``opentimestamps`` import
either — :mod:`athenaeum_witness.signing` and :mod:`athenaeum_witness.anchor` each
import their optional dependency lazily, inside the functions that need it,
so importing this module costs nothing on an install without the ``anchor``
extra and never loads ``cryptography`` by itself. :mod:`athenaeum_witness.secure_enclave` and
:mod:`athenaeum_witness.tpm` shell out to a separately-built Swift binary /
``tpm2-tools`` / PowerShell and carry no extra either.

Subcommands: ``status``, ``keygen`` (``--provider`` selects the software,
os-keystore, Secure Enclave or TPM key tier), ``hook claude-code``,
``anchor``, ``verify`` and ``demo``. Each is a subparser registered in
:func:`build_parser`.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from athenaeum_witness import anchor as anchor_mod
from athenaeum_witness import api, ledger, secure_enclave, signing, tpm
from athenaeum_witness import demo as demo_mod
from athenaeum_witness import statements as statements_mod
from athenaeum_witness import verify as verify_mod
from athenaeum_witness.harness import claude_code


def build_parser() -> argparse.ArgumentParser:
    """Build the real ``argparse`` tree — the single source of truth both
    ``main()`` and ``scripts/gen_cli_reference.py`` consume (mirrors
    ``athenaeum.cli.build_parser()``'s own role for the ``athenaeum``
    console script)."""
    parser = argparse.ArgumentParser(
        prog="athenaeum-witness",
        description="Harness-agnostic prompt witness ledger: hash-chained, no prompt text, ever. "
        "EXPERIMENTAL: pre-1.0, no semver promise yet; flags and formats may "
        "change in a minor release.",
    )
    sub = parser.add_subparsers(dest="command")

    status = sub.add_parser(
        "status",
        help="Print the ledger head seq, chain_ok, partitions, and key strength.",
    )
    status.add_argument(
        "--harness",
        default="claude-code",
        help="Harness name the ledger directory is namespaced under.",
    )
    status.add_argument(
        "--dir",
        default=None,
        help="Override the ledger directory (else ATHENAEUM_WITNESS_DIR / the XDG default).",
    )
    status.set_defaults(func=_cmd_status)

    keygen = sub.add_parser(
        "keygen",
        help="Generate an Ed25519 signing key, in a file (mode 0600) or an OS keystore.",
    )
    keygen.add_argument(
        "--harness",
        default="claude-code",
        help="Harness name the default key path is namespaced under.",
    )
    keygen.add_argument(
        "--provider",
        choices=["software-file", "os-keystore", "secure-enclave", "tpm"],
        default="software-file",
        help="Where to keep the key: a PEM file on disk, the OS keystore "
        "(encrypted at rest; your own session can still read it), a "
        "macOS Secure Enclave, or a TPM (both hardware-nonexportable; "
        "neither checks user presence).",
    )
    keygen.add_argument(
        "--tier",
        choices=list(signing.TIERS),
        default=None,
        help="Device-key tier the hook signs session certificates with: file, "
        "keychain (OS keystore) or hardware (macOS Secure Enclave, Windows TPM; "
        "Linux TPM is always refused). Refused for a platform/tier pair with no "
        "recorded real-hardware run in SUPPORTED_TIERS.json unless "
        "ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1. Replaces --provider.",
    )
    keygen.add_argument(
        "--keystore-backend",
        choices=list(signing.KEYSTORE_BACKENDS),
        default=None,
        help="Keystore to use with --provider os-keystore (else "
        "ATHENAEUM_WITNESS_KEYSTORE_BACKEND, else this platform's).",
    )
    keygen.add_argument(
        "--key-path",
        default=None,
        help="Override the key file path (else ATHENAEUM_WITNESS_KEY_PATH / "
        "ATHENAEUM_WITNESS_SE_KEY_PATH, else <config_dir>/athenaeum-witness/keys/ed25519.pem or "
        "<ledger_dir>/keys/secure-enclave.key).",
    )
    keygen.add_argument(
        "--se-helper",
        default=None,
        help="Override the athenaeum-witness-se Swift helper path for --provider "
        "secure-enclave (else ATHENAEUM_WITNESS_SE_HELPER, else 'athenaeum-witness-se' "
        "on PATH).",
    )
    keygen.add_argument(
        "--tpm-backend",
        choices=list(tpm.TPM_BACKENDS),
        default=None,
        help="TPM backend to use with --provider tpm (else "
        "ATHENAEUM_WITNESS_TPM_BACKEND, else this platform's).",
    )
    keygen.add_argument(
        "--tpm-key-id",
        default=None,
        help="Override the TPM key identifier for --provider tpm: a "
        "persistent object handle for tpm2-tools, or a CNG key-container "
        "name for windows-platform-crypto (else ATHENAEUM_WITNESS_TPM_KEY_ID, "
        "else a per-backend default).",
    )
    keygen.add_argument(
        "--tpm-powershell",
        default=None,
        help="Override the powershell(.exe) path for --tpm-backend "
        "windows-platform-crypto (else ATHENAEUM_WITNESS_TPM_POWERSHELL, else "
        "'powershell' on PATH).",
    )
    keygen.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing key instead of refusing.",
    )
    keygen.set_defaults(func=_cmd_keygen)

    enrol = sub.add_parser(
        "enrol",
        help="Print a signed enrolment statement for this account's device key "
        "(proves possession of the key, not identity). Creates the device key if absent.",
    )
    enrol.add_argument("--label", required=True, help="Free-text name for this device.")
    enrol.set_defaults(func=_cmd_enrol)

    hook = sub.add_parser(
        "hook",
        help="Harness hook entry points.",
    )
    hook_sub = hook.add_subparsers(dest="harness_command")
    hook_claude_code = hook_sub.add_parser(
        "claude-code",
        help="Append a witness line for a Claude Code hook event.",
    )
    hook_claude_code.add_argument(
        "--event",
        required=True,
        choices=list(_HOOK_EVENTS),
        help="Which Claude Code hook fired. 'user-prompt-submit' witnesses the "
        "prompt (the hook's stdin JSON); 'session-start' issues the session "
        "certificate ahead of the first prompt (10 s budget, for the hardware "
        "tier); 'session-end' closes the session. Always exits 0 and writes "
        "nothing to stdout; a failure is reported on stderr at most once a day.",
    )
    hook_claude_code.set_defaults(func=_cmd_hook_claude_code)

    anchor_parser = sub.add_parser(
        "anchor",
        help="Anchor the ledger head (or --subject) with local-clock and OpenTimestamps.",
    )
    anchor_parser.add_argument(
        "--harness",
        default="claude-code",
        help="Harness name the ledger directory is namespaced under.",
    )
    anchor_parser.add_argument(
        "--dir",
        default=None,
        help="Override the ledger directory (else ATHENAEUM_WITNESS_DIR / the XDG default).",
    )
    anchor_parser.add_argument(
        "--subject",
        default=None,
        help="Subject to anchor (default: witness:<ledger_id>:<seq> of the current chain head).",
    )
    anchor_parser.add_argument(
        "--upgrade",
        action="store_true",
        help="Ask the OpenTimestamps calendar whether a prior pending proof for this "
        "subject has since been confirmed in Bitcoin, instead of submitting a new stamp.",
    )
    anchor_parser.add_argument(
        "--verify",
        action="store_true",
        help="Run full Bitcoin verification of the OpenTimestamps attestation after anchoring.",
    )
    anchor_parser.add_argument(
        "--block-source",
        default=None,
        help="Esplora-compatible block explorer URL for --verify, or 'offline' for no "
        "network access at all (else ATHENAEUM_WITNESS_OTS_BLOCK_SOURCE / a public default).",
    )
    anchor_parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-adapter network timeout in seconds (default: 10.0).",
    )
    anchor_parser.set_defaults(func=_cmd_anchor)

    verify_parser = sub.add_parser(
        "verify",
        help="Verify a Claude Code transcript against a witness ledger: one "
        "verdict per user record (signed, unsigned, unknown-key, tampered, "
        "not-witnessed); exit 0 iff every record is signed and the chain is intact.",
    )
    verify_parser.add_argument(
        "--transcript",
        required=True,
        help="Path to a Claude Code session transcript (.jsonl). A file holding a "
        "JSON array of {role, text, session, prompt_id} objects is read in the "
        "older per-turn format instead (requires --ledger; checks no signatures).",
    )
    verify_parser.add_argument(
        "--ledger",
        default=None,
        help="Ledger directory to verify against (else ATHENAEUM_WITNESS_DIR / the "
        "XDG default for claude-code).",
    )
    verify_parser.add_argument(
        "--keys",
        default=None,
        help="File of enrolment statements (as 'athenaeum-witness enrol' prints: one, "
        "a JSON array, or one per line) naming the device keys to trust. Default: "
        "this account's own device key, if one exists.",
    )
    verify_parser.add_argument(
        "--json",
        action="store_true",
        help="Print the report as one JSON object instead of one line per record.",
    )
    verify_parser.set_defaults(func=_cmd_verify)

    demo_parser = sub.add_parser(
        "demo",
        help="Render a static HTML side-by-side demo: a verified transcript "
        "next to a tampered one, turn by turn.",
    )
    demo_parser.add_argument(
        "--synthetic",
        action="store_true",
        help="Generate a synthetic five-turn session and two transcripts "
        "(default when --transcript is not given; contains no real prompt "
        "text, safe to publish).",
    )
    demo_parser.add_argument(
        "--transcript",
        default=None,
        help="Render a REAL transcript JSON file instead of synthetic data "
        "(requires --ledger). The output file is written at mode 0600 and a "
        "warning is printed -- never publish it.",
    )
    demo_parser.add_argument(
        "--ledger",
        default=None,
        help="Ledger directory to verify --transcript against (ignored in "
        "synthetic mode).",
    )
    demo_parser.add_argument(
        "--out",
        default="demo.html",
        help="Output HTML file path (default: demo.html).",
    )
    demo_parser.set_defaults(func=_cmd_demo)

    return parser


def _cmd_status(args: argparse.Namespace) -> int:
    """Print ``{seq, chain_ok, partitions, key_strength}``. Never prints
    digests or any prompt-derived value — only structural ledger state."""
    ledger_dir = ledger._resolve_ledger_dir(args.harness, override=args.dir)
    partitions: list[str] = []
    head_seq: int | None = None
    key_strength = "none"
    duplicates = 0
    if ledger_dir.is_dir():
        partitions = ledger.list_partitions(ledger_dir)
        last_seen: dict[tuple[Any, ...], datetime | None] = {}
        for line in ledger._iter_lines(ledger_dir):
            head_seq = line.seq
            key_strength = line.key.strength
            if line.kind == "turn" and line.prompt_id:
                ident = (line.session, line.prompt_id, line.raw_digest or line.prompt_digest)
                when = _parse_line_ts(line.ts)
                if ident in last_seen and _close_in_time(last_seen[ident], when):
                    duplicates += 1
                last_seen[ident] = when
    verification = ledger._verify_chain(ledger_dir)
    payload: dict[str, Any] = {
        "ledger_dir": str(ledger_dir),
        "seq": head_seq,
        "chain_ok": verification.ok,
        "first_break_seq": verification.first_break_seq,
        "partitions": partitions,
        "key_strength": key_strength,
        "duplicate_turn_lines": duplicates,
    }
    if duplicates:
        print(
            f"athenaeum-witness: warning: {duplicates} turn line(s) repeat the line "
            "written just before for the same prompt and prompt_id; the hook appears to be "
            "registered twice. Remove one of the UserPromptSubmit entries.",
            file=sys.stderr,
        )
    payload.update(_tier_status())
    print(json.dumps(payload, sort_keys=True))
    return 0


#: Two turn lines for the same prompt written this close together are one
#: prompt seen by two hook registrations (they run in parallel). A prompt typed
#: again while a turn runs reuses the prompt id too, but a person cannot submit
#: it twice this fast.
_DOUBLE_HOOK_WINDOW = timedelta(seconds=5)


def _parse_line_ts(value: Any) -> datetime | None:
    try:
        return datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return None


def _close_in_time(earlier: datetime | None, later: datetime | None) -> bool:
    if earlier is None or later is None:
        return False
    return abs(later - earlier) <= _DOUBLE_HOOK_WINDOW


def _tier_status() -> dict[str, Any]:
    """The device tier ``keygen --tier`` recorded, and the unverified-tier
    override when it is set. Prints the Secure Enclave beta warning on stderr
    when that tier is the one in use."""
    out: dict[str, Any] = {}
    try:
        cfg = signing.read_tier_config(signing.athenaeum_witness_config_dir())
    except signing.SigningUnavailable as exc:
        cfg = None
        out["device_tier_error"] = exc.reason
    out["device_tier"] = cfg["tier"] if cfg else "file"
    if signing.unverified_tier_allowed():
        out["allow_unverified_tier"] = True
        print(
            f"athenaeum-witness: {signing.ALLOW_UNVERIFIED_TIER_ENV}=1 is set: "
            "platform/tier pairs without a recorded real-hardware run are allowed",
            file=sys.stderr,
        )
    if cfg and cfg.get("provider") == "secure-enclave":
        print(f"athenaeum-witness: warning: {signing.SECURE_ENCLAVE_BETA_WARNING}", file=sys.stderr)
    return out


def _cmd_enrol(args: argparse.Namespace) -> int:
    """Print the enrolment statement as JSON. Creates the device key if absent,
    as the hook does."""
    try:
        enrolment = statements_mod.make_enrolment(args.label)
    except ledger.KeyUnavailable as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps(enrolment, sort_keys=True))
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    """Generate a new Ed25519 signing key and print where it went plus
    ``{key_id, algorithm, strength}`` -- never the key material itself, on
    stdout, stderr, or (this command logs nothing) a log record.

    ``--provider os-keystore`` stores the seed in the OS keystore instead of
    a PEM file; there is then no ``key_path`` to report, so the payload
    carries ``keystore_backend`` in its place. ``--provider secure-enclave``
    drives the ``athenaeum-witness-se`` Swift helper instead;
    its payload carries ``key_path`` (the opaque key-blob file, not a PEM)
    like the default path does. ``--provider tpm`` drives
    a TPM backend instead; its payload carries ``tpm_backend``/``key_id``
    in place of ``key_path``, since neither TPM backend has a key file of
    its own."""
    if args.tier is not None:
        return _keygen_tier(args)
    if args.provider == "os-keystore":
        return _keygen_os_keystore(args)
    if args.provider == "secure-enclave":
        return _keygen_secure_enclave(args)
    if args.provider == "tpm":
        return _keygen_tpm(args)
    key_path = signing.resolve_key_path(args.harness, override=args.key_path)
    if key_path.exists():
        if not args.force:
            print(
                json.dumps({"error": f"key already exists at {key_path}"}, sort_keys=True),
                file=sys.stderr,
            )
            return 1
    # `--force` does NOT unlink first: `generate_and_write_key(replace=True)`
    # writes a sibling temp file and `os.replace`s it into position, so a
    # failure mid-generation leaves the existing key intact. Losing a signing
    # key makes every line it signed permanently unverifiable.
    try:
        provider = signing.generate_and_write_key(key_path, replace=bool(args.force))
    except ModuleNotFoundError as exc:
        if not _is_missing_cryptography(exc):
            raise
        return _report_missing_sign_extra("keygen")
    payload: dict[str, Any] = {
        "key_path": str(key_path),
        "key_id": provider.key_id(),
        "algorithm": provider.algorithm(),
        "strength": provider.strength(),
    }
    print(json.dumps(payload, sort_keys=True))
    return 0

#: ``hook claude-code --event`` values, one per Claude Code hook event.
_HOOK_EVENTS: tuple[str, ...] = ("user-prompt-submit", "session-start", "session-end")

#: Stamp file for the hook's own once-a-day failure warning, separate from the
#: signing warning's so neither silences the other.
_HOOK_WARN_STAMP = "hook-warn-stamp"


def _read_hook_stdin() -> str:
    """The hook's stdin as text, ``""`` when stdin is a terminal or unreadable.
    Undecodable bytes are replaced, never raised on."""
    stream = sys.stdin
    if stream is None:
        return ""
    try:
        if stream.isatty():
            return ""
        buffer = getattr(stream, "buffer", None)
        if buffer is not None:
            return bytes(buffer.read()).decode("utf-8", errors="replace")
        return str(stream.read())
    except (OSError, ValueError):
        return ""


def _hook_env(raw: str) -> dict[str, str]:
    """``os.environ``, plus ``CLAUDE_CODE_SESSION_ID`` from the hook's stdin
    ``session_id`` when the environment does not already carry one."""
    env = dict(os.environ)
    if env.get("CLAUDE_CODE_SESSION_ID"):
        return env
    try:
        payload = json.loads(raw) if raw.strip() else None
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        session = payload.get("session_id")
        if isinstance(session, str) and session:
            env["CLAUDE_CODE_SESSION_ID"] = session
    return env


def _run_hook_event(event: str, raw: str, env: dict[str, str]) -> str | None:
    """Run one hook event; the failure to warn about, or ``None``."""
    if event == "user-prompt-submit":
        claude_code._record_turn(raw, env)
        return None
    if event == "session-start":
        if claude_code.session_start(env):
            return None
        return "the session certificate could not be issued at session start"
    claude_code._session_close(env)
    return None


def _cmd_hook_claude_code(args: argparse.Namespace) -> int:
    """``athenaeum-witness hook claude-code --event
    user-prompt-submit|session-start|session-end``: the command to register
    as each Claude Code hook.

    ``user-prompt-submit`` appends a ``turn`` line for the prompt in the hook's
    stdin JSON; ``session-start`` issues the session certificate (10 s budget);
    ``session-end`` appends the ``session-close`` line. The session id comes
    from ``CLAUDE_CODE_SESSION_ID``, else the stdin ``session_id``.

    A hook must never block or alter the turn, so this never raises, never
    writes to stdout (Claude Code would add it to the model's context) and
    always exits 0. Any failure is reported on stderr at most once a day
    (stamp ``<config>/athenaeum-witness/hook-warn-stamp``).
    """
    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink):
            raw = _read_hook_stdin()
            problem = _run_hook_event(args.event, raw, _hook_env(raw))
    except Exception as exc:  # noqa: BLE001 - a hook never blocks the turn
        problem = f"{type(exc).__name__}: {exc}"
    if problem is not None:
        with contextlib.suppress(Exception):
            signing._warn_once_per_day(
                signing.athenaeum_witness_config_dir(),
                f"athenaeum-witness: hook claude-code --event {args.event} failed "
                f"({problem}); the turn was not blocked. Warned at most once a day.",
                stamp=_HOOK_WARN_STAMP,
            )
    return 0


def _tier_error(message: str, **extra: Any) -> int:
    print(json.dumps({"error": message, **extra}, sort_keys=True), file=sys.stderr)
    return 1


def _keygen_tier(args: argparse.Namespace) -> int:
    """``keygen --tier``: create the device key of a tier the support matrix
    allows, and record the choice so the hook issues session certificates with
    it. Every failure is a one-line JSON error on stderr and exit 1."""
    if args.provider != "software-file":
        return _tier_error("--tier replaces --provider; pass only one of them")
    platform = signing.current_platform()
    try:
        warning = signing.check_tier(platform, args.tier)
    except signing.TierRefused as exc:
        return _tier_error(str(exc), platform=platform, tier=args.tier)
    if warning:
        print(f"athenaeum-witness: warning: {warning}", file=sys.stderr)
    config_dir = signing.athenaeum_witness_config_dir()
    cfg: dict[str, Any] = {"tier": args.tier, "harness": args.harness}
    try:
        provider = _create_tier_key(args, platform, config_dir, cfg)
        cfg["device_key_id"] = provider.key_id()
    except ModuleNotFoundError as exc:
        if not _is_missing_cryptography(exc):
            raise
        return _report_missing_sign_extra("keygen")
    except (FileExistsError, ValueError) as exc:
        return _tier_error(str(exc))
    except ledger.KeyUnavailable as exc:
        return _tier_error(str(exc), tier=args.tier)
    signing.write_tier_config(config_dir, cfg)
    payload: dict[str, Any] = {
        "tier": args.tier,
        "key_id": cfg["device_key_id"],
        "algorithm": provider.algorithm(),
        "strength": provider.strength(),
    }
    print(json.dumps(payload, sort_keys=True))
    return 0


def _create_tier_key(
    args: argparse.Namespace, platform: str, config_dir: Path, cfg: dict[str, Any]
) -> Any:
    """Create (or, for the file tier, load) the device key for ``args.tier`` and
    fill the provider details the hook needs into *cfg*."""
    if args.tier == "file":
        if args.force:
            raise ValueError("the file tier's device key cannot be replaced with --force")
        cfg["provider"] = "software-file"
        return signing.load_or_create_device_key(config_dir / "keys")
    if args.tier == "keychain":
        backend = signing.resolve_keystore_backend(args.harness, backend=args.keystore_backend)
        provider = signing.generate_and_store_keystore_key(backend, replace=bool(args.force))
        cfg["provider"] = "os-keystore"
        cfg["keystore_backend"] = backend.name()
        blob = getattr(backend, "blob_path", None)
        if blob is not None:
            cfg["blob_path"] = str(blob)
        return provider
    if platform == "macos":
        helper = secure_enclave.resolve_helper_path(override=args.se_helper)
        default_key = None
        if args.key_path is None and not os.environ.get("ATHENAEUM_WITNESS_SE_KEY_PATH"):
            default_key = config_dir / "keys" / "secure-enclave.key"
        key_path = secure_enclave.resolve_key_path(
            args.harness, override=args.key_path or default_key
        )
        key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        provider = secure_enclave.generate_secure_enclave_key(
            helper, key_path, replace=bool(args.force)
        )
        cfg.update(provider="secure-enclave", key_path=str(key_path), se_helper=str(helper))
        return provider
    backend_tpm = tpm.resolve_tpm_backend(
        args.harness,
        backend=args.tpm_backend,
        key_id=args.tpm_key_id,
        powershell_path=args.tpm_powershell,
    )
    cfg.update(provider="tpm", tpm_backend=backend_tpm.name())
    if args.tpm_key_id:
        cfg["tpm_key_id"] = args.tpm_key_id
    return tpm.generate_tpm_key(backend_tpm, replace=bool(args.force))


def _keygen_os_keystore(args: argparse.Namespace) -> int:
    """The ``--provider os-keystore`` half of :func:`_cmd_keygen`.

    Both failure modes report a one-line JSON error on stderr and exit 1
    rather than raising: an existing item (replacing a signing key makes
    every line it signed permanently unverifiable) and an unreachable
    keystore (no ``security``/``secret-tool``, a locked keystore, a DPAPI
    refusal)."""
    try:
        backend = signing.resolve_keystore_backend(
            args.harness, backend=args.keystore_backend
        )
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    try:
        provider = signing.generate_and_store_keystore_key(
            backend, replace=bool(args.force)
        )
    except FileExistsError as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    except ledger.KeyUnavailable as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    try:
        key_id = provider.key_id()
    except ledger.KeyUnavailable as exc:
        # The key IS stored at this point (`generate_and_store_keystore_key`
        # reads it back before returning), so say so rather than letting a
        # traceback imply nothing happened.
        print(
            json.dumps(
                {
                    "error": f"the key was stored but could not be read back: {exc}",
                    "keystore_backend": backend.name(),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    payload: dict[str, Any] = {
        "keystore_backend": backend.name(),
        "key_id": key_id,
        "algorithm": provider.algorithm(),
        "strength": provider.strength(),
    }
    print(json.dumps(payload, sort_keys=True))
    return 0


def _keygen_secure_enclave(args: argparse.Namespace) -> int:
    """The ``--provider secure-enclave`` half of :func:`_cmd_keygen`
   . Mirrors :func:`_keygen_os_keystore`'s shape: both
    failure modes -- an existing key, and an unreachable helper/enclave --
    report a one-line JSON error on stderr and exit 1 rather than raising,
    never overwriting a non-exportable signing key that cannot be
    recovered if destroyed."""
    helper_path = secure_enclave.resolve_helper_path(override=args.se_helper)
    key_path = secure_enclave.resolve_key_path(args.harness, override=args.key_path)
    try:
        provider = secure_enclave.generate_secure_enclave_key(
            helper_path, key_path, replace=bool(args.force)
        )
    except FileExistsError as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    except ledger.KeyUnavailable as exc:
        # Unlike the os-keystore path, the key blob IS a file here -- it
        # may or may not exist yet depending on which helper call failed,
        # so the error payload reports the path without claiming the key
        # was necessarily stored.
        print(
            json.dumps({"error": str(exc), "key_path": str(key_path)}, sort_keys=True),
            file=sys.stderr,
        )
        return 1
    try:
        key_id = provider.key_id()
    except ledger.KeyUnavailable as exc:
        # The key IS stored at this point (`generate_secure_enclave_key`
        # already read it back once before returning), so say so rather
        # than letting a traceback imply nothing happened.
        print(
            json.dumps(
                {
                    "error": f"the key was stored but could not be read back: {exc}",
                    "key_path": str(key_path),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    payload: dict[str, Any] = {
        "key_path": str(key_path),
        "key_id": key_id,
        "algorithm": provider.algorithm(),
        "strength": provider.strength(),
    }
    print(json.dumps(payload, sort_keys=True))
    return 0


def _keygen_tpm(args: argparse.Namespace) -> int:
    """The ``--provider tpm`` half of :func:`_cmd_keygen`.
    Mirrors :func:`_keygen_secure_enclave`'s shape: both failure modes --
    an existing key, and an unreachable TPM/backend -- report a one-line
    JSON error on stderr and exit 1 rather than raising, never overwriting
    a non-exportable signing key that cannot be recovered if destroyed."""
    try:
        backend = tpm.resolve_tpm_backend(
            args.harness,
            backend=args.tpm_backend,
            key_id=args.tpm_key_id,
            powershell_path=args.tpm_powershell,
        )
    except ValueError as exc:
        # An unrecognized backend NAME. `--tpm-backend` is `choices=`-bound,
        # so this is reachable through ATHENAEUM_WITNESS_TPM_BACKEND, which
        # argparse never sees -- the same reason `_keygen_os_keystore`
        # wraps `resolve_keystore_backend`. A bad env var deserves the JSON
        # error line every other failure here gets, not a traceback.
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    try:
        provider = tpm.generate_tpm_key(backend, replace=bool(args.force))
    except FileExistsError as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    except ledger.KeyUnavailable as exc:
        print(
            json.dumps(
                {"error": str(exc), "tpm_backend": backend.name()}, sort_keys=True
            ),
            file=sys.stderr,
        )
        return 1
    try:
        key_id = provider.key_id()
    except ledger.KeyUnavailable as exc:
        # The key IS created at this point (`generate_tpm_key` already
        # read it back once before returning), so say so rather than
        # letting a traceback imply nothing happened.
        print(
            json.dumps(
                {
                    "error": f"the key was created but could not be read back: {exc}",
                    "tpm_backend": backend.name(),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    payload: dict[str, Any] = {
        "tpm_backend": backend.name(),
        "key_id": key_id,
        "algorithm": provider.algorithm(),
        "strength": provider.strength(),
    }
    print(json.dumps(payload, sort_keys=True))
    return 0


def _cmd_anchor(args: argparse.Namespace) -> int:
    """Anchor the chain head (or ``--subject``) with local-clock and
    OpenTimestamps through :meth:`athenaeum_witness.Ledger.anchor_head`'s pass
    (:func:`athenaeum_witness.api._anchor_pass`), which writes one signed
    ``anchor`` line per method. The local-clock line is written even when
    OpenTimestamps fails entirely.

    ``--upgrade`` with no ``--subject`` targets whichever subject is still
    ``pending`` from a previous pass — never the current chain head, which
    anchoring itself just moved. ``--upgrade`` against a subject whose
    OpenTimestamps attestation is already ``complete`` reports the existing
    attestation and never re-submits.

    ``--verify`` runs full Bitcoin verification afterward (a read-only
    report — it does not itself append a ledger line).
    """
    ledger_dir = ledger._resolve_ledger_dir(args.harness, override=args.dir)
    done = api._anchor_pass(
        ledger_dir,
        subject=args.subject,
        upgrade=args.upgrade,
        timeout=args.timeout,
        block_source=args.block_source,
        harness=args.harness,
    )
    if done is None:
        print(
            json.dumps({"error": "ledger is empty; nothing to anchor (pass --subject)"}),
            file=sys.stderr,
        )
        return 1

    results: list[dict[str, Any]] = [
        {"subject": done.subject, "op": op, "attestation": att.to_dict()}
        for op, att, _line in done.results
    ]
    if args.verify and done.ots is not None:
        ots_att = done.results[-1][1]
        verify_result = done.ots.verify(ots_att, anchor_mod.digest_bytes(done.digest))
        results.append(
            {"subject": done.subject, "op": "verify", "verify_result": verify_result.to_dict()}
        )

    print(json.dumps({"results": results}, sort_keys=True))
    return 0


def _last_turn_key_strength(ledger_dir: Any) -> str:
    """The ``key.strength`` of the most recent ``kind="turn"`` line, or
    ``"none"`` for an empty ledger -- the same value :func:`_cmd_status`
    reports, reused here for the demo footer."""
    strength = "none"
    for line in ledger._iter_lines(ledger_dir):
        if line.kind == "turn":
            strength = line.key.strength
    return strength


def _collect_anchor_rows(ledger_dir: Any) -> list[tuple[str, str, str]]:
    """``(source, status, claimed_time)`` for the most recent attestation
    recorded per anchor ``source`` in *ledger_dir* -- the footer's "Anchors"
    table. Last-write-wins per source, scanning every ``kind="anchor"``
    line in the ledger (there is no separate anchor-status index)."""
    rows: dict[str, tuple[str, str, str]] = {}
    for line in ledger._iter_lines(ledger_dir):
        if line.kind != "anchor":
            continue
        raw_att = line.extra.get("attestation")
        if not isinstance(raw_att, dict):
            continue
        att = anchor_mod.Attestation.from_dict(raw_att)
        rows[att.source] = (att.source, att.status, att.claimed_time)
    return list(rows.values())


def _cmd_verify(args: argparse.Namespace) -> int:
    """``athenaeum-witness verify --transcript <jsonl> [--ledger DIR] [--keys FILE]``.

    Reads a Claude Code transcript, runs
    :func:`athenaeum_witness.verify.verify_line` on the ledger line of each user
    record and prints one verdict per record, then a summary line. Exit 0 iff
    every record is ``signed`` and the chain is intact, 1 otherwise, 2 when an
    input cannot be read. Prompt text is never printed.

    A transcript file holding a JSON array is the older per-turn format and
    goes through :func:`_cmd_verify_turns`.
    """
    try:
        text = Path(args.transcript).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return _input_error(f"cannot read transcript: {exc}")
    if text.lstrip().startswith("["):
        return _cmd_verify_turns(args)
    ledger_dir = ledger._resolve_ledger_dir("claude-code", override=args.ledger)
    if args.keys:
        try:
            keys = verify_mod.load_trusted_keys(args.keys)
        except (OSError, ValueError) as exc:
            return _input_error(f"cannot use --keys: {exc}")
    else:
        keys = _local_device_keys()
    records = verify_mod.load_claude_code_transcript(args.transcript)
    report = verify_mod.verify_claude_code_transcript(records, ledger_dir, keys)
    if args.json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    else:
        for record in report.records:
            print(_record_verdict_text(record))
        counts = {v: 0 for v in verify_mod.RECORD_VERDICTS}
        for record in report.records:
            counts[record.verdict] += 1
        summary = ", ".join(f"{n} {v}" for v, n in counts.items() if n)
        chain = "chain ok" if report.chain.ok else (
            f"chain BROKEN at seq {report.chain.first_break_seq}"
        )
        print(f"{'ok' if report.ok else 'FAILED'}: {summary or 'no user records'}; {chain}")
    return 0 if report.ok else 1


def _input_error(message: str) -> int:
    print(json.dumps({"error": message}, sort_keys=True), file=sys.stderr)
    return 2


def _local_device_keys() -> list[verify_mod.TrustedKey]:
    """This account's own device key as a :class:`TrustedKey`, when one
    exists; never creates one. Says on stderr which key is trusted."""
    try:
        cfg = signing.read_tier_config(signing.athenaeum_witness_config_dir())
        if cfg is not None and cfg.get("tier") != "file":
            identity = statements_mod.device_identity()
        else:
            provider = signing.load_device_key(signing.athenaeum_witness_config_dir() / "keys")
            if provider is None:
                raise LookupError("no device key on this account")
            identity = {
                "key_id": provider.key_id(),
                "alg": provider.algorithm(),
                "public_key": base64.b64encode(provider.public_key()).decode("ascii"),
                "storage": {"tier": "file"},
            }
        key = verify_mod.TrustedKey(
            key_id=identity["key_id"],
            alg=identity["alg"],
            public_key=base64.b64decode(identity["public_key"]),
            storage=identity["storage"]["tier"],
        )
    except Exception as exc:  # noqa: BLE001 - no local key is a verdict, not a crash
        print(
            f"athenaeum-witness: no --keys given and no usable local device key ({exc}); "
            "signed lines will report unknown-key",
            file=sys.stderr,
        )
        return []
    print(
        f"athenaeum-witness: no --keys given; trusting this account's device key {key.key_id}",
        file=sys.stderr,
    )
    return [key]


def _record_verdict_text(record: verify_mod.RecordVerdict) -> str:
    """One output line for one transcript record. No prompt text."""
    parts = [f"{record.index}: {record.verdict}", f"line={record.line_no}"]
    if record.prompt_id:
        parts.append(f"prompt_id={record.prompt_id}")
    if record.seq is not None:
        parts.append(f"seq={record.seq}")
    lv = record.line
    if lv is not None:
        if lv.reasons:
            parts.append("reasons=" + ",".join(lv.reasons))
        parts.append(f"time_bound={lv.time_bound}")
        parts.append(f"storage={lv.storage_declared or '-'}/{lv.storage_enrolled or '-'}")
        parts.append(f"human={'yes' if lv.human else 'no'}")
    return " ".join(parts)


def _cmd_verify_turns(args: argparse.Namespace) -> int:
    """The older per-turn format: a JSON array of ``{role, text, session,
    prompt_id}`` records, checked against the chain and digests only (no
    signatures). Exit 0 iff every human turn is witnessed, else 1."""
    if not args.ledger:
        return _input_error("--ledger is required with a JSON-array transcript")
    records = verify_mod.load_transcript_records(args.transcript)
    ledger_index = ledger._LedgerIndex.build(args.ledger)
    verdicts = verify_mod.verify_transcript(records, ledger_index)
    ok = verify_mod.all_human_turns_witnessed(verdicts)
    if args.json:
        payload = {"ok": ok, "verdicts": [v.to_dict() for v in verdicts]}
        print(json.dumps(payload, sort_keys=True))
    else:
        for turn_verdict in verdicts:
            label = verify_mod.verdict_label(turn_verdict.verdict, turn_verdict.detail)
            print(f"{turn_verdict.index}: {label}")
        print("ok" if ok else "FAILED: not every human turn was witnessed")
    return 0 if ok else 1


def _clear_append_only_best_effort(root: Path) -> None:
    """Clear whatever append-only protection
    :func:`athenaeum_witness.ledger.append_line` applied to a throwaway
    ledger's partition files, so the caller can actually remove *root*
    afterward.

    ``ledger._apply_append_only_protection`` runs ``chattr +a`` (Linux) or
    ``chflags uappnd`` (macOS) on a ledger's first partition file as a
    best-effort defence against accidental overwrites -- see its own
    docstring. On a host where the process actually holds the needed
    capability (``CAP_LINUX_IMMUTABLE`` on Linux; this container does not,
    which is why the bug was invisible locally), that attribute also blocks
    *deleting* the file, so a plain ``shutil.rmtree`` of a throwaway demo
    ledger raises ``PermissionError``. A throwaway ledger -- generated and
    discarded within one CLI invocation -- has no append-only threat model
    to protect in the first place, so this is pure cleanup, not a security
    control being relaxed.

    Best-effort and silent by construction: a missing ``chattr``/``chflags``
    binary, an unsupported platform, or a file that was never protected
    must never raise -- the caller's own ``shutil.rmtree(..., ignore_errors=
    True)`` is the actual safety net; this just makes the common case
    (protection WAS applied) a clean deletion instead of a silently-lost
    directory.

    Thin wrapper over :func:`athenaeum_witness.ledger.clear_append_only_protection_under`
    since the cleanup-guard change moved the clear path next to the apply path it undoes,
    so the two cannot drift apart. Kept as a name because callers (and
    ``tests/test_athenaeum_witness_ledger.py``) already reach for it here.
    """
    ledger.clear_append_only_protection_under(root)


def _cmd_demo(args: argparse.Namespace) -> int:
    """``athenaeum-witness demo``: render the static side-by-side HTML demo.

    Synthetic mode (default, no ``--transcript``) builds a throwaway ledger
    under a fresh temp directory and writes a shareable page with no real
    prompt text. Real-transcript mode (``--transcript`` + ``--ledger``)
    renders the operator's own data, writes the output at mode 0600, and
    prints the required stderr warning -- never publish that file.
    """
    if args.transcript and args.synthetic:
        print(
            json.dumps({"error": "--synthetic and --transcript are mutually exclusive"}),
            file=sys.stderr,
        )
        return 2

    out_path = Path(args.out)

    if args.transcript:
        if not args.ledger:
            print(
                json.dumps({"error": "--ledger is required together with --transcript"}),
                file=sys.stderr,
            )
            return 2
        records = verify_mod.load_transcript_records(args.transcript)
        ledger_index = ledger._LedgerIndex.build(args.ledger)
        verdicts = verify_mod.verify_transcript(records, ledger_index)
        section = demo_mod.DemoSection(
            title="Real transcript", records=records, verdicts=verdicts
        )
        html_text = demo_mod.render_html(
            [section],
            mode="real",
            key_strength=_last_turn_key_strength(args.ledger),
            anchors=_collect_anchor_rows(args.ledger),
        )
        demo_mod.write_demo_html(out_path, html_text, restrict_mode=True)
        print(
            f"warning: {out_path} was rendered from a REAL transcript and ledger "
            "and contains real prompt text. Do not publish or share this file.",
            file=sys.stderr,
        )
        return 0

    # Not `tempfile.TemporaryDirectory(...)`'s own `with`/cleanup: its
    # implicit `shutil.rmtree` is not tolerant of the append-only attribute
    # `ledger.append_line` may have applied to a partition file (see
    # `_clear_append_only_best_effort`'s docstring) and would raise
    # `PermissionError` on a host where that protection actually took
    # effect. Clearing the attribute first, then removing with
    # `ignore_errors=True` as a final backstop, guarantees this cleanup
    # never raises regardless of platform or capability.
    tmp_dir = tempfile.mkdtemp(prefix="athenaeum-witness-demo-")
    try:
        try:
            synthetic = demo_mod.generate_synthetic(tmp_dir)
        except ModuleNotFoundError as exc:
            if not _is_missing_cryptography(exc):
                raise
            return _report_missing_sign_extra("demo --synthetic")
        except signing.SigningUnavailable as exc:
            if exc.reason != "cryptography-missing":
                raise
            return _report_missing_sign_extra("demo --synthetic")
        verdicts_a = verify_mod.verify_transcript(
            synthetic.transcript_a, synthetic.ledger_index
        )
        verdicts_b = verify_mod.verify_transcript(
            synthetic.transcript_b, synthetic.ledger_index
        )
        sections = [
            demo_mod.DemoSection(
                title="Verified transcript",
                records=synthetic.transcript_a,
                verdicts=verdicts_a,
            ),
            demo_mod.DemoSection(
                title="Tampered transcript",
                records=synthetic.transcript_b,
                verdicts=verdicts_b,
            ),
        ]
        att = synthetic.anchor_attestation
        html_text = demo_mod.render_html(
            sections,
            mode="synthetic",
            key_strength=synthetic.key_provider.strength(),
            anchors=[(att.source, att.status, att.claimed_time)],
            ledger_lines=synthetic.lines,
        )
        demo_mod.write_demo_html(out_path, html_text, restrict_mode=False)
    finally:
        _clear_append_only_best_effort(Path(tmp_dir))
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return 0


def _is_missing_cryptography(exc: ModuleNotFoundError) -> bool:
    """True iff *exc* is the optional ``cryptography`` dependency missing."""
    name = exc.name or ""
    return name == "cryptography" or name.startswith("cryptography.")


def _report_missing_sign_extra(command: str) -> int:
    """Print an install hint (not a traceback) for a command that needs
    ``cryptography`` when it is missing from a broken install, and return exit
    status 1."""
    print(
        json.dumps(
            {
                "error": f"'athenaeum-witness {command}' needs the 'cryptography' "
                "package, which is not installed",
                "hint": "pip install cryptography",
            },
            sort_keys=True,
        ),
        file=sys.stderr,
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 1
    return int(func(args))


if __name__ == "__main__":
    sys.exit(main())
