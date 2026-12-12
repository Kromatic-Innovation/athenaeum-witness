# SPDX-License-Identifier: Apache-2.0
"""``KeyProvider`` protocol, the key-strength vocabulary, and the ``none`` /
``software-file`` / ``os-keystore`` signing adapters. :func:`resolve_key_provider` also selects
``"secure-enclave"`` and ``"tpm"``; those adapters live in the sibling modules
:mod:`athenaeum_witness.secure_enclave` and :mod:`athenaeum_witness.tpm`.

Layering: L1.5 (depends on :mod:`athenaeum_witness.canon` and
:mod:`athenaeum_witness.ledger`, stdlib otherwise). Standard library only at
IMPORT time — no ``athenaeum`` import anywhere (enforced by
``tests/test_athenaeum_witness_boundary.py``'s AST scan) and no ``cryptography``
import at module level either: every function that needs it imports it
locally, so importing this module stays cheap and a hook run with
``ATHENAEUM_WITNESS_KEY_PROVIDER=none`` never loads ``cryptography`` at all.
``cryptography`` is a runtime dependency; a broken install degrades a line to
unsigned with ``key.error``, it never blocks the hook.
``ctypes`` (the Windows DPAPI backend) is likewise imported inside the
functions that use it, so the cost lands only on the platform that needs
it.

This module depends on :mod:`athenaeum_witness.ledger` (one way only) so it can
build on :class:`ledger.KeyInfo` / :class:`ledger.KeyUnavailable` and extend
:func:`ledger.append_line`'s signing seam for key rotation. ``ledger.py``
must never import this module back — it stays usable with no key provider
at all, which is the whole point of the ``key_provider=None`` default
:func:`ledger.append_line` already supports.

**Key-strength vocabulary**, weakest to strongest: ``none`` <
``software-file`` < ``os-keystore`` < ``hardware-nonexportable`` <
``hardware-presence``. The first three have adapters here;
``hardware-nonexportable`` has two, on different platforms: macOS, in
:mod:`athenaeum_witness.secure_enclave`, and Linux/Windows, in :mod:`athenaeum_witness.tpm`
(through ``tpm2-tools`` and the CNG "Microsoft Platform Crypto Provider" respectively).
``hardware-presence`` is a seam only: no presence-gated adapter exists, so every adapter
(including :mod:`secure_enclave`'s and :mod:`tpm`'s) returns ``presence_required() == False``.

**``os-keystore`` protects the key AT REST and nothing else** — see
:class:`OsKeystoreKeyProvider`. The seed is encrypted by the OS, so a stolen
disk or backup yields nothing usable; but the user's own session reads it
back without a prompt, so any process running as that user can obtain a
signature exactly as the hook does. That is the deliberate trade: no added
per-turn friction, no presence claim. ``README.md``
states the same limit in the evidence table.

**``KeyProvider`` vs ``ledger.KeyProviderLike``.** ``ledger.KeyProviderLike``
is the minimal shape the ledger actually calls (``key_id``/``algorithm``/
``strength``/``presence_required``/``sign``). :class:`KeyProvider` here is
the fuller protocol, adding ``public_key`` — needed by
verification and by :func:`derive_key_id`, neither of which the ledger
itself needs. Every :class:`KeyProvider` is structurally a
``KeyProviderLike`` (see ``tests/test_athenaeum_witness_signing.py``'s
``TestProtocolCompatibility``, which asserts this with ``isinstance``
rather than leaving it to inspection); the reverse is not required.

**``key_id`` shape.** Same shape as ``athenaeum.receipt_sealers.
derive_key_id`` (``"<alg>:" + sha256(raw public key).hexdigest()[:16]``),
reimplemented here rather than imported (the package boundary forbids any
``athenaeum`` import) and bound to it with a parity test, exactly the
pattern ``athenaeum_witness.canon.normalize`` uses against
``transcript_verify._normalize``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import logging
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from athenaeum_witness import canon, ledger

# Windows opens an os.open() descriptor in text mode unless O_BINARY is
# given, which turns every b"\n" written into b"\r\n".
_O_BINARY = getattr(os, "O_BINARY", 0)

__all__ = [
    "KEYSTORE_BACKENDS",
    "SESSION_CERT_TTL",
    "STRENGTHS",
    "KeyProvider",
    "KeystoreBackend",
    "KeystoreItemAbsent",
    "MacOsKeychainBackend",
    "NoneKeyProvider",
    "OsKeystoreKeyProvider",
    "RawEd25519KeyProvider",
    "SigningUnavailable",
    "SecretServiceBackend",
    "SoftwareFileKeyProvider",
    "WindowsDpapiBackend",
    "HookSigning",
    "append_key_rotate_line",
    "derive_key_id",
    "generate_and_store_keystore_key",
    "generate_and_write_key",
    "load_device_key",
    "load_or_create_device_key",
    "prepare_hook_signing",
    "athenaeum_witness_config_dir",
    "user_config_dir",
    "verify_session_cert",
    "warn_signing_failed",
    "resolve_key_path",
    "resolve_key_provider",
    "resolve_keystore_backend",
    "resolve_keystore_blob_path",
    "verify_key_rotate",
    "verify_key_rotate_signatures",
    "verify_signature",
    "P256_ORDER",
    "is_revoked_at",
    "p256_to_low_s",
    "signature_defect",
]

log = logging.getLogger(__name__)

#: Weakest to strongest. ``none``, ``software-file`` and ``os-keystore`` have adapters in this
#: module; ``hardware-nonexportable`` has two, in sibling modules:
#: :mod:`athenaeum_witness.secure_enclave` (macOS Secure Enclave) and :mod:`athenaeum_witness.tpm`
#: (Linux ``tpm2-tools`` / Windows CNG Platform Crypto Provider).
#: ``hardware-presence`` is a seam only: no adapter implements it.
STRENGTHS: tuple[str, ...] = (
    "none",
    "software-file",
    "os-keystore",
    "hardware-nonexportable",
    "hardware-presence",
)

_SOFTWARE_FILE_ALGORITHM = "ed25519"

#: :data:`athenaeum_witness.secure_enclave.ALGORITHM`, duplicated as a literal
#: rather than imported: importing :mod:`athenaeum_witness.secure_enclave` at
#: module scope here would make the dependency two-way (that module
#: already imports this one). Kept in sync with a parity assertion in
#: ``tests/test_athenaeum_witness_secure_enclave.py`` instead.
_ECDSA_P256_ALGORITHM = "ecdsa-p256-sha256"


#: Order of the P-256 group. A low-S signature has ``s <= P256_ORDER // 2``.
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def signature_defect(signature: bytes, algorithm: str) -> str | None:
    """``None`` when *signature* meets the format rule for *algorithm*, else a
    reason code. Only ECDSA P-256 has a rule (``docs/format.md``): the signature
    MUST be minimal DER (``"non-canonical-signature"`` otherwise) and low-S
    (``"high-s-signature"`` otherwise), because ``(r, s)`` and ``(r, n - s)``
    both verify and a second encoding of one signature must not exist.
    """
    if algorithm != _ECDSA_P256_ALGORITHM:
        return None
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )

    try:
        r, s = decode_dss_signature(signature)
        if encode_dss_signature(r, s) != signature:
            return "non-canonical-signature"
    except ValueError:
        return "non-canonical-signature"
    if s > P256_ORDER // 2:
        return "high-s-signature"
    return None


def p256_to_low_s(signature: bytes) -> bytes:
    """*signature* (DER, ECDSA P-256) re-encoded with ``s`` replaced by
    ``n - s`` when ``s`` is high. Idempotent. Used by the P-256 signers so what
    they emit meets :func:`signature_defect`."""
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )

    r, s = decode_dss_signature(signature)
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    return encode_dss_signature(r, s)


def is_revoked_at(revoked_at: datetime | None, independent_time: datetime | None) -> bool:
    """Whether a key with revocation time *revoked_at* must be refused for a
    signature whose time is attested by *independent_time* (a clock the signer
    does not control). A revoked key is accepted only when *independent_time*
    is known and strictly before *revoked_at*. Both are aware datetimes."""
    if revoked_at is None:
        return False
    return independent_time is None or independent_time >= revoked_at


@runtime_checkable
class KeyProvider(Protocol):
    """The full signing seam (the signing layer's own protocol).

    A superset of :class:`ledger.KeyProviderLike` — adds :meth:`public_key`,
    which verification and :func:`derive_key_id` need but the ledger's own
    append path does not.
    """

    def key_id(self) -> str: ...

    def algorithm(self) -> str: ...

    def strength(self) -> str: ...

    def presence_required(self) -> bool: ...

    def sign(self, payload: bytes) -> bytes: ...

    def public_key(self) -> bytes: ...


def derive_key_id(public_key_raw: bytes, algorithm: str) -> str:
    """``"<algorithm>:" + sha256(public_key_raw).hexdigest()[:16]``.

    Byte-identical in shape to ``athenaeum.receipt_sealers.derive_key_id``
    (which hardcodes ``algorithm="ed25519"`` via its own module constant) —
    see ``tests/test_athenaeum_witness_signing.py``'s
    ``TestDeriveKeyIdParity``, which calls both functions over the same raw
    key bytes and asserts equality, rather than one re-exporting the other
    (the package boundary forbids any ``athenaeum`` import here).
    """
    return f"{algorithm}:{hashlib.sha256(public_key_raw).hexdigest()[:16]}"


def verify_signature(
    payload: bytes, signature: bytes, public_key_raw: bytes, algorithm: str
) -> bool:
    """``True`` iff *signature* over *payload* verifies under *public_key_raw*.

    Lazy ``cryptography`` import — never at module level. Two algorithms
    are implemented: ``"ed25519"`` (the ``software-file`` / ``os-keystore``
    adapters) and ``"ecdsa-p256-sha256"`` (the ``secure-enclave`` adapter,
    the Secure Enclave adapter — *public_key_raw* is the raw X9.63 uncompressed P-256
    point, *signature* is DER, matching exactly what the Swift helper and
    :mod:`athenaeum_witness.secure_enclave` both produce). Any other algorithm
    name returns ``False`` rather than raising, since an unrecognized
    algorithm cannot be verified either way.
    """
    if algorithm == _SOFTWARE_FILE_ALGORITHM:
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
            # Malformed public key bytes (wrong length, etc.) -- not verifiable.
            return False
        return True
    if algorithm == _ECDSA_P256_ALGORITHM:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            return False
        try:
            public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), public_key_raw
            )
            public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        except ValueError:
            # Malformed public key bytes or signature -- not verifiable.
            return False
        return True
    return False


# ---------------------------------------------------------------------------
# "none" adapter
# ---------------------------------------------------------------------------


class NoneKeyProvider:
    """The ``none`` adapter: no signature, the hash chain alone.

    Exists for API completeness and so :meth:`presence_required` can be
    tested directly. The practical selection path is different: ``append_line``
    already treats ``key_provider=None`` as "write an unsigned line with
    ``key.strength: none`` and no ``sig``, no error" — exactly the ``none``
    adapter's semantics with no extra code — so :func:`resolve_key_provider`
    returns ``None`` (not an instance of this class) for
    ``ATHENAEUM_WITNESS_KEY_PROVIDER=none``. Calling :meth:`sign` on an actual
    instance raises :class:`ledger.KeyUnavailable`: there is no key to sign
    with, and the ledger's own unsigned-degrade path treats that exactly
    like any other unavailable key.
    """

    def key_id(self) -> str:
        return "none:0000000000000000"

    def algorithm(self) -> str:
        return "none"

    def strength(self) -> str:
        return "none"

    def presence_required(self) -> bool:
        return False

    def sign(self, payload: bytes) -> bytes:
        raise ledger.KeyUnavailable("the none adapter never signs")

    def public_key(self) -> bytes:
        return b""


# ---------------------------------------------------------------------------
# "software-file" adapter
# ---------------------------------------------------------------------------

#: Guards the "exactly one warning per process" AC. Module-level (not
#: per-instance): the AC is about the whole process, and a hook may
#: construct a fresh :class:`SoftwareFileKeyProvider` on every invocation.
_warn_lock = threading.Lock()
_warned_key_unavailable = False


def _warn_key_unavailable_once(message: str) -> None:
    global _warned_key_unavailable
    with _warn_lock:
        if _warned_key_unavailable:
            return
        _warned_key_unavailable = True
    log.warning(message)


def reset_warned_for_tests() -> None:
    """Reset the process-wide "already warned" flag.

    Test-only seam: without this, the second test in a session to exercise
    the missing-key/no-``cryptography`` path would see zero log records
    because the first test already tripped the module-level flag. Not
    exported from ``__all__`` -- it is a test fixture hook, not public API.
    """
    global _warned_key_unavailable
    with _warn_lock:
        _warned_key_unavailable = False


class SoftwareFileKeyProvider:
    """Ed25519 key read from a PEM file on disk, mode 0600.

    The private key is read fresh on every call that needs it (never cached
    on the instance across calls, mirroring
    ``OnePasswordServiceAccountKeyProvider``'s own "held for this call only"
    discipline) and ``cryptography`` is imported lazily inside
    :meth:`_load_private_key`, never at module import time.

    A missing key file, or ``cryptography`` not installed, surfaces as
    :class:`ledger.KeyUnavailable` from every method that needs the key —
    caught by ``ledger._apply_key_and_sig``'s broad ``except Exception``,
    which degrades the line to unsigned rather than blocking the hook. This
    class itself logs exactly one warning for the whole process the first
    time that happens (see :func:`_warn_key_unavailable_once`); the ledger's
    append path logs nothing additional.
    """

    def __init__(self, key_path: str | os.PathLike[str]) -> None:
        self.key_path = Path(key_path)

    def _load_private_key(self) -> object:
        try:
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
        except ImportError as exc:
            _warn_key_unavailable_once(
                "athenaeum-witness: the 'cryptography' package is not installed "
                "(pip install cryptography) -- signing lines "
                "unsigned for the rest of this process"
            )
            raise ledger.KeyUnavailable("cryptography is not installed") from exc
        try:
            material = self.key_path.read_bytes()
        except OSError as exc:
            _warn_key_unavailable_once(
                f"athenaeum-witness: signing key file {self.key_path} is unreadable "
                f"({exc.__class__.__name__}) -- signing lines unsigned for the "
                "rest of this process"
            )
            raise ledger.KeyUnavailable(f"key file unreadable: {self.key_path}") from exc
        try:
            key = load_pem_private_key(material, password=None)
        except ValueError as exc:
            _warn_key_unavailable_once(
                f"athenaeum-witness: signing key file {self.key_path} does not parse "
                "as a PEM private key -- signing lines unsigned for the rest of "
                "this process"
            )
            raise ledger.KeyUnavailable(f"key file does not parse: {self.key_path}") from exc
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        if not isinstance(key, Ed25519PrivateKey):
            raise ledger.KeyUnavailable(
                f"signing key at {self.key_path} is {type(key).__name__}, not Ed25519"
            )
        return key

    def _public_bytes(self) -> bytes:
        # Load the private key FIRST: _load_private_key already guards every
        # cryptography import it needs and turns a missing install or a
        # missing file into KeyUnavailable. Importing Encoding/PublicFormat
        # here only after that succeeds means an absent `cryptography` is
        # never raised as a bare, uncaught ImportError from this method.
        private_key = self._load_private_key()
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)  # type: ignore[attr-defined]

    def key_id(self) -> str:
        return derive_key_id(self._public_bytes(), _SOFTWARE_FILE_ALGORITHM)

    def algorithm(self) -> str:
        return _SOFTWARE_FILE_ALGORITHM

    def strength(self) -> str:
        return "software-file"

    def presence_required(self) -> bool:
        return False

    def sign(self, payload: bytes) -> bytes:
        private_key = self._load_private_key()
        return bytes(private_key.sign(payload))  # type: ignore[attr-defined]

    def public_key(self) -> bytes:
        return self._public_bytes()


def generate_and_write_key(
    key_path: str | os.PathLike[str], *, replace: bool = False
) -> SoftwareFileKeyProvider:
    """Generate a fresh Ed25519 keypair and write the PRIVATE key to
    *key_path*, mode 0600, PKCS8 PEM.

    The PEM bytes come straight from ``cryptography``'s own
    ``private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())`` —
    never a hand-written ``-----BEGIN ...-----`` literal — so the only
    ``BEGIN``/``END`` banner pair in this process's output is the one
    ``cryptography`` itself produces, written straight to a file, never to
    stdout/stderr/a log record (``tests/test_athenaeum_witness_signing.py``'s
    ``TestKeygenNeverLeaksKeyMaterial`` captures all three and asserts
    neither banner appears in any of them).

    Opened with ``O_CREAT | O_EXCL`` plus an explicit ``0o600`` mode (and a
    belt-and-suspenders ``os.chmod`` afterward, since the ``os.open`` mode
    argument is still subject to the process umask on POSIX) -- refuses to
    silently overwrite an existing key. Returns a provider already bound to
    the new file so a caller (the ``keygen`` CLI command) can report the new
    key's id without a second disk read.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    path = Path(key_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    private_key = Ed25519PrivateKey.generate()
    pem_bytes = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    )
    # Written to a sibling temp file and then `os.replace`d into position,
    # never generated on top of the target. `replace=True` (the `keygen
    # --force` path) would otherwise have to unlink the old key FIRST, and a
    # failure between the unlink and a successful write destroys it -- for a
    # signing key that is unrecoverable: every line it ever signed becomes
    # permanently unverifiable, and unlike most data loss there is no copy
    # anywhere to restore from. `os.replace` is atomic on POSIX and on
    # Windows, so there is no instant at which the key is absent. The temp
    # file is a sibling so the rename stays within one filesystem.
    tmp_path = path.with_name(f"{path.name}.new-{os.getpid()}")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    try:
        try:
            os.write(fd, pem_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, 0o600)
        if replace:
            os.replace(tmp_path, path)
        else:
            # Preserve the refuse-to-overwrite contract: `link` fails with
            # `FileExistsError` if the target exists, and never clobbers.
            os.link(tmp_path, path)
            os.unlink(tmp_path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise
    os.chmod(path, 0o600)
    del private_key, pem_bytes
    return SoftwareFileKeyProvider(path)


# ---------------------------------------------------------------------------
# "os-keystore" adapter
# ---------------------------------------------------------------------------

#: The 32-byte Ed25519 seed is what goes into the keystore, base64 (ASCII)
#: so all three backends can treat it as a text secret -- the macOS and
#: Secret Service command-line tools are line-oriented, and DPAPI does not
#: care either way. The seed, not a PKCS8 PEM: it is the smallest complete
#: representation, and keeping it out of PEM form means this module never
#: builds a ``BEGIN``/``END`` banner pair anywhere.
_OS_KEYSTORE_ALGORITHM = "ed25519"

#: Keychain / Secret Service item coordinates. ``service`` identifies the
#: application, ``account`` namespaces by harness, so two harnesses on one
#: machine get two keys rather than silently sharing one.
_KEYSTORE_SERVICE_DEFAULT = "athenaeum-witness-signing-key"

#: Default subprocess budget, deliberately equal to
#: :func:`ledger.append_line`'s own ``sign_timeout`` default. A keystore that
#: needs longer than the ledger is willing to wait has already lost the race:
#: the ledger abandons the signing thread and degrades the line to unsigned,
#: so a larger budget here would only keep a doomed child process alive.
_KEYSTORE_TIMEOUT_DEFAULT = 2.0

#: Backend names, as accepted by ``ATHENAEUM_WITNESS_KEYSTORE_BACKEND`` and
#: :func:`resolve_keystore_backend`'s ``backend=`` argument.
KEYSTORE_BACKENDS: tuple[str, ...] = (
    "macos-keychain",
    "secret-service",
    "windows-dpapi",
)


class KeystoreItemAbsent(ledger.KeyUnavailable):
    """The keystore answered, and it holds no signing key item.

    A SUBCLASS of :class:`ledger.KeyUnavailable`, so every degrade path keeps
    treating it as "cannot sign right now" with no special case. What it adds
    is the distinction :func:`generate_and_store_keystore_key` needs: "there
    is nothing here" is safe to write over, while "I could not tell you what
    is here" (a locked keychain, a timeout, a tool that is not installed, a
    blob this user cannot decrypt) is not. Collapsing the two is how a
    `keygen` without ``--force`` would overwrite a live signing key during a
    transient keystore failure -- and every line that key ever signed becomes
    permanently unverifiable, with no copy anywhere to restore from. Reported
    on the ledger line as ``key.error: "KeystoreItemAbsent"``, which also
    tells an operator "you never created a key" rather than "something is
    wrong".
    """


@runtime_checkable
class KeystoreBackend(Protocol):
    """One OS keystore, reduced to "put a secret in" / "get it back out".

    Deliberately NOT a key provider: a backend knows nothing about Ed25519,
    signing, or the strength vocabulary. :class:`OsKeystoreKeyProvider`
    holds the cryptography and treats the backend as dumb storage, which is
    what lets all three platforms share one provider and one test for the
    signing behaviour.

    A backend raises :class:`ledger.KeyUnavailable` when the keystore is
    absent, locked, slow, or simply has no item -- and logs NOTHING. The
    single process-wide warning is the provider's job (see
    :meth:`OsKeystoreKeyProvider._seed`), because
    :func:`generate_and_store_keystore_key` probes for an existing secret on
    purpose and must not emit a warning for a miss it expects.
    """

    def name(self) -> str: ...

    def store(self, secret: bytes) -> None: ...

    def load(self) -> bytes: ...


def _run_keystore_tool(
    argv: list[str],
    *,
    input_bytes: bytes | None,
    timeout: float,
    backend: str,
    action: str,
    absent_returncodes: tuple[int, ...] = (),
) -> bytes:
    """Run *argv*, feeding *input_bytes* on **stdin**, and return stdout.

    The one place this module shells out, so the "no secret on argv" rule
    has exactly one enforcement point. Every caller passes key material as
    *input_bytes* and never inside *argv*; ``tests/
    test_athenaeum_witness_signing.py``'s ``TestKeystoreArgvHygiene`` asserts
    that by inspecting the real ``subprocess`` boundary, not this function's
    signature.

    Why stdin rather than a temp file: argv is world-readable on every
    platform (``ps``, ``/proc/<pid>/cmdline``), and a temp file would put
    the seed back on disk unencrypted, which is the exact thing the
    ``os-keystore`` tier exists to stop. A pipe is readable only by the two
    processes on its ends.

    Any failure -- tool missing, non-zero exit, timeout -- becomes
    :class:`ledger.KeyUnavailable`, except an exit code in
    *absent_returncodes*, which is the tool's way of saying "no such item"
    and becomes :class:`KeystoreItemAbsent`. Nothing here logs: see
    :class:`KeystoreBackend`.

    ``start_new_session=True`` puts the child in its own session with NO
    controlling terminal. Two reasons, and the first is not cosmetic: a
    keystore tool that wants a passphrase reaches for ``/dev/tty`` rather
    than stdin, so a child that inherits the operator's terminal can sit at
    a prompt until the timeout fires. Detached, it cannot -- it either reads
    the pipe or fails cleanly. The second is that a per-prompt hook must
    never be able to grab the terminal out from under the session it is
    observing.
    """
    try:
        # Fixed argv, never a shell, and the secret rides on stdin only.
        completed = subprocess.run(
            argv,
            input=input_bytes if input_bytes is not None else b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        raise ledger.KeyUnavailable(
            f"{backend}: {argv[0]} is not installed (cannot {action} the signing key)"
        ) from exc
    except OSError as exc:
        raise ledger.KeyUnavailable(f"{backend}: cannot run {argv[0]} ({exc})") from exc
    except subprocess.TimeoutExpired as exc:
        raise ledger.KeyUnavailable(
            f"{backend}: {argv[0]} exceeded {timeout}s trying to {action} the signing key"
        ) from exc
    if completed.returncode in absent_returncodes:
        raise KeystoreItemAbsent(f"{backend}: no signing key item found")
    if completed.returncode != 0:
        # stderr is NOT included: a keystore tool echoes back the arguments
        # it was given, and while this module never puts the secret there,
        # a message built from a child's output is not ours to vouch for.
        raise ledger.KeyUnavailable(
            f"{backend}: {argv[0]} exited {completed.returncode} trying to {action} "
            "the signing key"
        )
    return bytes(completed.stdout)


class MacOsKeychainBackend:
    """macOS Keychain, through ``security(1)``.

    **The store goes through ``security -i``, and that is load-bearing.** The
    obvious shape, ``add-generic-password ... -w <secret>``, is the recipe
    every macOS note writes down and it puts the seed on argv, which this
    tier exists to avoid. The next obvious shape, a valueless ``-w`` with the
    secret on stdin, trades that for a worse problem: a valueless ``-w``
    makes ``security`` PROMPT, and a passphrase prompt reads ``/dev/tty``,
    not stdin -- so against a terminal it blocks until the timeout and
    against a pipe its behaviour is not something this module should be
    betting a signing key on.

    ``security -i`` reads *commands* from stdin until EOF. So the command
    text carries the known-good ``-w <value>`` form, no prompt is involved,
    and the secret still never touches argv: it arrives over a pipe,
    invisible to ``ps`` and ``/proc/<pid>/cmdline``. ``-U`` updates an
    existing item rather than failing on a duplicate.

    Because interactive mode's exit code is not a contract this module can
    lean on, :func:`generate_and_store_keystore_key` reads the item back and
    compares it after every store -- which is the right discipline for all
    three backends anyway, and is what turns "did the write land?" from an
    assumption into a checked fact.

    The read stays a direct ``find-generic-password -w`` invocation (the
    secret is only ever on the way OUT there, and exit 44 is
    ``errSecItemNotFound`` -- a genuinely absent item, distinct from a
    keystore that could not answer).
    """

    def __init__(
        self,
        *,
        service: str = _KEYSTORE_SERVICE_DEFAULT,
        account: str,
        timeout: float = _KEYSTORE_TIMEOUT_DEFAULT,
    ) -> None:
        self.service = service
        self.account = account
        self.timeout = timeout

    def name(self) -> str:
        return "macos-keychain"

    def store(self, secret: bytes) -> None:
        # The command text (secret included) travels on stdin, never argv.
        # Base64 needs no quoting -- `+`, `/` and `=` are not special to
        # `security`'s own argument splitter, and there is no whitespace.
        command = (
            b"add-generic-password -a "
            + self.account.encode("utf-8")
            + b" -s "
            + self.service.encode("utf-8")
            + b" -U -w "
            + secret
            + b"\n"
        )
        _run_keystore_tool(
            ["security", "-i"],
            input_bytes=command,
            timeout=self.timeout,
            backend=self.name(),
            action="store",
        )

    def load(self) -> bytes:
        out = _run_keystore_tool(
            [
                "security",
                "find-generic-password",
                "-a",
                self.account,
                "-s",
                self.service,
                "-w",
            ],
            input_bytes=None,
            timeout=self.timeout,
            backend=self.name(),
            action="read",
            # 44 is `errSecItemNotFound`.
            absent_returncodes=(44,),
        )
        secret = out.strip()
        if not secret:
            raise KeystoreItemAbsent(f"{self.name()}: no signing key item found")
        return secret


class SecretServiceBackend:
    """Linux Secret Service (gnome-keyring, KWallet, …) through ``secret-tool``.

    ``secret-tool store`` reads the secret from stdin by design; the
    attribute pairs on argv are lookup coordinates, never key material.
    """

    def __init__(
        self,
        *,
        service: str = _KEYSTORE_SERVICE_DEFAULT,
        account: str,
        timeout: float = _KEYSTORE_TIMEOUT_DEFAULT,
    ) -> None:
        self.service = service
        self.account = account
        self.timeout = timeout

    def name(self) -> str:
        return "secret-service"

    def store(self, secret: bytes) -> None:
        _run_keystore_tool(
            [
                "secret-tool",
                "store",
                "--label",
                f"{self.service} ({self.account})",
                "service",
                self.service,
                "account",
                self.account,
            ],
            # No trailing newline: `secret-tool` stores stdin verbatim, and
            # `lookup` would hand the newline straight back.
            input_bytes=secret,
            timeout=self.timeout,
            backend=self.name(),
            action="store",
        )

    def load(self) -> bytes:
        out = _run_keystore_tool(
            [
                "secret-tool",
                "lookup",
                "service",
                self.service,
                "account",
                self.account,
            ],
            input_bytes=None,
            timeout=self.timeout,
            backend=self.name(),
            action="read",
            # libsecret exits 1 from `lookup` when nothing matches.
            absent_returncodes=(1,),
        )
        secret = out.strip()
        if not secret:
            # Older `secret-tool lookup` exits 0 with empty output when
            # nothing matches, so a zero exit is not evidence of an item.
            raise KeystoreItemAbsent(f"{self.name()}: no signing key item found")
        return secret


def _dpapi_libraries() -> tuple[Any, Any]:  # pragma: no cover - Windows only
    """``(crypt32, kernel32)`` via ``ctypes.windll``.

    The seam the DPAPI tests replace. Everything else in
    :func:`_dpapi_transform` -- the ``DATA_BLOB`` marshalling, the out-param
    read, the ``LocalFree`` -- runs for real against the fakes, so the
    marshalling is covered on a non-Windows host; only this three-line
    platform binding is not.
    """
    import ctypes

    windll = ctypes.windll  # type: ignore[attr-defined]  # Windows-only attribute
    return windll.crypt32, windll.kernel32


def _dpapi_transform(data: bytes, *, encrypt: bool) -> bytes:
    """``CryptProtectData`` / ``CryptUnprotectData`` over *data*.

    Both calls take the same argument shape, so one function covers both
    directions. ``LocalFree`` is called on the output blob in a ``finally``:
    DPAPI allocates it with ``LocalAlloc`` and the caller owns it, and the
    one being leaked would be the DECRYPTED seed sitting in this process's
    heap until exit.
    """
    import ctypes

    class _DataBlob(ctypes.Structure):
        _fields_ = (
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        )

    crypt32, kernel32 = _dpapi_libraries()
    entry_point = "CryptProtectData" if encrypt else "CryptUnprotectData"
    buffer = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(
        len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))
    )
    blob_out = _DataBlob()
    description = ctypes.c_wchar_p("athenaeum-witness signing key") if encrypt else None
    #: `CRYPTPROTECT_UI_FORBIDDEN` (0x1): never put a UI prompt in front of a
    #: prompt hook. A key that needs a dialog is an unavailable key here.
    ok = getattr(crypt32, entry_point)(
        ctypes.byref(blob_in),
        description,
        None,
        None,
        None,
        0x1,
        ctypes.byref(blob_out),
    )
    if not ok:
        raise ledger.KeyUnavailable(f"windows-dpapi: {entry_point} returned failure")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


#: ``O_BINARY`` is Windows-only and absent elsewhere, hence the ``getattr``.
#: Without it the CRT opens the descriptor in TEXT mode and ``os.write``
#: translates every ``0x0A`` in the DPAPI ciphertext into ``0x0D 0x0A``, so
#: the blob that comes back off disk is not the blob that was protected and
#: ``CryptUnprotectData`` fails -- on the one platform the backend exists
#: for, and only for ciphertext that happens to contain a newline byte.
_DPAPI_BLOB_OPEN_FLAGS = (
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
)


class WindowsDpapiBackend:
    """Windows DPAPI: the seed is encrypted with ``CryptProtectData`` and the
    protected blob is kept in a file.

    DPAPI has no store of its own -- it hands back ciphertext bound to the
    user account, and where that lives is the caller's problem. So unlike
    the other two backends this one owns a file path; what sits on disk is
    the protected blob, never the seed, and nothing is ever passed on argv
    because nothing is ever executed.
    """

    def __init__(self, *, blob_path: str | os.PathLike[str]) -> None:
        self.blob_path = Path(blob_path)

    def name(self) -> str:
        return "windows-dpapi"

    def store(self, secret: bytes) -> None:
        protected = _dpapi_transform(secret, encrypt=True)
        path = self.blob_path
        path.parent.mkdir(parents=True, exist_ok=True)
        # Same atomic-replace discipline as `generate_and_write_key`: a
        # sibling temp file at 0600, fsynced, then `os.replace`d, so an
        # interrupted write can never leave a truncated blob in position --
        # which for a signing key means every line it signed becomes
        # unverifiable, with no copy anywhere to restore from.
        tmp_path = path.with_name(f"{path.name}.new-{os.getpid()}")
        fd = os.open(str(tmp_path), _DPAPI_BLOB_OPEN_FLAGS, 0o600)
        try:
            try:
                os.write(fd, protected)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            raise
        os.chmod(path, 0o600)

    def load(self) -> bytes:
        try:
            protected = self.blob_path.read_bytes()
        except FileNotFoundError as exc:
            # No file is the one unambiguous "there is no key here".
            raise KeystoreItemAbsent(
                f"{self.name()}: no protected blob at {self.blob_path}"
            ) from exc
        except OSError as exc:
            # A permission error or an I/O fault is NOT evidence of absence;
            # overwriting on the strength of it would destroy a live key.
            raise ledger.KeyUnavailable(
                f"{self.name()}: protected blob unreadable at {self.blob_path}"
            ) from exc
        if not protected:
            raise KeystoreItemAbsent(
                f"{self.name()}: protected blob at {self.blob_path} is empty"
            )
        # A blob that will not decrypt stays a plain KeyUnavailable: it is
        # most likely a real key belonging to another user profile, which is
        # exactly what must not be overwritten.
        return _dpapi_transform(protected, encrypt=False).strip()


def resolve_keystore_blob_path(
    harness: str,
    *,
    override: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the Windows DPAPI protected-blob path for *harness*.

    Precedence mirrors :func:`resolve_key_path`: ``override`` argument >
    ``ATHENAEUM_WITNESS_KEYSTORE_BLOB_PATH`` env > ``<ledger_dir>/keys/
    ed25519.dpapi``. Built from :func:`ledger._resolve_ledger_dir`, never a
    home-directory literal.
    """
    if override is not None:
        return Path(override).expanduser()
    environ = env if env is not None else os.environ
    env_path = environ.get("ATHENAEUM_WITNESS_KEYSTORE_BLOB_PATH")
    if env_path:
        return Path(env_path).expanduser()
    return ledger._resolve_ledger_dir(harness) / "keys" / "ed25519.dpapi"


def _default_keystore_backend_name(platform: str) -> str:
    """The backend this platform implies.

    ``darwin`` and the Windows platform strings are recognized explicitly;
    everything else falls through to Secret Service, which is the right
    answer for Linux and the right FAILURE for anything else -- an absent
    ``secret-tool`` degrades to an unsigned line with one warning, which
    beats raising on an unrecognized ``sys.platform``.
    """
    if platform == "darwin":
        return "macos-keychain"
    if platform.startswith("win") or platform == "cygwin":
        return "windows-dpapi"
    return "secret-service"


def resolve_keystore_backend(
    harness: str,
    *,
    backend: str | None = None,
    service: str | None = None,
    account: str | None = None,
    blob_path: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
    timeout: float = _KEYSTORE_TIMEOUT_DEFAULT,
) -> KeystoreBackend:
    """Build the :class:`KeystoreBackend` for *harness*.

    Backend precedence: ``backend`` argument >
    ``ATHENAEUM_WITNESS_KEYSTORE_BACKEND`` env > :data:`sys.platform`. The item
    coordinates follow the same shape: ``service``/``account`` arguments >
    ``ATHENAEUM_WITNESS_KEYSTORE_SERVICE``/``ATHENAEUM_WITNESS_KEYSTORE_ACCOUNT`` env
    > :data:`_KEYSTORE_SERVICE_DEFAULT` and *harness*. Namespacing the
    account by harness means two harnesses on one machine hold two keys, so
    a ledger's ``key.id`` stays stable per harness.

    Raises :class:`ValueError` for an unknown backend name -- a typo in an
    env var should say so, not silently fall back to a different keystore.
    """
    environ = env if env is not None else os.environ
    name = backend if backend is not None else environ.get("ATHENAEUM_WITNESS_KEYSTORE_BACKEND")
    name = name or _default_keystore_backend_name(
        platform if platform is not None else sys.platform
    )
    if name not in KEYSTORE_BACKENDS:
        raise ValueError(
            f"unknown ATHENAEUM_WITNESS_KEYSTORE_BACKEND {name!r}; known backends are "
            f"{', '.join(KEYSTORE_BACKENDS)}"
        )
    if name == "windows-dpapi":
        return WindowsDpapiBackend(
            blob_path=resolve_keystore_blob_path(harness, override=blob_path, env=environ)
        )
    resolved_service = (
        service
        if service is not None
        else environ.get("ATHENAEUM_WITNESS_KEYSTORE_SERVICE") or _KEYSTORE_SERVICE_DEFAULT
    )
    resolved_account = (
        account
        if account is not None
        else environ.get("ATHENAEUM_WITNESS_KEYSTORE_ACCOUNT") or harness
    )
    if name == "macos-keychain":
        return MacOsKeychainBackend(
            service=resolved_service, account=resolved_account, timeout=timeout
        )
    return SecretServiceBackend(
        service=resolved_service, account=resolved_account, timeout=timeout
    )


class OsKeystoreKeyProvider:
    """Ed25519 seed held in an OS keystore; signing happens in THIS process.

    **What this tier protects, and what it does not.** The seed is encrypted
    at rest by the OS, so a stolen disk or a backup does not yield a usable
    signing key -- and that is the whole of it. The user's own session can
    read the item back without a prompt (that is what makes it free of
    per-turn friction), so any process running as the same user can ask for
    a signature exactly as the hook does. ``presence_required()`` is
    therefore ``False``: nothing here proves a human was present. Only the
    hardware tiers change that picture.

    The seed is read from the keystore fresh on every call that needs it and
    never cached on the instance, the same discipline
    :class:`SoftwareFileKeyProvider` follows for its key file. One appended
    line therefore costs two keystore reads (``key_id`` then ``sign``);
    both are local IPC, and a keystore slow enough for that to matter is one
    the ledger's 2s ``sign_timeout`` was going to abandon anyway.
    """

    def __init__(self, backend: KeystoreBackend) -> None:
        self.backend = backend

    def _seed(self) -> bytes:
        """The raw 32-byte Ed25519 seed, or :class:`ledger.KeyUnavailable`.

        The one place the process-wide warning is emitted (shared with
        :class:`SoftwareFileKeyProvider` through
        :func:`_warn_key_unavailable_once`, so an "unavailable keystore
        produces one warning" guarantee holds for the process, not per
        provider instance or per appended line).
        """
        try:
            encoded = self.backend.load()
        except ledger.KeyUnavailable as exc:
            _warn_key_unavailable_once(
                f"athenaeum-witness: the {self.backend.name()} signing key is unavailable "
                f"({exc}) -- signing lines unsigned for the rest of this process"
            )
            raise
        try:
            seed = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            _warn_key_unavailable_once(
                f"athenaeum-witness: the {self.backend.name()} signing key item does not "
                "decode as base64 -- signing lines unsigned for the rest of this process"
            )
            raise ledger.KeyUnavailable(
                f"{self.backend.name()}: signing key item is not base64"
            ) from exc
        if len(seed) != 32:
            _warn_key_unavailable_once(
                f"athenaeum-witness: the {self.backend.name()} signing key item is "
                f"{len(seed)} bytes, not a 32-byte Ed25519 seed -- signing lines "
                "unsigned for the rest of this process"
            )
            raise ledger.KeyUnavailable(
                f"{self.backend.name()}: signing key item is {len(seed)} bytes, "
                "not a 32-byte Ed25519 seed"
            )
        return seed

    def _load_private_key(self) -> object:
        seed = self._seed()
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError as exc:
            _warn_key_unavailable_once(
                "athenaeum-witness: the 'cryptography' package is not installed "
                "(pip install cryptography) -- signing lines unsigned for "
                "the rest of this process"
            )
            raise ledger.KeyUnavailable("cryptography is not installed") from exc
        return Ed25519PrivateKey.from_private_bytes(seed)

    def _public_bytes(self) -> bytes:
        private_key = self._load_private_key()
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)  # type: ignore[attr-defined]

    def key_id(self) -> str:
        return derive_key_id(self._public_bytes(), _OS_KEYSTORE_ALGORITHM)

    def algorithm(self) -> str:
        return _OS_KEYSTORE_ALGORITHM

    def strength(self) -> str:
        return "os-keystore"

    def presence_required(self) -> bool:
        return False

    def sign(self, payload: bytes) -> bytes:
        private_key = self._load_private_key()
        return bytes(private_key.sign(payload))  # type: ignore[attr-defined]

    def public_key(self) -> bytes:
        return self._public_bytes()


def generate_and_store_keystore_key(
    backend: KeystoreBackend, *, replace: bool = False
) -> OsKeystoreKeyProvider:
    """Generate a fresh Ed25519 key and put its seed in *backend*.

    Refuses to overwrite an existing item unless *replace* is true, for the
    reason :func:`generate_and_write_key` refuses: replacing a signing key
    makes every line it ever signed permanently unverifiable, and there is
    no copy anywhere to restore from.

    **Only :class:`KeystoreItemAbsent` counts as "nothing to lose".** Any
    other :class:`ledger.KeyUnavailable` from the probe -- a locked keychain,
    a timeout, a tool that is not installed, a blob this user cannot decrypt
    -- means the keystore could not say what it holds, and is re-raised.
    Treating "I cannot tell" as "it is empty" is how a transient failure
    turns into an unrecoverable one.

    **The store is verified by reading it back.** `security -i`'s per-command
    exit status is not a contract this module leans on, and the same question
    ("did the write actually land?") applies to every backend; comparing the
    item against what was just written answers it rather than assuming it. A
    mismatch raises :class:`ledger.KeyUnavailable` instead of returning a
    provider that cannot sign.

    The probe deliberately calls the backend directly rather than through
    :meth:`OsKeystoreKeyProvider._seed` -- a miss here is the EXPECTED
    outcome and must not emit the process-wide "key unavailable" warning.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    if not replace:
        try:
            existing = backend.load()
        except KeystoreItemAbsent:
            existing = b""
        if existing:
            raise FileExistsError(
                f"a {backend.name()} signing key already exists; refusing to replace it"
            )
    private_key = Ed25519PrivateKey.generate()
    seed = private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    encoded = base64.b64encode(seed)
    try:
        backend.store(encoded)
        try:
            read_back = backend.load()
        except ledger.KeyUnavailable as exc:
            # Including KeystoreItemAbsent: the item was just written, so
            # "there is nothing here" means the write did not land, and
            # attributing it to absence would send the operator looking in
            # the wrong place.
            raise ledger.KeyUnavailable(
                f"{backend.name()}: the signing key did not read back as stored ({exc})"
            ) from exc
        if read_back != encoded:
            raise ledger.KeyUnavailable(
                f"{backend.name()}: the signing key did not read back as stored"
            )
    finally:
        del seed, encoded, private_key
    return OsKeystoreKeyProvider(backend)


# ---------------------------------------------------------------------------
# Selection (env / override)
# ---------------------------------------------------------------------------

_DEFAULT_PROVIDER = "none"


def resolve_key_path(
    harness: str,
    *,
    override: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the ``software-file`` key path for *harness*.

    Precedence: ``override`` argument > ``ATHENAEUM_WITNESS_KEY_PATH`` env >
    ``<user config dir>/athenaeum-witness/keys/ed25519.pem`` (see
    :func:`user_config_dir`) -- never under the ledger directory, so a key
    never travels with a ledger that is copied or shipped. *harness* is kept
    for call-site compatibility; the key is per OS account, not per harness.
    This is the explicit ``keygen`` PEM key; the hook's device key is a
    separate raw key managed by :func:`prepare_hook_signing`. Built from
    :data:`os.environ`, never from a hardcoded home-directory literal (the
    public-safe-lint gate rejects that shape even in test fixtures).
    """
    if override is not None:
        return Path(override).expanduser()
    environ = env if env is not None else os.environ
    env_path = environ.get("ATHENAEUM_WITNESS_KEY_PATH")
    if env_path:
        return Path(env_path).expanduser()
    return athenaeum_witness_config_dir(environ) / "keys" / "ed25519.pem"


def resolve_key_provider(
    harness: str,
    *,
    provider: str | None = None,
    key_path: str | os.PathLike[str] | None = None,
    keystore_backend: str | None = None,
    se_helper: str | os.PathLike[str] | None = None,
    tpm_backend: str | None = None,
    tpm_key_id: str | None = None,
    env: Mapping[str, str] | None = None,
) -> ledger.KeyProviderLike | None:
    """Resolve a key provider from config, the ``ATHENAEUM_WITNESS_KEY_PROVIDER``
    / ``ATHENAEUM_WITNESS_KEY_PATH`` env precedent :func:`ledger._resolve_ledger_dir`
    sets for ``ATHENAEUM_WITNESS_DIR``.

    Precedence: ``provider`` argument > ``ATHENAEUM_WITNESS_KEY_PROVIDER`` env >
    default ``"none"``. Returns ``None`` for ``"none"`` -- not a
    :class:`NoneKeyProvider` instance -- so the caller can hand the result
    straight to :func:`ledger.append_line`'s ``key_provider=`` parameter and
    get exactly today's unsigned-line behaviour with zero extra code path.

    ``"os-keystore"`` builds an :class:`OsKeystoreKeyProvider` over the
    backend :func:`resolve_keystore_backend` picks for this platform. It is
    constructed WITHOUT touching the keystore: resolution must not fail, or
    even stall, because a keystore is locked -- an unavailable keystore
    shows up later as an unsigned line plus one warning, which is the whole
    point of the degrade path.

    ``"secure-enclave"`` builds a
    :class:`athenaeum_witness.secure_enclave.SecureEnclaveKeyProvider` over the
    Swift helper :func:`athenaeum_witness.secure_enclave.resolve_helper_path`
    resolves (``se_helper`` argument > ``ATHENAEUM_WITNESS_SE_HELPER`` env >
    ``"athenaeum-witness-se"`` on ``PATH``) and the key-blob path
    :func:`athenaeum_witness.secure_enclave.resolve_key_path` resolves (the
    same ``key_path`` argument / ``ATHENAEUM_WITNESS_SE_KEY_PATH`` env /
    ledger-dir-default idiom ``"software-file"`` uses above). Like
    ``"os-keystore"``, construction never touches the helper or the
    enclave: an unavailable Secure Enclave shows up later as an unsigned
    line plus one warning, never a resolution-time failure.

    ``"tpm"`` builds a
    :class:`athenaeum_witness.tpm.TpmKeyProvider` over the backend
    :func:`athenaeum_witness.tpm.resolve_tpm_backend` picks for this platform
    (``tpm_backend`` argument > ``ATHENAEUM_WITNESS_TPM_BACKEND`` env > this
    platform's default) and the key identifier it resolves (``tpm_key_id``
    argument > ``ATHENAEUM_WITNESS_TPM_KEY_ID`` env > a per-backend default).
    Like ``"os-keystore"`` and ``"secure-enclave"``, construction never
    touches the TPM or the PowerShell helper: an unavailable TPM shows up
    later as an unsigned line plus one warning, never a resolution-time
    failure.

    Raises :class:`ValueError` for any other unrecognized provider name
    (``hardware-presence`` is a real vocabulary entry but has no adapter).
    """
    environ = env if env is not None else os.environ
    name = provider if provider is not None else environ.get("ATHENAEUM_WITNESS_KEY_PROVIDER")
    name = name or _DEFAULT_PROVIDER
    if name == "none":
        return None
    if name == "software-file":
        return SoftwareFileKeyProvider(resolve_key_path(harness, override=key_path, env=environ))
    if name == "os-keystore":
        return OsKeystoreKeyProvider(
            resolve_keystore_backend(harness, backend=keystore_backend, env=environ)
        )
    if name == "secure-enclave":
        # Function-local import, not a module-level one: `secure_enclave`
        # imports THIS module (for `derive_key_id` / `ledger.KeyUnavailable`
        # / `_run_keystore_tool`), so importing it back at module scope
        # here would make the dependency two-way. Deferring it to inside
        # this branch keeps the direction one-way: `signing` depends on
        # nothing new, `secure_enclave` depends on `signing` -- the same
        # function-local-import discipline this module already applies to
        # `cryptography` and `ctypes`.
        from athenaeum_witness import secure_enclave

        return secure_enclave.SecureEnclaveKeyProvider(
            helper_path=secure_enclave.resolve_helper_path(override=se_helper, env=environ),
            key_path=secure_enclave.resolve_key_path(harness, override=key_path, env=environ),
        )
    if name == "tpm":
        # Function-local import, not a module-level one: `tpm` imports
        # THIS module (for `derive_key_id` / `ledger.KeyUnavailable` /
        # `_run_keystore_tool`), so importing it back at module scope here
        # would make the dependency two-way. Deferring it to inside this
        # branch keeps the direction one-way, the same discipline the
        # `secure-enclave` branch above already applies.
        from athenaeum_witness import tpm

        return tpm.TpmKeyProvider(
            tpm.resolve_tpm_backend(
                harness, backend=tpm_backend, key_id=tpm_key_id, env=environ
            )
        )
    raise ValueError(
        f"unknown ATHENAEUM_WITNESS_KEY_PROVIDER {name!r}; shipped adapters are "
        "'none', 'software-file', 'os-keystore', 'secure-enclave' and 'tpm'"
    )


# ---------------------------------------------------------------------------
# Device tiers: the support matrix and the recorded choice
# ---------------------------------------------------------------------------

#: Shown by ``keygen`` and ``status`` for the macOS hardware tier whenever the
#: override variable lets it through. README, SECURITY.md and the helper's
#: README carry the same wording and make no security claim for this tier.
SECURE_ENCLAVE_BETA_WARNING = (
    "the macOS hardware tier (Secure Enclave) is an untested beta, for "
    "experimental use only: no security claim is made for it"
)

_LINUX_TPM_REASON = (
    "the Linux TPM tier is refused: the TPM holds one key per machine, and "
    "anyone who can boot the machine can use it"
)


class TierRefused(Exception):
    """The (platform, tier) pair may not be used. ``str()`` is the message."""


def current_platform() -> str:
    """``macos``, ``linux`` or ``windows`` (else ``sys.platform``): the platform
    names ``SUPPORTED_TIERS.json`` uses."""
    plat = sys.platform
    if plat == "darwin":
        return "macos"
    if plat.startswith("linux"):
        return "linux"
    if plat.startswith("win") or plat == "cygwin":
        return "windows"
    return plat


def load_supported_tiers() -> list[dict[str, str]]:
    """The entries of ``SUPPORTED_TIERS.json``: ``{platform, tier, measurement}``,
    each a pair with a recorded run, which ``measurement`` names together with
    where it ran: a CI job on GitHub-hosted runners, a physical machine, or a
    container."""
    import json
    from importlib import resources

    text = resources.files("athenaeum_witness").joinpath("SUPPORTED_TIERS.json").read_text("utf-8")
    entries = json.loads(text)
    return [dict(entry) for entry in entries]


def unverified_tier_allowed(env: Mapping[str, str] | None = None) -> bool:
    environ = env if env is not None else os.environ
    return environ.get(ALLOW_UNVERIFIED_TIER_ENV) == "1"


def check_tier(
    platform: str, tier: str, env: Mapping[str, str] | None = None
) -> str | None:
    """Raise :class:`TierRefused` unless (*platform*, *tier*) may be used; return
    the warning to print when the override let an unrecorded pair through.

    The file tier is never refused when listed. Linux hardware (TPM) is refused
    even with the override. The macOS hardware tier is never listed in this
    release; without the override it is refused as an untested beta."""
    if tier == "hardware" and platform == "linux":
        raise TierRefused(_LINUX_TPM_REASON)
    if any(e.get("platform") == platform and e.get("tier") == tier for e in load_supported_tiers()):
        return None
    allowed = unverified_tier_allowed(env)
    if platform == "macos" and tier == "hardware":
        if allowed:
            return SECURE_ENCLAVE_BETA_WARNING
        raise TierRefused(
            f"{SECURE_ENCLAVE_BETA_WARNING}. No signed helper is shipped: build "
            "athenaeum-witness-se yourself from tools/athenaeum-witness-se/. To opt in, set "
            f"{ALLOW_UNVERIFIED_TIER_ENV}=1."
        )
    if allowed:
        return (
            f"tier {tier!r} on {platform} has no recorded run in "
            f"SUPPORTED_TIERS.json; proceeding because {ALLOW_UNVERIFIED_TIER_ENV}=1"
        )
    raise TierRefused(
        f"tier {tier!r} on {platform} has no recorded run in "
        f"SUPPORTED_TIERS.json (missing record: platform={platform}, tier={tier}). "
        f"{ALLOW_UNVERIFIED_TIER_ENV}=1 exists only to perform that run."
    )


def read_tier_config(config_dir: Path) -> dict[str, Any] | None:
    """The tier ``keygen --tier`` recorded under *config_dir*, ``None`` if none."""
    import json

    try:
        cfg = json.loads((config_dir / _TIER_CONFIG_NAME).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise SigningUnavailable("tier-config-unreadable") from exc
    if not isinstance(cfg, dict) or cfg.get("tier") not in TIERS:
        raise SigningUnavailable("tier-config-unreadable")
    return cfg


def write_tier_config(config_dir: Path, cfg: Mapping[str, Any]) -> None:
    """Record the chosen tier atomically, mode 0600."""
    import json

    config_dir.mkdir(parents=True, exist_ok=True)
    tmp = config_dir / f".{_TIER_CONFIG_NAME}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_BINARY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(dict(cfg), sort_keys=True))
    os.replace(tmp, config_dir / _TIER_CONFIG_NAME)


def device_provider_from_config(
    cfg: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    timeout: float = _KEYSTORE_TIMEOUT_DEFAULT,
) -> ledger.KeyProviderLike:
    """The device-key provider a recorded keychain or hardware tier names.
    Construction never touches the keystore, helper or TPM."""
    environ = env if env is not None else os.environ
    harness = str(cfg.get("harness") or "claude-code")
    provider = cfg.get("provider")
    if provider == "os-keystore":
        return OsKeystoreKeyProvider(
            resolve_keystore_backend(
                harness,
                backend=cfg.get("keystore_backend"),
                blob_path=cfg.get("blob_path"),
                env=environ,
                timeout=timeout,
            )
        )
    if provider == "secure-enclave":
        from athenaeum_witness import secure_enclave

        return secure_enclave.SecureEnclaveKeyProvider(
            helper_path=secure_enclave.resolve_helper_path(
                override=cfg.get("se_helper"), env=environ
            ),
            key_path=str(cfg["key_path"]),
            timeout=timeout,
        )
    if provider == "tpm":
        from athenaeum_witness import tpm

        return tpm.TpmKeyProvider(
            tpm.resolve_tpm_backend(
                harness,
                backend=cfg.get("tpm_backend"),
                key_id=cfg.get("tpm_key_id"),
                env=environ,
                timeout=timeout,
            )
        )
    raise SigningUnavailable("tier-config-unreadable", f"provider {provider!r}")


# ---------------------------------------------------------------------------
# Hook signing: device key, per-session key, session certificate
# ---------------------------------------------------------------------------
#
# The file tier of the release-one design. A device key (raw Ed25519, one per
# OS account per device) signs a certificate for a per-session Ed25519 key;
# the session key signs every line of that session and the certificate rides
# in every line as ``key.cert``. For the file tier the certificate adds no
# security: both keys are files the same account can read. It exists so every
# tier, including the ones that will keep the device key out of reach, has ONE
# verification path: line -> session key -> certificate -> device key.
#
# Everything here uses only ``cryptography.hazmat.primitives.asymmetric.
# ed25519`` and raw key bytes. Importing ``cryptography.hazmat.primitives.
# serialization`` costs about 6 ms and this runs on every prompt, so nothing
# on this path may import it (``tests/test_athenaeum_witness_signing.py`` asserts
# it in a fresh interpreter).

#: How long a session certificate lives. Issuance is lazy (on the prompt that
#: finds none valid); there is no background renewal.
SESSION_CERT_TTL = timedelta(hours=12)

#: A cached certificate with less than this left is re-issued, so a line is
#: never stamped after its certificate expired.
_CERT_RENEW_MARGIN = timedelta(seconds=60)

#: Device key file names: ``keys/<16 hex>.key`` (raw 32-byte seed) and the
#: ``keys/current`` pointer that names the one in use.
_KEY_FILE_SUFFIX = ".key"
_KEY_POINTER_NAME = "current"
_KEY_HEX_RE = re.compile(r"[0-9a-f]{16}")

_SESSION_UNKNOWN = "unknown"
_SESSION_LOCK_TIMEOUT = 2.0
_WARN_STAMP_NAME = "warn-stamp"

#: The only storage claim the file tier makes, and it is a claim, not proof.
_FILE_TIER_STORAGE = {"tier": "file", "proof": "declared"}

#: The device-key tiers ``keygen --tier`` offers. The tier a certificate
#: declares in ``storage.tier`` comes from the provider that signed it.
TIERS = ("file", "keychain", "hardware")

#: Set to ``1`` to use a (platform, tier) pair that has no recorded run in
#: ``SUPPORTED_TIERS.json``. It exists only so that run can be performed.
ALLOW_UNVERIFIED_TIER_ENV = "ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER"

_TIER_CONFIG_NAME = "device-tier.json"

#: Time a hook run may spend issuing a hardware certificate: on the prompt
#: (the hook's own 2 s timeout) and at a ``session-start`` event (10 s).
PROMPT_ISSUE_BUDGET = 2.0
SESSION_START_ISSUE_BUDGET = 10.0

#: A failed prompt-time issuance spawns at most one detached retry per window.
_DETACHED_RETRY_WINDOW = timedelta(seconds=60)
DETACHED_ENV = "ATHENAEUM_WITNESS_DETACHED_ISSUANCE"


class SigningUnavailable(ledger.KeyUnavailable):
    """Signing could not be set up. ``reason`` is the short string a line
    records as ``key.error``."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def user_config_dir(env: Mapping[str, str] | None = None) -> Path:
    """The per-account configuration directory: ``%APPDATA%`` on Windows,
    else ``$XDG_CONFIG_HOME``, else ``$HOME/.config``."""
    environ = env if env is not None else os.environ
    if sys.platform == "win32":
        appdata = environ.get("APPDATA")
        return Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    xdg = environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser()
    return Path.home() / ".config"


def athenaeum_witness_config_dir(env: Mapping[str, str] | None = None) -> Path:
    """``<user config dir>/athenaeum-witness``: ``keys/``, ``sessions/``, the warn stamp."""
    return user_config_dir(env) / "athenaeum-witness"


def _ed25519() -> Any:
    """``Ed25519PrivateKey``, imported lazily; the one cryptography import the
    prompt path makes."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise SigningUnavailable("cryptography-missing") from exc
    return Ed25519PrivateKey


class RawEd25519KeyProvider:
    """An Ed25519 key held as its raw 32-byte seed. ``strength`` is
    ``software-file``. Never touches ``cryptography``'s serialization module."""

    def __init__(self, seed: bytes) -> None:
        try:
            self._key = _ed25519().from_private_bytes(seed)
        except ValueError as exc:
            raise SigningUnavailable("key-unreadable", "not a 32-byte Ed25519 seed") from exc
        self._public = bytes(self._key.public_key().public_bytes_raw())

    def key_id(self) -> str:
        return derive_key_id(self._public, _SOFTWARE_FILE_ALGORITHM)

    def algorithm(self) -> str:
        return _SOFTWARE_FILE_ALGORITHM

    def strength(self) -> str:
        return "software-file"

    def presence_required(self) -> bool:
        return False

    def sign(self, payload: bytes) -> bytes:
        return bytes(self._key.sign(payload))

    def public_key(self) -> bytes:
        return self._public


def _new_seed() -> bytes:
    return bytes(_ed25519().generate().private_bytes_raw())


def _write_exclusive(path: Path, data: bytes) -> bool:
    """Create *path* holding *data*, mode 0600, exclusively and atomically.

    The bytes go to a private temp file that is then ``os.link``ed into place:
    ``link`` fails if *path* exists (an exclusive create) and the file appears
    complete or not at all (a racing reader never sees a partial key). The
    mode is set with ``fchmod`` so the process umask cannot widen it. Returns
    ``False`` when *path* already existed.
    """
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    try:
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, path)
        except FileExistsError:
            return False
        return True
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def _read_seed(path: Path) -> bytes:
    try:
        seed = path.read_bytes()
    except OSError as exc:
        raise SigningUnavailable("key-unreadable", exc.__class__.__name__) from exc
    if len(seed) != 32:
        raise SigningUnavailable("key-unreadable", "wrong length")
    return seed


def _read_pointer(keys_dir: Path) -> str | None:
    """The hex id the ``current`` pointer names, ``None`` if there is none."""
    try:
        text = (keys_dir / _KEY_POINTER_NAME).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise SigningUnavailable("key-unreadable", "pointer") from exc
    if not _KEY_HEX_RE.fullmatch(text):
        raise SigningUnavailable("key-unreadable", "pointer")
    return text


def load_device_key(keys_dir: str | os.PathLike[str]) -> RawEd25519KeyProvider | None:
    """The device key *keys_dir*'s ``current`` pointer names, ``None`` if none exists."""
    keys = Path(keys_dir)
    hex_id = _read_pointer(keys)
    if hex_id is None:
        return None
    provider = RawEd25519KeyProvider(_read_seed(keys / f"{hex_id}{_KEY_FILE_SUFFIX}"))
    if provider.key_id() != f"{_SOFTWARE_FILE_ALGORITHM}:{hex_id}":
        raise SigningUnavailable("key-unreadable", "key does not match its name")
    return provider


def load_or_create_device_key(keys_dir: str | os.PathLike[str]) -> RawEd25519KeyProvider:
    """The device key, created on first use.

    Creation converges on ONE key however many processes race it. Each racer
    writes its own ``<hex>.key`` (the name is derived from the key, so it
    never collides), then tries to publish it by exclusively creating the
    ``current`` pointer. The winner keeps its key; a loser deletes its own key
    file and loads the winner's. The key file is complete before the pointer
    exists, so the pointer never names a missing or partial key.
    """
    keys = Path(keys_dir)
    keys.mkdir(parents=True, exist_ok=True, mode=0o700)
    for _ in range(3):
        existing = load_device_key(keys)
        if existing is not None:
            return existing
        seed = _new_seed()
        candidate = RawEd25519KeyProvider(seed)
        hex_id = candidate.key_id().split(":", 1)[1]
        key_path = keys / f"{hex_id}{_KEY_FILE_SUFFIX}"
        _write_exclusive(key_path, seed)
        if _write_exclusive(keys / _KEY_POINTER_NAME, f"{hex_id}\n".encode("ascii")):
            return candidate
        with contextlib.suppress(OSError):
            key_path.unlink()
    raise SigningUnavailable("key-create-failed")


def _utc(when: datetime | None = None) -> datetime:
    return (when or datetime.now(timezone.utc)).astimezone(timezone.utc)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _issue_session_cert(
    device: ledger.KeyProviderLike,
    session_public: bytes,
    *,
    session: str,
    ledger_id: str,
    not_before: datetime,
    tier: str = "file",
) -> dict[str, Any]:
    """A ``session-cert`` object signed by the device key; ``storage.tier``
    is *tier*, the provider's tier.

    ``cert_id`` is :func:`canon.object_digest` of the certificate without
    ``cert_id`` and ``sig`` (it cannot cover itself); ``sig`` is the device
    key's signature over ``canon.signing_input("session-cert", cert)``.
    """
    cert: dict[str, Any] = {
        "session_key": _b64(session_public),
        "device_key_id": device.key_id(),
        "device_alg": device.algorithm(),
        "storage": {"tier": tier, "proof": "declared"},
        "not_before": ledger._now_iso_ms(not_before),
        "not_after": ledger._now_iso_ms(not_before + SESSION_CERT_TTL),
        "ledger_id": ledger_id,
        "session": session,
    }
    cert["cert_id"] = canon.object_digest(cert)
    cert["sig"] = _b64(device.sign(canon.signing_input("session-cert", cert)))
    return cert


def verify_session_cert(cert: Mapping[str, Any], device_public_key: bytes) -> bool:
    """``True`` iff *cert*'s ``cert_id`` is the digest of its payload and its
    ``sig`` verifies under *device_public_key* (raw Ed25519) as a
    ``session-cert``. Never raises. Says nothing about validity dates, the
    ledger or the line: those are the caller's checks."""
    try:
        body = {k: v for k, v in cert.items() if k != "cert_id"}
        if cert.get("cert_id") != canon.object_digest(body):
            return False
        if cert.get("device_alg") != _SOFTWARE_FILE_ALGORITHM:
            return False
        sig = base64.b64decode(str(cert["sig"]), validate=True)
        return verify_signature(
            canon.signing_input("session-cert", cert),
            sig,
            device_public_key,
            _SOFTWARE_FILE_ALGORITHM,
        )
    except (KeyError, ValueError, TypeError):
        return False


@dataclass(frozen=True)
class HookSigning:
    """What the hook hands :func:`ledger.try_append_line`.

    ``key_provider`` + ``key_cert``: sign with the session key and embed the
    certificate. ``key_error``: write the line unsigned and record why.
    Neither: signing is switched off (``ATHENAEUM_WITNESS_KEY_PROVIDER=none``).
    ``ledger_busy``: ``ledger.lock`` was not taken in time while issuing the
    certificate, so the caller should skip the line as it does for any lock
    timeout.
    """

    key_provider: ledger.KeyProviderLike | None = None
    key_cert: Mapping[str, Any] | None = None
    key_error: str | None = None
    ledger_busy: bool = False

    def append_kwargs(self) -> dict[str, Any]:
        return {
            "key_provider": self.key_provider,
            "key_cert": self.key_cert,
            "key_error": self.key_error,
        }


def _warn_once_per_day(
    config_dir: Path, message: str, *, today: str | None = None, stamp: str | None = None
) -> None:
    """Print *message* to stderr unless a warning was already printed today
    (UTC), as recorded in the stamp file (``warn-stamp`` unless *stamp* names
    another). If the stamp cannot be written the warning is printed anyway:
    better a repeat than silence."""
    day = today or _utc().strftime("%Y-%m-%d")
    stamp_path = config_dir / (stamp or _WARN_STAMP_NAME)
    with contextlib.suppress(OSError):
        if stamp_path.read_text(encoding="ascii").strip() == day:
            return
    with contextlib.suppress(OSError):
        config_dir.mkdir(parents=True, exist_ok=True)
        stamp_path.write_text(day + "\n", encoding="ascii")
    print(message, file=sys.stderr)


def _load_cached_session(
    sessions_dir: Path,
    stem: str,
    *,
    session: str,
    ledger_id: str,
    device_key_id: str | None,
    now: datetime,
) -> tuple[RawEd25519KeyProvider, dict[str, Any]] | None:
    """The session key and certificate cached for *stem*, if both are intact
    and the certificate is still good for this ledger, session and device key."""
    try:
        cert = canon.loads_canonical(
            (sessions_dir / f"{stem}.cert").read_bytes()
        )
        seed = _read_seed(sessions_dir / f"{stem}.key")
        provider = RawEd25519KeyProvider(seed)
    except (OSError, ValueError, SigningUnavailable):
        return None
    if not isinstance(cert, dict) or device_key_id is None:
        return None
    still_valid = str(cert.get("not_after", "")) > ledger._now_iso_ms(now + _CERT_RENEW_MARGIN)
    if (
        cert.get("session") != session
        or cert.get("ledger_id") != ledger_id
        or cert.get("device_key_id") != device_key_id
        or cert.get("session_key") != _b64(provider.public_key())
        or not still_valid
    ):
        return None
    return provider, cert


def _prepare(
    session: str,
    ledger_dir: Path,
    *,
    host_app: str,
    host_version: str,
    hook_version: str,
    config_dir: Path,
    tier_config: Mapping[str, Any] | None = None,
    device_factory: Callable[[], ledger.KeyProviderLike] | None = None,
    budget: float | None = None,
) -> HookSigning:
    ledger_id = ledger.ensure_ledger_id(ledger_dir)
    now = _utc()
    keys_dir = config_dir / "keys"
    sessions_dir = config_dir / "sessions"
    single_prompt = session == _SESSION_UNKNOWN
    stem = canon.session_file_stem(session)
    tier = str(tier_config["tier"]) if tier_config else "file"
    sign_kwargs: dict[str, Any] = {} if tier == "file" or budget is None else {
        "sign_timeout": budget
    }

    def expected_device_id() -> str | None:
        if tier_config is not None and tier != "file":
            return str(tier_config.get("device_key_id") or "") or None
        hex_id = _read_pointer(keys_dir)
        return None if hex_id is None else f"{_SOFTWARE_FILE_ALGORITHM}:{hex_id}"

    def cached() -> HookSigning | None:
        found = _load_cached_session(
            sessions_dir,
            stem,
            session=session,
            ledger_id=ledger_id,
            device_key_id=expected_device_id(),
            now=now,
        )
        return HookSigning(key_provider=found[0], key_cert=found[1]) if found else None

    def build() -> tuple[ledger.KeyProviderLike, bytes, RawEd25519KeyProvider, dict[str, Any]]:
        """Every call to the device key: no lock is held while it runs."""
        device = (
            device_factory() if device_factory is not None else load_or_create_device_key(keys_dir)
        )
        seed = _new_seed()
        session_key = RawEd25519KeyProvider(seed)
        cert = _issue_session_cert(
            device,
            session_key.public_key(),
            session=session,
            ledger_id=ledger_id,
            not_before=now,
            tier=tier,
        )
        return device, seed, session_key, cert

    def commit(
        built: tuple[ledger.KeyProviderLike, bytes, RawEd25519KeyProvider, dict[str, Any]],
        remaining: float | None,
    ) -> HookSigning:
        device, seed, session_key, cert = built
        extra_kwargs = dict(sign_kwargs)
        if remaining is not None and "sign_timeout" in extra_kwargs:
            extra_kwargs["sign_timeout"] = max(_MIN_COMMIT_SIGN, remaining)
        if not single_prompt:
            sessions_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            for stale in (f"{stem}.key", f"{stem}.cert"):
                with contextlib.suppress(OSError):
                    (sessions_dir / stale).unlink()
            _write_exclusive(sessions_dir / f"{stem}.key", seed)
        written = ledger.try_append_line(
            ledger_dir,
            kind="session-cert",
            host_app=host_app,
            host_version=host_version,
            hook_version=hook_version,
            key_provider=device,
            extra={"cert": cert},
            **extra_kwargs,
        )
        if written is None:
            return HookSigning(ledger_busy=True)
        if tier == "hardware" and written.key.error:
            raise SigningUnavailable(written.key.error)
        if not single_prompt:
            tmp = sessions_dir / f".{stem}.cert.{os.getpid()}.tmp"
            tmp.write_bytes(canon.canonical_json(cert))
            os.replace(tmp, sessions_dir / f"{stem}.cert")
        return HookSigning(key_provider=session_key, key_cert=cert)

    def locked(call: Callable[[], HookSigning]) -> HookSigning:
        sessions_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with ledger._exclusive_lock(sessions_dir / f"{stem}.lock", timeout=_SESSION_LOCK_TIMEOUT):
            return cached() or call()

    if tier == "hardware" and budget is not None:
        # The device key is slow and may hang. Its calls run in a worker that
        # holds NO lock, so a worker abandoned at the deadline cannot hold the
        # session or ledger lock; the lock-holding write happens here, in the
        # calling thread, and only once the certificate exists.
        started = time.monotonic()
        if single_prompt:
            built = _run_with_deadline(build, budget)
            return commit(built, budget - (time.monotonic() - started))
        hit = cached()
        if hit is not None:
            return hit
        built = _run_with_deadline(build, budget)
        return locked(lambda: commit(built, budget - (time.monotonic() - started)))

    def issue() -> HookSigning:
        return commit(build(), None)

    if single_prompt:
        return issue()
    hit = cached()
    if hit is not None:
        return hit
    return locked(issue)


#: The least a hardware certificate line may be given to sign once the
#: certificate itself exists.
_MIN_COMMIT_SIGN = 0.5


def _run_with_deadline(call: Callable[[], Any], budget: float) -> Any:
    """*call*'s result, or :class:`SigningUnavailable` ``hardware-timeout`` when it
    has not finished within *budget* seconds. The worker is a daemon thread; it
    must hold no lock, because it cannot be cancelled and may outlive this call."""
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["result"] = call()
        except BaseException as exc:  # noqa: BLE001 - re-raised in the caller
            box["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(budget)
    if worker.is_alive():
        raise SigningUnavailable("hardware-timeout", f"no certificate within {budget:g}s")
    if "error" in box:
        raise box["error"]
    return box["result"]


def prepare_hook_signing(
    session: str,
    ledger_dir: str | os.PathLike[str],
    *,
    host_app: str,
    host_version: str,
    hook_version: str,
    env: Mapping[str, str] | None = None,
    issue_budget: float | None = None,
) -> HookSigning:
    """Everything the hook needs to sign one line of *session*; never raises.

    ``ATHENAEUM_WITNESS_KEY_PROVIDER`` unset selects the device tier ``keygen
    --tier`` recorded (the file tier when none was); ``software-file`` forces
    the file tier; ``none`` switches signing off. Any other value is not wired
    into the hook and yields an unsigned line with ``key.error =
    "unsupported-provider"``.

    On a session's first prompt (or once its certificate expires) this
    creates the device key if there is none (file tier), creates a session
    key, appends a ``session-cert`` line signed by the device key and caches
    key and certificate under ``<config dir>/athenaeum-witness/sessions/``. An
    ``unknown`` session gets a single-prompt certificate: its key is never
    written to disk. Any failure comes back as ``key_error`` (the line is then
    written unsigned) and is reported on stderr at most once a day.

    Hardware tier: issuance gets *issue_budget* seconds (default
    :data:`PROMPT_ISSUE_BUDGET`; the ``session-start`` event passes
    :data:`SESSION_START_ISSUE_BUDGET`). When the prompt-time issuance fails the
    line is unsigned and one detached issuance is spawned.
    """
    environ = env if env is not None else os.environ
    name = environ.get("ATHENAEUM_WITNESS_KEY_PROVIDER") or ""
    if name == "none":
        return HookSigning()
    if name not in ("", "software-file"):
        return HookSigning(key_error="unsupported-provider")
    config_dir = athenaeum_witness_config_dir(environ)
    tier_config: dict[str, Any] | None = None
    try:
        if not name:
            tier_config = read_tier_config(config_dir)
        budget = issue_budget if issue_budget is not None else PROMPT_ISSUE_BUDGET
        factory: Callable[[], ledger.KeyProviderLike] | None = None
        if tier_config is not None and tier_config["tier"] != "file":
            cfg = tier_config
            factory = lambda: device_provider_from_config(  # noqa: E731
                cfg, env=environ, timeout=budget
            )
        return _prepare(
            session,
            Path(ledger_dir),
            host_app=host_app,
            host_version=host_version,
            hook_version=hook_version,
            config_dir=config_dir,
            tier_config=tier_config,
            device_factory=factory,
            budget=budget,
        )
    except Exception as exc:  # noqa: BLE001 - signing must never block the hook
        reason = getattr(exc, "reason", None)
        if reason is None:
            reason = "session-lock-timeout" if isinstance(exc, ledger.LedgerLocked) else (
                type(exc).__name__
            )
        warn_signing_failed(reason, environ)
        if (
            tier_config is not None
            and tier_config["tier"] == "hardware"
            and issue_budget is None
            and session != _SESSION_UNKNOWN
        ):
            _spawn_detached_issuance(session, config_dir, environ)
        return HookSigning(key_error=reason)


def _spawn_detached_issuance(
    session: str, config_dir: Path, env: Mapping[str, str]
) -> None:
    """Start ``athenaeum-witness hook claude-code --event session-start`` detached,
    so the certificate the prompt could not get in time exists for the next
    one. At most one per :data:`_DETACHED_RETRY_WINDOW` per session, and never
    from a detached run itself. Never raises."""
    if env.get(DETACHED_ENV):
        return
    with contextlib.suppress(Exception):
        sessions_dir = config_dir / "sessions"
        sessions_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        stamp = sessions_dir / f"{canon.session_file_stem(session)}.spawn"
        with contextlib.suppress(OSError):
            age = time.time() - stamp.stat().st_mtime
            if age < _DETACHED_RETRY_WINDOW.total_seconds():
                return
        stamp.write_text(str(os.getpid()), encoding="ascii")
        child_env = dict(env)
        child_env.update({DETACHED_ENV: "1", "CLAUDE_CODE_SESSION_ID": session})
        subprocess.Popen(
            [sys.executable, "-m", "athenaeum_witness.cli", "hook", "claude-code",
             "--event", "session-start"],
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )


def warn_signing_failed(reason: str, env: Mapping[str, str] | None = None) -> None:
    """The once-a-day stderr warning for a line written unsigned. Never raises."""
    with contextlib.suppress(Exception):
        _warn_once_per_day(
            athenaeum_witness_config_dir(env),
            f"athenaeum-witness: could not sign ({reason}); writing unsigned ledger lines. "
            "Each affected line records key.error. Warned at most once a day.",
        )


# ---------------------------------------------------------------------------
# Key rotation — a line signed by both the old and the new key
# ---------------------------------------------------------------------------


def append_key_rotate_line(
    ledger_dir: str | os.PathLike[str],
    *,
    old_provider: ledger.KeyProviderLike,
    new_provider: ledger.KeyProviderLike,
    host_app: str,
    host_version: str,
    hook_version: str,
    ts: str | None = None,
    sign_timeout: float = 2.0,
) -> ledger.WitnessLine:
    """Append a ``kind="key-rotate"`` line signed by both *old_provider* and
    *new_provider*.

    **Dual signing.** ``append_line``
    takes exactly one ``key_provider`` -- the primary signer, whose claim
    goes in the standard ``key``/``sig`` fields exactly like any other line
    (so every existing reader that only knows about ``key``/``sig`` still
    sees a validly-signed line, by the NEW key). The old key's claim rides
    in two new, additive-only fields threaded through ``extra`` and the new
    ``extra_signers`` parameter on :func:`ledger.append_line`:
    ``prior_key`` (the old key's ``KeyInfo``, merged into the line via
    ``extra`` so it is covered by the NEW key's own signature -- the old
    custody claim cannot be forged onto an unrelated line) and ``prior_sig``
    (the OLD key's signature, added by ``extra_signers={"prior_sig":
    old_provider}``, over the exact same canonical payload the new key
    signs). Both signatures therefore cover byte-identical bytes; see
    :func:`verify_key_rotate_signatures`.

    This needed one small, additive extension to ``ledger.append_line``
    (a new ``extra_signers`` keyword, default ``None``, no effect on any
    existing caller) rather than a bespoke parallel append path, so the
    existing lock/tail/gap-repair machinery is reused unchanged.
    """
    old_key_info = ledger.KeyInfo(
        id=old_provider.key_id(),
        alg=old_provider.algorithm(),
        strength=old_provider.strength(),
        presence=old_provider.presence_required(),
    )
    return ledger.append_line(
        ledger_dir,
        kind="key-rotate",
        host_app=host_app,
        host_version=host_version,
        hook_version=hook_version,
        ts=ts,
        key_provider=new_provider,
        sign_timeout=sign_timeout,
        extra={"prior_key": old_key_info.to_dict()},
        extra_signers={"prior_sig": old_provider},
    )


def verify_key_rotate_signatures(
    line: ledger.WitnessLine,
    *,
    old_public_key: bytes,
    new_public_key: bytes,
) -> tuple[bool, bool]:
    """``(new_sig_ok, prior_sig_ok)`` for a ``kind="key-rotate"`` line.

    Both signatures cover exactly what :func:`athenaeum_witness.ledger.signed_payload`
    defines -- the same function the appender and :func:`ledger._verify_chain`
    use, deliberately rather than a local field list. This verifier had its
    own copy of the rule, which omitted ``prior_sig_error``: when the prior
    signer FAILED, that field is written after the payload is serialized, so
    a local list would include it and the new key's signature would then fail
    to verify on a line that is perfectly valid. One definition, three
    callers. Returns ``(False, False)`` shapes gracefully (never raises) when
    a field is missing or a signature does not decode.
    """
    d = line.to_dict()
    payload = ledger.signed_payload(d)

    new_ok = False
    if line.sig is not None:
        try:
            new_ok = verify_signature(
                payload, base64.b64decode(line.sig), new_public_key, line.key.alg or ""
            )
        except (ValueError, TypeError):
            new_ok = False

    prior_ok = False
    prior_sig = d.get("prior_sig")
    prior_key = d.get("prior_key") or {}
    if prior_sig is not None:
        try:
            prior_ok = verify_signature(
                payload, base64.b64decode(prior_sig), old_public_key, prior_key.get("alg") or ""
            )
        except (ValueError, TypeError):
            prior_ok = False

    return new_ok, prior_ok


def verify_key_rotate(
    line: Mapping[str, Any],
    *,
    old_public_key: bytes,
    old_alg: str,
    new_public_key: bytes,
    new_alg: str,
) -> tuple[bool, bool]:
    """``(new_sig_ok, prior_sig_ok)`` for a ``key-rotate`` line given as a
    decoded mapping. Like :func:`verify_key_rotate_signatures` but takes the
    algorithms from the caller's enrolled keys rather than from the line, and
    enforces :func:`signature_defect` (DER, low-S) on each signature. Never
    raises."""
    payload = ledger.signed_payload(line)

    def _ok(sig: Any, public_key: bytes, alg: str) -> bool:
        if not isinstance(sig, str):
            return False
        try:
            raw = base64.b64decode(sig, validate=True)
            return signature_defect(raw, alg) is None and verify_signature(
                payload, raw, public_key, alg
            )
        except (ValueError, TypeError):
            return False

    return (
        _ok(line.get("sig"), new_public_key, new_alg),
        _ok(line.get("prior_sig"), old_public_key, old_alg),
    )
