# athenaeum-witness-se

A small Swift helper exposing a non-exportable macOS Secure Enclave P-256
signing key to the `athenaeum-witness` Python package
(`src/athenaeum_witness/secure_enclave.py`), for the `hardware-nonexportable`
signing tier of the prompt witness ledger.

CryptoKit's `SecureEnclave.P256.Signing.PrivateKey` has no Python (or even
C) binding; this binary is the only way to reach it. The key's opaque
`dataRepresentation` blob is stored in a plain file (mode 0600), never the
macOS Keychain, so no extra entitlement is needed.

> **Untested beta, for experimental use only.** This helper has not been run on
> real hardware as part of this project's support record, no signed build is
> shipped (you build it yourself, below), and **no security claim is made for
> the macOS hardware tier.** `athenaeum-witness keygen --tier hardware` refuses on
> macOS unless `ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1` is set.

## Build

```sh
cd tools/athenaeum-witness-se
swift build              # debug build, binary at .build/debug/athenaeum-witness-se
swift build -c release   # release build, binary at .build/release/athenaeum-witness-se
```

No external SwiftPM dependencies — the dependency graph is deliberately
empty, so building needs no network access to resolve one. Requires
macOS 11+ and a Swift toolchain with CryptoKit's `SecureEnclave` API.

## Usage

```sh
athenaeum-witness-se create --key-file <path> [--force]
athenaeum-witness-se sign   --key-file <path>   # payload on stdin, DER signature on stdout
athenaeum-witness-se pubkey --key-file <path>   # base64 raw X9.63 public-key point on stdout
athenaeum-witness-se --help
```

`create` refuses to overwrite an existing key file unless `--force` is
given: replacing a signing key makes every line it ever signed permanently
unverifiable, and there is no copy anywhere to restore one from. The key
is created with **no access-control object at all** — no Touch ID /
user-presence requirement (operator ruling 1,
`README.md`).

Exit codes: `0` success, `2` no key file found where one was expected (the
Python adapter maps this to its `KeystoreItemAbsent`-equivalent, "you
never created a key"), `64` a usage error (bad arguments or an unknown
subcommand), `1` anything else — the Secure Enclave is unavailable, a key
file is unreadable or not a valid blob, or the signing operation itself
failed.

## What this does NOT do

Codesigning, notarization, the real-device signature check, the
second-Mac uselessness check, and latency measurement are **a separate codesigning follow-up**,
not this tool. This helper builds and runs unsigned. CI (the `se-helper` job
in `.github/workflows/ci.yml`, on `macos-latest`) proves only that it builds
and that it answers `--help` and refuses an unknown subcommand with exit 64.
It does not create a key. The real create/sign/pubkey path is covered by
`tests/test_athenaeum_witness_real_hardware.py`, which is skipped unless
`ATHENAEUM_WITNESS_REAL_HARDWARE_TESTS=1` is set and `ATHENAEUM_WITNESS_SE_HELPER`
names the built helper:

```sh
ATHENAEUM_WITNESS_REAL_HARDWARE_TESTS=1 \
ATHENAEUM_WITNESS_SE_HELPER=tools/athenaeum-witness-se/.build/release/athenaeum-witness-se \
pytest tests/test_athenaeum_witness_real_hardware.py
```
