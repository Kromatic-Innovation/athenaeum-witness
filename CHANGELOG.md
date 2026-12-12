# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). While it is pre-1.0, a minor release
may change flags, on-disk formats and import paths.

## [Unreleased]

### Added

- The keychain tier is now in the support matrix on macOS (Keychain, a run on
  a physical Mac) and on Linux (Secret Service, a run in a Debian 13 container
  with `gnome-keyring`, not on a physical machine), so `keygen --tier keychain`
  no longer needs `ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1` there. Each run
  is written up under `docs/measurements/` and linked from its
  `SUPPORTED_TIERS.json` entry. `scripts/measure_keychain_tier.py` records
  such a run. Windows DPAPI and Windows CNG still have no recorded run.
- The README's "Choosing a tier" section lists every platform and tier pair
  with its status and where its run was recorded.

### Fixed

- The CI check that a slowed hook fails the latency gate no longer passes it by
  chance. On `ubuntu-latest` a hook made 20 ms slower once measured 9.7 ms of
  overhead against the 10 ms limit, because the median of (signed - unsigned)
  can move by about 10 ms on a noisy runner. The check now injects 30 ms,
  times the slowed hook in the same rounds as the unchanged one, and requires
  the overhead limit itself to fail and the slowed run to show at least 75% of
  the injected delay. The gate's limits (10 ms overhead, 40 ms backstop) are
  unchanged.

## [0.2.0] - 2026-12-10

First public release. It ships the API of the `0.2.0rc1` release candidate
unchanged.

Changes since `0.2.0rc1`:

- The README install section no longer needs `--pre`, explains the
  `Requires-Python >=3.13` error on an older default interpreter, and says that
  a virtual-environment install needs the absolute path to
  `.venv/bin/athenaeum-witness` in all three hook commands.
- The CI latency gate now limits signing's cost beyond loading `cryptography`
  (10 ms, with a 40 ms backstop on the whole added median, over 120 rounds)
  instead of a fixed 15 ms median, and checks that a deliberately slowed hook
  fails it. The README and this entry state the measured latency figures.
- Tier wording in the README, `keygen --help`, `status` and the tier-refusal
  messages no longer says `SUPPORTED_TIERS.json` records real-hardware runs:
  its entries cite CI jobs on GitHub-hosted runners.
- CI also runs on merge-queue batches (`merge_group`).

### Added

- **Witness ledger.** A hash-chained, append-only ledger: monthly JSONL
  partitions in one continuous chain, with canonical-JSON lines,
  exclusive-lock appends, fsync, and a `gap` line after a torn tail. Each
  ledger has a random 128-bit `ledger_id`. Per-session cache files are named by
  the first 32 hex of the SHA-256 of the session id. The default ledger
  directory is `$XDG_STATE_HOME/athenaeum-witness/<harness>` (else
  `$HOME/.local/state/athenaeum-witness/<harness>`).
- **Record format v2**, specified in `docs/format.md`. Canonical JSON refuses
  floats, NaN, non-string keys and integers of 2^53 or more, and a strict
  decoder (`canon.loads_canonical`) refuses duplicate keys.
  `canon.signing_input` gives the domain-separated signature input
  (`"athenaeum-witness/v2/" + kind + "\x00" + canonical JSON`) for the kinds
  `line`, `session-cert`, `enrolment`, `key-rotate` and `install-link`. Lines
  carry `host {app, version}`; `presence` is reserved.
- **Claude Code hook.** `athenaeum-witness hook claude-code --event
  user-prompt-submit | session-start | session-end`: registering this CLI alone
  witnesses every prompt. All three events never raise, never write to stdout
  and always exit 0; a failure warns on stderr at most once a day. The
  per-prompt hook waits at most 2 seconds for `ledger.lock` and otherwise skips
  the witness line instead of blocking the prompt. The adapter
  (`athenaeum_witness.harness.claude_code`) classifies each prompt's kind and
  channel.
- **Signing, on by default.** A device key (raw Ed25519, one per OS account,
  under `<user config dir>/athenaeum-witness/`, never the ledger directory)
  certifies a per-session key in a `session-cert` line; each later line is
  signed by the session key and embeds the certificate. A failure writes the
  line unsigned with `key.error`. `ATHENAEUM_WITNESS_KEY_PROVIDER=none` turns
  signing off. Signing adds about 7 to 15 ms per prompt on `macos-latest` and
  about 13 ms on `ubuntu-latest` GitHub-hosted CI runners (measured
  2026-12-08), nearly all of it loading `cryptography`.
  `scripts/measure_hook_latency.py` and a CI `latency` job fail if signing
  costs more than 10 ms beyond loading `cryptography` or adds more than 40 ms
  in all, and check that a hook made 20 ms slower fails that gate.
- **Key tiers.** `keygen --tier file|keychain|hardware` (`software-file`,
  `os-keystore`, `hardware-nonexportable`: macOS Secure Enclave helper, TPM).
  `SUPPORTED_TIERS.json` lists the platform/tier pairs with a recorded run
  (file tier on macOS and Linux only, both recorded by CI jobs on GitHub-hosted
  runners, not on physical machines); `keygen` refuses other
  pairs unless `ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1`, which `status`
  shows. The Linux TPM tier is always refused. The macOS Secure Enclave tier is
  an untested beta for experimental use only. Hardware certificates are P-256
  low-S.
- **Verification.** `verify.verify_line` verifies one ledger line alone against
  enrolled device keys (`TrustedKey`) under a verifier-set `VerifierPolicy`,
  returning a `LineVerdict` with a reason code per failed step; it also
  verifies `session-cert` and `key-rotate` lines. `athenaeum-witness verify
  --transcript <session.jsonl> [--keys FILE]` checks a Claude Code transcript
  record by record (`signed`, `unsigned`, `unknown-key`, `tampered` or
  `not-witnessed`) and exits 0 only if every human turn is witnessed.
- **Statements.** `athenaeum-witness enrol --label <name>` writes a signed
  `enrolment` statement for the device key (proves possession, not identity);
  `sign_statement` / `verify_statement` work over a closed allow-list whose only
  kind is `install-link`.
- **Anchoring.** The chain head is anchored with a local-clock record and
  OpenTimestamps (the `anchor` extra); `anchor` lines are signed.
- **Commands.** `keygen`, `enrol`, `status` (including `duplicate_turn_lines`
  and a warning when the hook appears to be registered twice), `anchor`,
  `verify`, and `demo --synthetic`, which builds a signed v2 ledger and a static
  HTML page showing a verified transcript beside a tampered one.
- **Public API**, importable from the package root and pinned by
  `athenaeum_witness.__all__`: `normalize`, `digest`, `open_ledger` and the
  `Ledger` facade (`lines()`, `find(prompt_id=, session=, digest=)`,
  `verify(keys)` returning a `ChainReport`, `anchor_head(methods)`,
  `spawn_anchor_if_due(interval)`, `attestations()`, `is_witnessable_human`),
  `WitnessLine`, the `verify_line` family, the enrolment and statement
  functions (with an `Enrolment` type), `Attestation`, `timestamp_digest`,
  `verify_attestation`, `record_turn`, `close_session`, `PROMPT_KINDS` and
  `slash_args_segment`. The root loads them lazily, so a bare
  `import athenaeum_witness` imports no submodule.
- **Platforms.** CI runs the test suite on Linux, macOS and Windows and builds
  the Secure Enclave helper (unsigned) on macOS. Real-hardware tests are opt-in
  (`ATHENAEUM_WITNESS_REAL_HARDWARE_TESTS=1`). CI also runs on merge-queue
  batches (`merge_group`), so `develop` can require a merge queue;
  `CI Required` treats a job skipped by an event guard as passing.
