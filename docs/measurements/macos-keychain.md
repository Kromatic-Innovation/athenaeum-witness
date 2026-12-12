# Measurement: macOS, keychain tier (Keychain)

The recorded run behind the `{"platform": "macos", "tier": "keychain"}` entry in
`src/athenaeum_witness/SUPPORTED_TIERS.json` (issue #4).

## Result

**Pass.** Every step in issue #4's design passed on a physical Mac. The keychain
tier claims protection at rest only, and the run is consistent with that claim.
It does not show that the key cannot be exported, and the tier does not claim that.

## Environment

- **Machine:** a physical Mac, Apple silicon (arm64), macOS 26.6.2 (build 25G83),
  with the user logged in and the login keychain unlocked. This run is on real
  hardware, not a container or a CI runner.
- **Python:** 3.13.12, `cryptography` 49.0.0.
- **Code:** athenaeum-witness at commit `a5b78cd` (the `v0.2.0` release commit),
  run from source.
- **Keystore:** the backend `keygen` picks on macOS, `macos-keychain`, through
  `security(1)`.
- **Date:** 2026-12-12.

## How it was run

```sh
PYTHONPATH=src python scripts/measure_keychain_tier.py <empty-dir> --rounds 30
```

The script sets `ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1`, points config,
state and ledger at `<empty-dir>`, and uses a throwaway Keychain item (service
`athenaeum-witness-test-issue4`, account `tier-run-test`). That item did not
exist before the run.

## Steps and results

1. **Generate a key.** `athenaeum-witness keygen --tier keychain` exited 0 and
   printed `{"algorithm": "ed25519", "strength": "os-keystore", "tier":
   "keychain"}`, with the expected unrecorded-pair warning on stderr. The
   recorded tier config names `provider: os-keystore` and
   `keystore_backend: macos-keychain`. It took 314 ms, including interpreter
   start.
2. **Run hooks through a session.** `hook claude-code` ran as separate
   processes, fed the same stdin JSON Claude Code sends: one `session-start`,
   five `user-prompt-submit` and one `session-end`. The ledger got seven lines:
   one `session-cert` signed by the Keychain device key, five `turn` lines and a
   `session-close`, all signed by the session key.
3. **Verify the lines with `verify_line`.** The device key was enrolled from
   `athenaeum-witness enrol` output through `verify.load_trusted_keys`. All
   seven lines returned `ok=True` with no reasons, `storage_declared` and
   `storage_enrolled` both `keychain`. Each `turn` line was checked against its
   prompt text (`prompt_checked=True`). After one byte of the last line was
   changed, `verify_line` rejected it.
4. **Exportability.** The tier claims the seed is encrypted at rest and nothing
   more (README, "What each tier survives"). Consistent with that:
   - The same user read the 32-byte seed back from the Keychain without a
     prompt. Any process running as that user can do the same.
   - Neither the seed nor its base64 form appeared in any file under the run's
     config, state or ledger directories.
5. **Certificate issuance time.**

   | What was timed | n | Median | Min | Max |
   |---|---|---|---|---|
   | Issuing one certificate in process | 30 | 44.9 ms | 36.5 ms | 51.6 ms |
   | A whole `session-start` hook run, new session each time (wall clock, includes Python start) | 10 | 235.7 ms | 224.0 ms | 253.9 ms |

   Issuing one certificate reads the Keychain twice, once for the key id and
   once to sign, and each read is a `security` subprocess. That explains most
   of the in-process figure. The prompt hook does not pay this cost: it reuses
   the cached session key and certificate. Five `user-prompt-submit` runs took
   143 to 151 ms each (wall clock, including Python start).

## Cleanup

`security delete-generic-password` removed the test item (exit 0). A later
lookup reported it absent. No macOS permission dialog appeared at any point.
