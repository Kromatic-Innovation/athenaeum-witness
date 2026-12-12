# Measurement: Linux, keychain tier (Secret Service), in a container

The recorded run behind the `{"platform": "linux", "tier": "keychain"}` entry in
`src/athenaeum_witness/SUPPORTED_TIERS.json` (issue #4).

**This run was in a container, not on a physical Linux machine.** It shows that
the Secret Service backend works end to end against a real `gnome-keyring` over
a real D-Bus session. It does not show how a desktop session behaves, for
example a keyring that is locked at login, KWallet, or a prompt from the
keyring.

## Result

**Pass.** Every step in issue #4's design passed. As on macOS, the tier claims
protection at rest only. The run is consistent with that claim and does not
show that the key cannot be exported.

## Environment

- **Container:** `python:3.13-slim` (Debian GNU/Linux 13, trixie), arm64,
  running in Docker 29.7.2's Linux VM (kernel 7.0.12-linuxkit) on a Mac.
- **Keystore:** `gnome-keyring-daemon` 48.0 (secrets component only) and
  `secret-tool` from `libsecret-tools` 0.21.7, both from Debian packages. They
  ran inside `dbus-run-session`, with the login keyring created and unlocked by
  `gnome-keyring-daemon --unlock` and a test-only password.
- **Python:** 3.13.18, `cryptography` 50.0.2.
- **Code:** athenaeum-witness at commit `a5b78cd` (the `v0.2.0` release commit),
  mounted read-only and run from source.
- **Date:** 2026-12-12.

## How it was run

Inside the container:

```sh
apt-get install -y --no-install-recommends dbus dbus-x11 gnome-keyring libsecret-tools
pip install "cryptography>=42,<51"
dbus-run-session -- sh -c '
  eval "$(printf test-only-password | gnome-keyring-daemon --unlock --components=secrets)"
  PYTHONPATH=src python scripts/measure_keychain_tier.py /tmp/run --rounds 30
'
```

## Steps and results

1. **Generate a key.** `athenaeum-witness keygen --tier keychain` exited 0 and
   printed `{"algorithm": "ed25519", "strength": "os-keystore", "tier":
   "keychain"}`, with the expected unrecorded-pair warning. The recorded tier
   config names `provider: os-keystore` and `keystore_backend: secret-service`.
   It took 158 ms, including interpreter start.
2. **Run hooks through a session.** The run used the same hook processes and
   stdin JSON as the macOS run: one `session-start`, five `user-prompt-submit`
   and one `session-end`. These wrote seven ledger lines: a device-signed
   `session-cert`, five `turn` lines and a `session-close`.
3. **Verify the lines with `verify_line`.** The device key was enrolled from
   `athenaeum-witness enrol` output. All seven lines returned `ok=True` with no
   reasons. `storage_declared` and `storage_enrolled` were both `keychain`, and
   each `turn` was checked against its prompt text. After one byte was changed,
   the line was rejected.
4. **Exportability.** The same user read the 32-byte seed back through
   `secret-tool lookup`, as the tier says it can. Neither the seed nor its
   base64 form appeared in any file under the run's config, state or ledger
   directories.
5. **Certificate issuance time.**

   | What was timed | n | Median | Min | Max |
   |---|---|---|---|---|
   | Issuing one certificate in process (two `secret-tool lookup` calls) | 30 | 17.0 ms | 16.3 ms | 20.7 ms |
   | A whole `session-start` hook run, new session each time (wall clock, includes Python start) | 10 | 150.0 ms | 142.8 ms | 183.6 ms |

   Five `user-prompt-submit` runs took 107 to 118 ms each (wall clock, including
   Python start).

## Cleanup

`secret-tool clear` removed the test item (exit 0), a later lookup reported it
absent, and the container was removed afterwards.
