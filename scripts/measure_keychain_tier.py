# SPDX-License-Identifier: Apache-2.0
"""Record a run of the keychain tier (macOS Keychain or Linux Secret Service).

Usage: ``python scripts/measure_keychain_tier.py <workdir> [--rounds N]``

The run behind each ``docs/measurements/*-keychain*.md`` document. It needs
``athenaeum_witness`` importable (an install, or ``PYTHONPATH=src``) and sets
``ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1`` itself. Steps: generate a keychain
device key with ``keygen --tier keychain``, run the Claude Code hooks through one
session, verify every ledger line with ``verify_line`` against the key ``enrol``
prints, check where the seed can be read, time certificate issuance, and delete
the keystore item. Config, state and ledger live under *workdir*, and the
keystore item is a throwaway one (service ``athenaeum-witness-test-issue4``,
account ``tier-run-test``), so an existing signing key is never touched. Prints
a JSON report on stdout; it contains no key material.
"""

from __future__ import annotations

import base64
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

SERVICE = "athenaeum-witness-test-issue4"
ACCOUNT = "tier-run-test"


def main() -> int:
    work = Path(sys.argv[1]).resolve()
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[2] == "--rounds" else 20
    work.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update(
        XDG_CONFIG_HOME=str(work / "cfg"),
        XDG_STATE_HOME=str(work / "state"),
        ATHENAEUM_WITNESS_DIR=str(work / "ledger"),
        ATHENAEUM_WITNESS_KEYSTORE_SERVICE=SERVICE,
        ATHENAEUM_WITNESS_KEYSTORE_ACCOUNT=ACCOUNT,
        ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER="1",
    )
    env.pop("CLAUDE_CODE_SESSION_ID", None)
    os.environ.clear()
    os.environ.update(env)
    py = [sys.executable, "-m", "athenaeum_witness.cli"]
    report: dict = {"python": sys.version.split()[0], "platform": platform.platform()}

    import athenaeum_witness
    from athenaeum_witness import ledger, signing, verify

    report["package_file"] = athenaeum_witness.__file__
    report["version"] = athenaeum_witness.__version__

    def run(args, stdin=b"", extra=None):
        e = dict(env)
        if extra:
            e.update(extra)
        t0 = time.perf_counter()
        p = subprocess.run(py + args, input=stdin, capture_output=True, env=e, timeout=60)
        return p, (time.perf_counter() - t0) * 1000

    # 1. Generate a key.
    p, ms = run(["keygen", "--tier", "keychain"])
    report["keygen"] = {
        "rc": p.returncode,
        "stdout": p.stdout.decode().strip(),
        "stderr": p.stderr.decode().strip(),
        "ms": round(ms, 1),
    }
    if p.returncode != 0:
        print(json.dumps(report, indent=2))
        return 1
    tier_cfg = json.loads((work / "cfg" / "athenaeum-witness" / "device-tier.json").read_text())
    report["tier_config"] = tier_cfg

    # 2. Run hooks through a session (session-start, prompts, session-end).
    prompts = [f"tier run prompt {i}: hello from issue 4" for i in range(5)]
    session = "issue4-tier-run-session-1"
    hook_ms: dict[str, list[float]] = {
        "session-start": [],
        "user-prompt-submit": [],
        "session-end": [],
    }
    p, ms = run(["hook", "claude-code", "--event", "session-start"],
                json.dumps({"session_id": session}).encode())
    hook_ms["session-start"].append(ms)
    for i, text in enumerate(prompts):
        payload = {"session_id": session, "prompt": text, "prompt_id": f"p{i}"}
        p, ms = run(["hook", "claude-code", "--event", "user-prompt-submit"],
                    json.dumps(payload).encode())
        hook_ms["user-prompt-submit"].append(ms)
    p, ms = run(["hook", "claude-code", "--event", "session-end"],
                json.dumps({"session_id": session}).encode())
    hook_ms["session-end"].append(ms)
    report["hook_wall_ms"] = {k: [round(x, 1) for x in v] for k, v in hook_ms.items()}

    # 3. Verify the lines with verify_line, against the key `enrol` prints.
    p, _ = run(["enrol", "--label", "issue4-tier-run"])
    report["enrol_rc"] = p.returncode
    keys_file = work / "keys.json"
    keys_file.write_bytes(p.stdout)
    keys = verify.load_trusted_keys(keys_file)
    report["trusted_key"] = {
        "key_id": keys[0].key_id,
        "alg": keys[0].alg,
        "storage": keys[0].storage,
    }
    lines = []
    for f in sorted((work / "ledger").rglob("*.jsonl")):
        lines.extend(x for x in f.read_bytes().splitlines() if x.strip())
    verdicts = []
    turn_i = 0
    for raw in lines:
        obj = json.loads(raw)
        prompt = None
        if obj.get("kind") == "turn":
            prompt = prompts[turn_i]
            turn_i += 1
        v = verify.verify_line(raw, prompt, keys)
        verdicts.append({
            "seq": obj.get("seq"), "kind": obj.get("kind"), "ok": v.ok,
            "reasons": list(v.reasons), "storage_declared": v.storage_declared,
            "storage_enrolled": v.storage_enrolled, "prompt_checked": v.prompt_checked,
        })
    report["verify_line"] = verdicts
    tamper = bytearray(lines[-1])
    idx = tamper.find(b'"seq":')
    tamper[idx + 6] = ord("9") if tamper[idx + 6] != ord("9") else ord("8")
    report["tampered_line_ok"] = verify.verify_line(bytes(tamper), None, keys).ok

    # 4. Exportability: the tier claims protection at rest only. Read the seed back
    # as the same user, and confirm it is not on disk anywhere under the run dirs.
    backend = signing.resolve_keystore_backend("claude-code")
    seed_b64 = backend.load()
    seed = base64.b64decode(seed_b64)
    found_on_disk = []
    for f in work.rglob("*"):
        if f.is_file():
            data = f.read_bytes()
            if seed in data or seed_b64 in data:
                found_on_disk.append(str(f.relative_to(work)))
    report["export"] = {
        "same_user_can_read_seed": len(seed) == 32,
        "seed_found_in_files": found_on_disk,
    }
    del seed, seed_b64

    # 5. Certificate issuance time, in process: the keystore read + Ed25519 sign
    # the device key does for every certificate.
    device = signing.device_provider_from_config(tier_cfg)
    ledger_id = ledger.ensure_ledger_id(work / "ledger")
    samples = []
    for i in range(rounds):
        pub = signing.RawEd25519KeyProvider(os.urandom(32)).public_key()
        t0 = time.perf_counter()
        cert = signing._issue_session_cert(
            device, pub, session=f"timing-{i}", ledger_id=ledger_id,
            not_before=datetime.now(timezone.utc), tier="keychain",
        )
        samples.append((time.perf_counter() - t0) * 1000)
        assert signing.verify_session_cert(cert, device.public_key())
    # And the whole hook process at session start, a fresh session each time.
    wall = []
    for i in range(min(rounds, 10)):
        p, ms = run(["hook", "claude-code", "--event", "session-start"],
                    json.dumps({"session_id": f"issue4-timing-{i}"}).encode())
        wall.append(ms)
    report["cert_issuance_ms"] = {
        "in_process": {"n": len(samples), "median": round(statistics.median(samples), 1),
                       "min": round(min(samples), 1), "max": round(max(samples), 1)},
        "session_start_hook_wall": {"n": len(wall), "median": round(statistics.median(wall), 1),
                                    "min": round(min(wall), 1), "max": round(max(wall), 1)},
    }

    # 6. Clean up the test item.
    if backend.name() == "macos-keychain":
        argv = ["security", "delete-generic-password", "-a", ACCOUNT, "-s", SERVICE]
    else:
        argv = ["secret-tool", "clear", "service", SERVICE, "account", ACCOUNT]
    d = subprocess.run(argv, capture_output=True)
    try:
        backend.load()
        gone = False
    except signing.KeystoreItemAbsent:
        gone = True
    report["cleanup"] = {"rc": d.returncode, "item_absent_after": gone}
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
