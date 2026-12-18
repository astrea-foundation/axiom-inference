#!/usr/bin/env python3
"""Open a development Astrea AI Desktop against an operator's attested direct worker.

Account authentication uses the existing isolated loopback backend. Only the
native sidecar receives the direct configuration path; provider API credentials
and operator private keys are never loaded by this launcher.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--desktop", type=Path, required=True)
    parser.add_argument("--account-state", type=Path, required=True)
    parser.add_argument("--debug-port", type=int, default=0)
    args = parser.parse_args()
    state, desktop, account = (p.resolve() for p in
                               (args.state, args.desktop, args.account_state))
    config, ca = state / "desktop-direct.json", account / "relay-ca.pem"
    binary = desktop / "target/debug/axiomcli"
    app = desktop / "apps/desktop"
    for path in (config, ca, binary, app / "out/main/index.js"):
        if not path.is_file():
            parser.error(f"required local input is missing: {path}")
    if config.is_symlink() or config.stat().st_mode & 0o077:
        parser.error("direct configuration must be a private ordinary file")
    if args.debug_port and not 1024 <= args.debug_port <= 65535:
        parser.error("debug port must be 1024..65535")
    local = json.loads((account / "local.json").read_text())
    origin = "https://127.0.0.1:9443"
    if local.get("origin") != origin:
        parser.error("the isolated loopback account API is required")
    # Construct a small environment instead of inheriting provider credentials,
    # release settings, or a previous development preview configuration.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR")
           if k in os.environ}
    env.update(AXIOM_BASE_URL=origin, AXIOM_AUTH_URL=origin,
               AXIOM_DESKTOP_LOCAL_PROFILE="1",
               AXIOM_DESKTOP_LOCAL_CREDENTIALS="1",
               AXIOM_DIRECT_CLIENT_CONFIG_FILE=str(config),
               AXIOM_LOCAL_RELAY_CA_FILE=str(ca),
               AXIOMCLI_SIDECAR=str(binary))
    command = ["node", "scripts/run-electron.mjs", "electron", "."]
    if args.debug_port:
        command += ["--remote-debugging-address=127.0.0.1",
                    f"--remote-debugging-port={args.debug_port}"]
    log_path = state / "qa/desktop-app.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, "ab", buffering=0) as log:
        process = subprocess.Popen(command, cwd=app, env=env,
                                   stdin=subprocess.DEVNULL, stdout=log,
                                   stderr=subprocess.STDOUT, start_new_session=True)
    record = state / "desktop-process.json"
    descriptor = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as file:
        json.dump({"pid": process.pid, "desktop": str(desktop),
                   "debug_port": args.debug_port}, file)
        file.write("\n")
    print(json.dumps({"desktop_launcher_pid": process.pid,
                      "profile": "Axiom Local", "provider": "AstreaAI"}))


if __name__ == "__main__":
    main()
