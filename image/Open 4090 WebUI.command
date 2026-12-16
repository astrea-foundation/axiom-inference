#!/bin/zsh
set -e
cd "$(dirname "$0")"
python3 - <<'PY'
import json
import os
from pathlib import Path
import plistlib
import subprocess

target = os.environ.get("AXIOM_4090_SSH_TARGET")
if not target:
    settings = Path(".local/4090.json")
    if settings.is_file():
        target = json.loads(settings.read_text()).get("ssh_target")
if not isinstance(target, str) or not target or target.startswith("-") or any(c.isspace() for c in target):
    raise SystemExit("Set AXIOM_4090_SSH_TARGET or ssh_target in image/.local/4090.json to user@gpu-host.")
subprocess.run([
    "/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", target,
    "systemctl --user start axiom-qwen-webui.service",
], check=True)

label = "com.axiom.qwen4090-tunnel"
domain = f"gui/{os.getuid()}"
plist = Path.home() / "Library/LaunchAgents" / f"{label}.plist"
plist.parent.mkdir(parents=True, exist_ok=True)
config = {
    "Label": label,
    "ProgramArguments": [
        "/usr/bin/ssh", "-N", "-T", "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=15", "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=3",
        "-L", "127.0.0.1:8080:127.0.0.1:8080", target,
    ],
    "RunAtLoad": True,
    "KeepAlive": True,
    "ThrottleInterval": 10,
    "StandardOutPath": "/dev/null",
    "StandardErrorPath": "/dev/null",
}
with plist.open("wb") as stream:
    plistlib.dump(config, stream)
plist.chmod(0o600)
loaded = subprocess.run(
    ["launchctl", "print", f"{domain}/{label}"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
).returncode == 0
if loaded:
    subprocess.run(["launchctl", "kickstart", "-k", f"{domain}/{label}"], check=True)
else:
    subprocess.run(["launchctl", "bootstrap", domain, str(plist)], check=True)
PY
for attempt in {1..30}; do
  if curl --fail --silent --output /dev/null --max-time 2 http://127.0.0.1:8080/; then
    open http://127.0.0.1:8080/
    exit 0
  fi
  sleep 1
done
print -u2 "The WebUI has not become reachable yet. Check that the PC is awake and connected."
exit 1
