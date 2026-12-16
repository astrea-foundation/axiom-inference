#!/usr/bin/env python3
"""Download only the pinned model components and verify their SHA-256 hashes."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download(item):
    target = MODELS / Path(item["filename"]).name
    if target.exists() and target.stat().st_size == item["bytes"] and digest(target) == item["sha256"]:
        print(f"Already verified: {target.name}", flush=True)
        return
    partial = target.with_suffix(target.suffix + ".part")
    url = f"https://huggingface.co/{item['repository']}/resolve/{item['revision']}/{item['filename']}"
    print(f"Downloading {target.name}: {item['bytes'] / 1e9:.2f} GB", flush=True)
    subprocess.run(["curl", "--http1.1", "--fail", "--location", "--silent", "--show-error", "--retry", "5", "--retry-all-errors", "--retry-delay", "3", "--connect-timeout", "30", "--continue-at", "-", "--output", str(partial), url], check=True)
    if partial.stat().st_size != item["bytes"] or digest(partial) != item["sha256"]:
        raise RuntimeError(f"Checksum/size verification failed: {target.name}")
    partial.replace(target)
    print(f"Verified SHA-256: {target.name}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", nargs="?", type=Path, default=ROOT / "config/models.json")
    args = parser.parse_args()
    MODELS.mkdir(parents=True, exist_ok=True)
    config = json.loads(args.manifest.read_text())
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(download, config["files"]))
    print("All model files are verified.", flush=True)
