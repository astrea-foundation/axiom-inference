#!/usr/bin/env python3
"""Start the local Qwen Image 2.1 Turbo WebUI on a loopback address."""
import argparse
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    binary = ROOT / "runtime/build/bin/sd-server"
    if not binary.is_file():
        parser.error("build sd-server with SD_SERVER_BUILD_FRONTEND=ON first")
    config = json.loads((ROOT / "config/models-q8.json").read_text())
    command = [str(binary)]
    for item in config["files"]:
        model = ROOT / "models" / Path(item["filename"]).name
        if not model.is_file() or model.stat().st_size != item["bytes"]:
            parser.error("Q8 model files are missing or incomplete")
        command += ["--" + item["role"], str(model)]
    loras = ROOT / "loras"
    state = ROOT / "webui-state"
    loras.mkdir(mode=0o700, exist_ok=True)
    state.mkdir(mode=0o700, exist_ok=True)
    command += [
        "--lora-model-dir", str(loras), "--lora-apply-mode", "at_runtime",
        "--backend", "cuda0", "--flash-attn", "off,diffusion=on",
        "--vae-tiling", "--vae-tile-size", "512", "--vae-tile-overlap", "0.5",
        "--steps", str(config["sampling"]["steps"]),
        "--cfg-scale", str(config["sampling"]["cfg_scale"]),
        "--sampling-method", config["sampling"]["sampler"],
        "--sigmas", ",".join(map(str, config["sampling"]["sigmas"])),
        "--width", "1024", "--height", "1024", "--batch-count", "1",
        "--seed", "-1", "--log-level", "warn",
        "--listen-ip", "127.0.0.1", "--listen-port", str(args.port),
    ]
    os.chdir(state)
    os.execv(binary, command)


if __name__ == "__main__":
    main()
