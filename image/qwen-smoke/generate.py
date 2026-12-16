#!/usr/bin/env python3
"""Generate one Qwen 2.1 Turbo GGUF sample on the local NVIDIA GPU."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prompt", default="A red ceramic mug on a wooden table, soft daylight, product photograph.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--width", type=int, default=1024)
    parser.add_argument("--height", type=int, default=1024)
    parser.add_argument("--model-config", type=Path, default=ROOT / "config/models.json")
    parser.add_argument("--reference", type=Path, help="optional reference image for editing")
    parser.add_argument("--vae-tiling", action="store_true", help="encode and decode the VAE in overlapping tiles")
    parser.add_argument("--vae-tile-size", type=int, default=512, help="VAE tile side in image pixels (default: 512; requires --vae-tiling)")
    parser.add_argument("--verbose", action="store_true", help="show detailed runtime diagnostics")
    args = parser.parse_args()
    if min(args.width, args.height) <= 0 or args.width % 32 or args.height % 32:
        parser.error("width and height must be positive multiples of 32")
    if args.vae_tile_size <= 0 or args.vae_tile_size % 32:
        parser.error("VAE tile size must be a positive multiple of 32")

    config = json.loads(args.model_config.read_text())
    binary = ROOT / "runtime/build/bin/sd-cli"
    if not binary.is_file():
        parser.error("CUDA runtime is not built; run setup.sh first")
    command = [str(binary)]
    for item in config["files"]:
        path = ROOT / "models" / Path(item["filename"]).name
        if not path.is_file() or path.stat().st_size != item["bytes"]:
            parser.error(f"model files are missing or incomplete; run python3 scripts/download_models.py {args.model_config}")
        command += ["--" + item["role"], str(path)]
    if args.reference:
        reference = args.reference.resolve()
        if not reference.is_file():
            parser.error("reference image does not exist")
        if not any(item["role"] == "llm_vision" for item in config["files"]):
            parser.error("editing requires a model config containing llm_vision")
        command += ["-r", str(reference)]

    run = ROOT / "runs" / uuid.uuid4().hex
    run.mkdir(parents=True, mode=0o700)
    output = run / "sample.png"
    command += [
        "--prompt", args.prompt, "--seed", str(args.seed),
        "--width", str(args.width), "--height", str(args.height),
        "--steps", "8", "--cfg-scale", "1.0", "--sampling-method", "euler",
        "--sigmas", ",".join(map(str, config["sampling"]["sigmas"])),
        "--backend", "cuda0", "--flash-attn", "off,diffusion=on",
        "--output", str(output),
    ]
    if args.vae_tiling:
        command += ["--vae-tiling", "--vae-tile-size", str(args.vae_tile_size),
                    "--vae-tile-overlap", "0.5"]
    if args.verbose:
        command += ["--verbose"]
    started = time.monotonic()
    subprocess.run(command, cwd=run, check=True)
    elapsed = time.monotonic() - started
    with output.open("rb") as stream:
        header = stream.read(24)
        stream.seek(-12, 2)
        trailer = stream.read(12)
    assert header[:8] == b"\x89PNG\r\n\x1a\n" and header[12:16] == b"IHDR", "Output is not a PNG"
    assert trailer == b"\0\0\0\0IEND\xaeB`\x82", "PNG is incomplete"
    dimensions = struct.unpack(">II", header[16:24])
    assert dimensions == (args.width, args.height), "Unexpected output dimensions"
    with output.open("rb") as stream:
        sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    result = {"output": str(output), "model_config": str(args.model_config.resolve()),
              "reference_used": args.reference is not None,
              "vae_tiling": {"enabled": args.vae_tiling,
                             "tile_size_pixels": args.vae_tile_size if args.vae_tiling else None,
                             "overlap_fraction": 0.5 if args.vae_tiling else None},
              "width": dimensions[0], "height": dimensions[1],
              "bytes": output.stat().st_size, "sha256": sha256,
              "elapsed_seconds_including_model_load": round(elapsed, 2)}
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
