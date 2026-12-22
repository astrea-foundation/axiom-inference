#!/usr/bin/env python3
"""Package owned protocol/client sources so companion repos build independently."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def package(target: Path, name: str):
    source = ROOT / "crates" / name
    destination = target / "vendor" / name
    record = destination / "AXIOM_SOURCE.json"
    if destination.exists() and not record.exists():
        raise RuntimeError(f"refusing to overwrite unowned vendor directory: {destination}")
    previous = json.loads(record.read_text()) if record.exists() else {"files": {}}
    for relative, expected in previous["files"].items():
        path = destination / relative
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise RuntimeError(f"vendored file was edited; preserve it before refreshing: {path}")
    files = [source / "Cargo.toml", *sorted((source / "src").rglob("*.rs")), *sorted((source / "examples").rglob("*.rs"))]
    hashes = {}
    for path in files:
        relative = path.relative_to(source).as_posix()
        data = path.read_bytes()
        output = destination / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)
        hashes[relative] = hashlib.sha256(data).hexdigest()
    for stale in set(previous["files"]) - set(hashes):
        (destination / stale).unlink()
    record.write_text(json.dumps({"schema": 1, "canonical_repository":
        "https://github.com/astrea-foundation/axiom-inference", "package": name,
        "files": hashes}, indent=2) + "\n")
    print(f"packaged {name}: {target.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", type=Path)
    parser.add_argument("--gateway", type=Path)
    parser.add_argument("--direct-verifier-platform", type=Path)
    parser.add_argument("--direct-verifier-desktop", type=Path)
    args = parser.parse_args()
    if not args.desktop and not args.gateway and not args.direct_verifier_platform and not args.direct_verifier_desktop:
        parser.error("select a companion repository; an empty refresh is not valid")
    if args.desktop:
        package(args.desktop, "axiom-pool-protocol")
        package(args.desktop, "axiom-pool-client")
    if args.gateway:
        package(args.gateway, "axiom-pool-protocol")
    if args.direct_verifier_platform:
        package_direct_verifier(args.direct_verifier_platform)
    if args.direct_verifier_desktop:
        package_direct_verifier(args.direct_verifier_desktop, desktop=True)


def package_direct_verifier(target, *, desktop=False):
    destination = target / ("vendor/axiom-direct-verifier" if desktop else "backend/vendor/axiom-direct-verifier")
    record = destination / "AXIOM_SOURCE.json"
    if destination.exists() and not record.exists():
        raise RuntimeError("refusing to overwrite an unowned direct verifier")
    previous = json.loads(record.read_text()) if record.exists() else {"files": {}}
    for name, expected in previous["files"].items():
        if hashlib.sha256((destination / name).read_bytes()).hexdigest() != expected:
            raise RuntimeError("vendored direct verifier was edited; preserve it before refreshing")
    source = ROOT / "crates/axiom-direct-verifier"
    # Apache-2.0 dstack/dstack-mr/src/sev.rs at 5c93a28b3ee73f0da5c74686d4d80425afcf78bf.
    upstream = (source / "src/dstack_sev.rs").read_bytes()
    if hashlib.sha256(upstream).hexdigest() != "755e99612e5f97200d43f146a3686bf70f85b5c2d89b33bbadcd978e5defac9d":
        raise RuntimeError("dstack SNP source differs from the reviewed upstream revision")
    # The standalone lock is validated independently of the worker workspace.
    sources = {"LICENSE": ROOT / "LICENSE", "Cargo.lock": source / "Cargo.lock"}
    sources.update({p.relative_to(source).as_posix(): p for p in sorted((source / "src").glob("*.rs"))})
    sources.update({p.relative_to(source).as_posix(): p for p in sorted((source / "tests/fixtures").glob("*.json"))})
    hashes = {}
    for name in ["Cargo.toml", *sources]:
        data = ((source / "Cargo.toml").read_bytes() + b"\n[workspace]\n") if name == "Cargo.toml" else sources[name].read_bytes()
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    for name in set(previous["files"]) - set(hashes):
        (destination / name).unlink()
    record.write_text(json.dumps({"schema": 1, "canonical_repository":
        "https://github.com/astrea-foundation/axiom-inference", "files": hashes}, indent=2) + "\n")
    print("packaged independent SNP/NVIDIA verifier: " + target.name)


if __name__ == "__main__":
    main()
