#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography>=46,<48"]
# ///
"""Sign reviewed public release documents locally; does not publish or deploy."""
import argparse
import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate release field')
        result[key] = value
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=['policy', 'workload'])
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--key-file', type=Path, required=True)
    args = parser.parse_args()
    if args.key_file.stat().st_mode & 0o077 or args.key_file.is_symlink():
        raise ValueError('private signing key must have mode 0600')
    source = args.input.read_bytes()
    if len(source) > 128 * 1024:
        raise ValueError('release input limit')
    value = json.loads(source, object_pairs_hook=unique)
    raw = json.dumps(value, separators=(',', ':'), sort_keys=True, allow_nan=False).encode()
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(args.key_file.read_text().strip()))
    domain = 'axiom-pool-' + args.kind + '-v1'
    signature = private.sign(domain.encode() + b'\0' + raw).hex()
    args.output.write_text(json.dumps(dict(payload=base64.urlsafe_b64encode(raw).decode().rstrip('='), signature=signature), indent=2) + '\n')
