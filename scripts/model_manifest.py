#!/usr/bin/env python3
"""Create the release manifest before signing the workload, never at runtime."""
import argparse
import hashlib
import json
from pathlib import Path


def build(root):
    root = root.resolve(strict=True)
    files = []
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('model symlinks are not accepted')
        if path.is_file():
            digest = hashlib.sha256()
            with path.open('rb') as stream:
                for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b''):
                    digest.update(chunk)
            files.append(dict(path=path.relative_to(root).as_posix(), bytes=path.stat().st_size,
                              sha256=digest.hexdigest()))
    if not files or len(files) > 4096:
        raise ValueError('invalid model bundle')
    return json.dumps(dict(schema_version=1, files=files), separators=(',', ':'), sort_keys=True).encode()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    raw = build(args.root)
    args.output.write_bytes(raw)
    print(json.dumps(dict(model_manifest_sha256=hashlib.sha256(raw).hexdigest(), files=len(json.loads(raw)['files']))))
