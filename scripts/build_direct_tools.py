#!/usr/bin/env python3
"""Build measured Python collection/boot helpers and install a native verifier."""
import argparse
import hashlib
import json
import shutil
from pathlib import Path
import zipfile


def build(source, destination, interpreter, module):
    if not interpreter.startswith('/') or '\n' in interpreter or ' ' in interpreter:
        raise ValueError('absolute interpreter path without spaces required')
    destination.parent.mkdir(parents=True,exist_ok=True)
    with destination.open('wb') as out:
        out.write(('#!'+interpreter+'\n').encode())
        with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as archive:
            files={'__main__.py':f'from {module} import main\nmain()\n'.encode()}
            for path in sorted(source.glob('*.py')):
                if path.is_symlink(): raise ValueError('source symlinks forbidden')
                files['axiom_direct/'+path.name]=path.read_bytes()
            for name,raw in sorted(files.items()):
                info=zipfile.ZipInfo(name,(2026,1,1,0,0,0))
                info.compress_type=zipfile.ZIP_DEFLATED
                info.external_attr=0o100644<<16
                archive.writestr(info,raw)
    destination.chmod(0o755)
    return hashlib.sha256(destination.read_bytes()).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--python',required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--verifier-binary',type=Path,help='already built native axiom-direct-verify')
    a=p.parse_args()
    source=Path(__file__).resolve().parents[1]/'providers/direct/axiom_direct'
    result={name:build(source,a.output/name,a.python,module) for name,module in [
        ('axiom-direct-evidence','axiom_direct.collect'),
        ('axiom-direct-commit-boot','axiom_direct.boot_commit'),
        ('axiom-direct-stock-next','axiom_direct.stock_next')]}
    if a.verifier_binary:
        raw=a.verifier_binary.read_bytes()
        if raw[:4] not in (b'\x7fELF',b'\xcf\xfa\xed\xfe',b'\xfe\xed\xfa\xcf') and raw[:2]!=b'MZ':
            raise ValueError('native verifier executable required')
        destination=a.output/'axiom-direct-verify'
        if a.verifier_binary.resolve()!=destination.resolve():shutil.copyfile(a.verifier_binary,destination)
        destination.chmod(0o755)
        result['axiom-direct-verify']=hashlib.sha256(raw).hexdigest()
    print(json.dumps(result))


if __name__=='__main__': main()
