"""Select measured, hash-pinned stock artifacts; never reboot or accept paths from HTTP."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

from .strict import decode_json, hex_bytes, require


def select_stock(host, control):
    host = Path(host)
    require(host.is_dir() and not (host/'boot').is_symlink(), 'fixed host boot directory required')
    targets = {}
    for kind, prefix in (('kernel', 'vmlinuz-'), ('initrd', 'initrd.img-')):
        target = Path(control['stock_'+kind+'_path'])
        require(target.parent == Path('/boot') and target.name.startswith(prefix)
            and '..' not in target.parts, 'fixed stock boot paths required')
        expected = control['stock_'+kind+'_sha256']; hex_bytes(expected, 32)
        source = host/'boot'/target.name
        require(source.is_file() and not source.is_symlink(), 'ordinary stock boot artifact required')
        with source.open('rb') as stream:
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == expected, 'stock boot hash differs')
        targets['vmlinuz' if kind == 'kernel' else 'initrd.img'] = target.name
    for directory in (host, host/'boot'):
        for name in targets:
            path = directory/name
            require(not path.exists() or path.is_symlink(), 'boot alias must be absent or a symlink')
    suffix = Path(control['kernel_path']).name.removeprefix('axiom-vmlinuz-')
    require(re.fullmatch(r'[0-9a-f]{16}', suffix), 'fixed candidate suffix required')
    marker = host/'var/lib/axiom-release'/('boot-committed-'+suffix)
    require(not marker.is_symlink(), 'ordinary recovery marker required')
    # Remove automatic re-arming before selecting stock. Each alias replacement
    # is atomic; a partial failure stays closed and must not authorize a reboot.
    marker.unlink(missing_ok=True)
    for name, target in targets.items():
        temporary = host/'boot'/(name+'.axiom-new')
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(target)
        temporary.replace(host/'boot'/name)
        (host/name).unlink(missing_ok=True)
    os.sync()


def main(control_path=Path('/run/axiom-release/boot-control.json'), host=Path('/run/axiom-host')):
    control = decode_json(control_path.read_bytes(), 8192)
    require(host.is_dir() and not (host/'boot').is_symlink(), 'fixed host boot mount required')
    device = control['boot_partition']
    require(isinstance(device,str) and (not device or re.fullmatch(r'/dev/vd[a-z][0-9]+', device)),
        'fixed boot partition required')
    subprocess.run(['/usr/bin/mount', '-o', 'remount,rw', str(host)], check=True)
    mounted = False
    try:
        if device:
            subprocess.run(['/usr/bin/mount', '-t', 'ext4', '-o', 'rw,nosuid,nodev,noexec', device, str(host/'boot')], check=True)
            mounted = True
        select_stock(host, control)
    finally:
        if mounted:
            subprocess.run(['/usr/bin/umount', str(host/'boot')], check=True)
        subprocess.run(['/usr/bin/mount', '-o', 'remount,ro', str(host)], check=True)


if __name__ == '__main__':
    main()
