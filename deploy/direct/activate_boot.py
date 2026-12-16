#!/usr/bin/env python3
"""Activate only an independently signed, recomputed candidate boot bundle."""
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,'/opt/axiom')
from axiom_direct.cli import read
from axiom_direct.boot_commit import write_boot_links
from axiom_direct.release import MANIFEST_DOMAIN, verify_release
from axiom_direct.strict import require, sha256, signed_payload


def main():
    root=Path('/var/lib/axiom-release')
    authority=read('/opt/axiom/authority.json')
    boot=read(root/'boot.json')
    measured=read(root/'measurement.json')
    manifest=read(root/'release.json')
    value,raw=signed_payload(manifest,authority['publisher_key'],MANIFEST_DOMAIN)
    worker={'deployment_digest':sha256(raw),'worker_id':value['worker_id'],'logical_origin':value['origin'],
        'model_manifest':value['model_manifest']}
    _,policy,accepted=verify_release(manifest,read(root/'policy.json'),authority['publisher_key'],worker,
        int(__import__('time').time()),1)
    require(measured['measurement'] in accepted,'independently recomputed boot measurement required')
    for kind in ('kernel','initrd'):
        actual=sha256(Path(boot[kind+'_path']).read_bytes())
        require(actual==boot[kind+'_sha256']==measured[kind+'_sha256'],'candidate boot artifact changed')
    require(boot['firmware_sha256']==measured['firmware_sha256']==value['boot']['firmware_sha256'],
        'candidate firmware changed')
    require(all(boot[k]==measured[k]==value['boot'][k] for k in ('vcpus','vcpu_sig','guest_features')),
        'boot geometry changed')
    previous={}
    for path in (Path('/vmlinuz'),Path('/initrd.img'),Path('/boot/vmlinuz'),Path('/boot/initrd.img')):
        require(not path.exists() or path.is_symlink(),'boot alias must be absent or a symlink')
        previous[str(path)]=os.readlink(path) if path.is_symlink() else None
    backup=root/'previous-boot.json'
    require(not backup.exists(),'preserve the existing boot activation/rollback record first')
    backup.write_text(json.dumps(previous,indent=2)+'\n')
    require(Path('/boot').is_mount(),'qualified separate boot partition required')
    write_boot_links(Path('/'),boot['kernel_path'],boot['initrd_path'])
    os.sync()
    print(json.dumps({'boot_staged':True,'running_guest_unchanged':True,
        'requires':'Verda console/API Shutdown then Start','rollback_record':str(backup),
        'measurement':measured['measurement'],'policy_sequence':policy['sequence']}))


if __name__=='__main__': main()
