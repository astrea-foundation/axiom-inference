#!/usr/bin/env python3
"""Build a candidate measured initramfs; do not activate its boot symlinks."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

SRC=Path('/opt/axiom-src')
BUILD=Path('/var/lib/axiom-build')
RELEASE=Path('/var/lib/axiom-release')


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    bundle=Path(sys.argv[1]).resolve(strict=True)
    if Path('/opt/axiom/trusted-builder-kind').read_text().strip()!='local-oci':
        raise ValueError('measured boot artifacts require the tenant-controlled OCI builder')
    inputs=json.loads(Path('/config/boot-input.json').read_text())
    import re
    expected={'kernel_version','command_line','boot_partition','stock_kernel','stock_initrd','stock_kernel_sha256','stock_initrd_sha256','vcpus','vcpu_sig','guest_features'}
    if set(inputs)!=expected or inputs['kernel_version']!='7.0.0-38-generic':
        raise ValueError('qualified boot input profile required')
    if not re.fullmatch(r'console=ttyS0 root=UUID=[0-9a-f-]{36} ro net.ifnames=0 biosdevname=0 fsck.mode=auto fsck.repair=yes pci=realloc,nocrs',inputs['command_line']):
        raise ValueError('unapproved kernel command line')
    media='video' in json.loads(Path('/opt/axiom/engines.json').read_bytes())
    vcpus=inputs['vcpus']
    if not (type(vcpus) is int and (1<=vcpus<=360 if media else vcpus==30)
        and inputs['vcpu_sig']==0xb00f00 and inputs['guest_features']==1
        and inputs['boot_partition']=='/dev/vda13'
        and inputs['stock_kernel']=='/boot/vmlinuz-7.0.0-38-generic'
        and inputs['stock_initrd']=='/boot/initrd.img-7.0.0-38-generic'):
        raise ValueError('unapproved target boot geometry/layout')
    sys.path.insert(0,'/opt/axiom')
    from axiom_direct.strict import signed_payload,sha256
    from axiom_direct.release import MANIFEST_DOMAIN
    authority=json.loads(Path('/opt/axiom/authority.json').read_text())
    release_document=json.loads((bundle/'release.json').read_text())
    release,raw=signed_payload(release_document,authority['publisher_key'],MANIFEST_DOMAIN)
    cfg=json.loads((bundle/'worker.json').read_text())
    metadata=json.loads((RELEASE/'build.json').read_text())
    if release['rootfs']!=metadata['rootfs'] or release['model_manifest']!=metadata['model_manifest']:
        raise ValueError('signed release does not describe the built image')
    if cfg['deployment_digest']!=sha256(raw) or cfg['provider']!='direct' or cfg.get('fixture',False):
        raise ValueError('invalid measured worker configuration')
    if cfg['verifier']['publisher_key']!=authority['publisher_key'] or cfg['issuer_key']!=authority['issuer_key']:
        raise ValueError('installed authority mismatch')
    for field in ('stock_kernel_sha256','stock_initrd_sha256'):
        if not re.fullmatch(r'[0-9a-f]{64}',inputs[field]):
            raise ValueError('reviewed target stock boot hashes required')
    directory=BUILD/'boot-conf'
    if directory.exists(): shutil.rmtree(directory)
    shutil.copytree('/etc/initramfs-tools',directory)
    (directory/'conf.d').mkdir(exist_ok=True)
    # The tenant builder has an overlay root and different hardware. Never
    # derive the guest's boot modules from that container's root device.
    (directory/'conf.d/axiom').write_text('MODULES=most\nBUSYBOX=y\nCOMPRESS=gzip\n')
    (directory/'hooks').mkdir(exist_ok=True)
    payload=BUILD/'boot-payload'; payload.mkdir(exist_ok=True)
    shutil.copy2(SRC/'deploy/direct/init',payload/'init')
    shutil.copy2(bundle/'release.json',payload/'release.json')
    shutil.copy2(bundle/'worker.json',payload/'worker.json')
    root=release['rootfs']
    import re
    if not all(re.fullmatch(r'[0-9a-f]{64}',root[k]) for k in ('root_hash','salt')):
        raise ValueError('invalid verity values')
    (payload/'verity.conf').write_text(f"ROOT_HASH={root['root_hash']}\nSALT={root['salt']}\nDATA_BLOCKS={root['data_bytes']//4096}\n")
    suffix=cfg['deployment_digest'][:16]
    output=Path('/boot')/('axiom-initrd-'+suffix+'.img')
    kernel=Path('/boot')/('axiom-vmlinuz-'+suffix)
    stock_kernel=Path(inputs['stock_kernel'])
    stock_initrd=Path(inputs['stock_initrd'])
    if not (stock_kernel.name.startswith('vmlinuz-') and stock_initrd.name.startswith('initrd.img-')):
        raise ValueError('retain an actual stock kernel and initramfs for first-boot recovery')
    boot_partition=inputs['boot_partition']
    if boot_partition and not re.fullmatch(r'/dev/vd[a-z][0-9]+',boot_partition):
        raise ValueError('unsupported separate boot partition')
    (payload/'rollback.conf').write_text(f"STOCK_KERNEL={stock_kernel}\nSTOCK_INITRD={stock_initrd}\nBOOT_PARTITION={boot_partition}\nCANDIDATE_KERNEL={kernel}\nCANDIDATE_INITRD={output}\nRECOVERY_MARKER=boot-committed-{suffix}\n")
    (payload/'boot-control.json').write_text(json.dumps({'kernel_path':str(kernel),'initrd_path':str(output),
        'boot_partition':boot_partition, 'stock_kernel_path':str(stock_kernel),
        'stock_initrd_path':str(stock_initrd), 'stock_kernel_sha256':inputs['stock_kernel_sha256'],
        'stock_initrd_sha256':inputs['stock_initrd_sha256']},sort_keys=True))
    hook='''#!/bin/sh
set -eu
PREREQ=""
prereqs() { echo "$PREREQ"; }
case "${1:-}" in prereqs) prereqs; exit 0 ;; esac
. /usr/share/initramfs-tools/hook-functions
manual_add_modules dm_verity
manual_add_modules virtio_pci
manual_add_modules virtio_blk
manual_add_modules loop
manual_add_modules ext4
manual_add_modules squashfs
copy_exec /usr/sbin/veritysetup /sbin/veritysetup
copy_exec /usr/sbin/losetup /sbin/losetup
copy_exec /usr/sbin/blkid /sbin/blkid
copy_exec /usr/bin/head /usr/bin/head
copy_exec /usr/bin/udevadm /usr/bin/udevadm
copy_exec /usr/lib/systemd/systemd-udevd /usr/lib/systemd/systemd-udevd
mkdir -p "$DESTDIR/axiom"
cp /var/lib/axiom-build/boot-payload/verity.conf "$DESTDIR/axiom/verity.conf"
cp /var/lib/axiom-build/boot-payload/release.json "$DESTDIR/axiom/release.json"
cp /var/lib/axiom-build/boot-payload/worker.json "$DESTDIR/axiom/worker.json"
cp /var/lib/axiom-build/boot-payload/rollback.conf "$DESTDIR/axiom/rollback.conf"
cp /var/lib/axiom-build/boot-payload/boot-control.json "$DESTDIR/axiom/boot-control.json"
'''
    (directory/'hooks/axiom').write_text(hook); (directory/'hooks/axiom').chmod(0o755)
    version=inputs['kernel_version']
    base=BUILD/'candidate-base.img'
    subprocess.run(['mkinitramfs','-d',str(directory),'-o',str(base),version],check=True)
    extracted=BUILD/'initrd-tree'
    if extracted.exists(): shutil.rmtree(extracted)
    subprocess.run(['unmkinitramfs',str(base),str(extracted)],check=True)
    tree=extracted/'main' if (extracted/'main').is_dir() else extracted
    # The stock scripts and emergency paths are replaced by the single measured
    # verity loader. There is no mutable /sbin/init or rescue-shell selection.
    shutil.copyfile(payload/'init',tree/'init'); (tree/'init').chmod(0o755)
    # initramfs-tools may have a separate early microcode archive. Copy its
    # entries into the new archive so the booted CPU microcode stays consistent.
    for early in sorted(extracted.glob('early*')):
        if early.is_dir(): subprocess.run(['cp','-a',str(early)+'/.',str(tree)],check=True)
    # NUL-separated paths prevent filename interpretation by cpio or the shell.
    entries=sorted(p.relative_to(tree).as_posix() for p in tree.rglob('*'))
    cpio=subprocess.Popen(['cpio','--null','-o','--format=newc','--reproducible','--owner=0:0'],cwd=tree,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    archive,errors=cpio.communicate(('\0'.join(entries)+'\0').encode())
    if cpio.returncode: raise RuntimeError(errors.decode(errors='replace')[:2000])
    import gzip
    with output.open('wb') as stream: stream.write(gzip.compress(archive,compresslevel=6,mtime=0))
    shutil.copyfile(Path('/boot/vmlinuz').resolve(),kernel)
    cmdline=inputs['command_line']
    (RELEASE/'command-line.txt').write_text(cmdline+'\n')
    result={'kernel_path':str(kernel),'initrd_path':str(output),'kernel_sha256':digest(kernel),
        'initrd_sha256':digest(output),'firmware_path':'/boot/OVMF.amdsev.fd',
        'firmware_sha256':digest(Path('/boot/OVMF.amdsev.fd')),'command_line':cmdline,
        'vcpus':inputs['vcpus'],'vcpu_sig':inputs['vcpu_sig'],'guest_features':inputs['guest_features']}
    (RELEASE/'boot.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))


if __name__=='__main__': main()
