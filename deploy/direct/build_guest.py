#!/usr/bin/env python3
"""Seal a disposable tenant-controlled OCI container as a verity guest."""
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
STAGE=Path('/')


def atomic(path,raw,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_name(path.name+'.axiom-new')
    temporary.write_bytes(raw.encode() if isinstance(raw,str) else raw)
    temporary.chmod(mode)
    temporary.replace(path)  # Break source hardlinks before changing content.


def link(path,target):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.unlink(missing_ok=True)
    path.symlink_to(target)


def sha(path):
    with path.open('rb') as stream: return hashlib.file_digest(stream,'sha256').hexdigest()


def run(args): return subprocess.run(args,check=True,capture_output=True,text=True).stdout


def main():
    if os.geteuid()!=0: raise ValueError('guest image build requires root')
    if Path('/opt/axiom/trusted-builder-kind').read_text().strip()!='local-oci':
        raise ValueError('build the approved guest in the tenant-controlled OCI builder')
    cfg=json.loads(Path(sys.argv[1]).read_text())
    engines=json.loads(Path('/opt/axiom/engines.json').read_bytes())
    media='video' in engines
    profile='media' if media else 'legacy'
    if cfg.get('profile','legacy')!=profile:
        raise ValueError('requested profile differs from installed engines')
    capabilities=json.loads(run(['/usr/local/bin/axiom-worker','--capabilities']))
    if media:
        if capabilities!=['image','video'] or 'llm' in engines or Path('/opt/axiom/vllm').exists():
            raise ValueError('media-only workload required')
    elif capabilities!=['chat','image','tools','vision']:
        raise ValueError('unexpected compiled workload capabilities')
    atomic(Path('/opt/axiom/capabilities.json'),json.dumps(capabilities))
    atomic(Path('/opt/axiom/authority.json'),json.dumps({k:cfg[k] for k in ['publisher_key','issuer_key']},sort_keys=True))
    if (RELEASE/'build.json').exists(): raise ValueError('fresh disposable builder/output required')
    BUILD.mkdir(parents=True,exist_ok=True); RELEASE.mkdir(parents=True,exist_ok=True)
    # Configure this disposable container in place. In particular, never copy
    # an OS or an executable from the rental VM. The output is a separate bind
    # mount; sealing needs neither privileged Docker nor a duplicate root tree.
    excludes=['.dockerenv','.dockerinit','dev/*','proc/*','sys/*','run/*','tmp/*','models/*','mnt/*','media/*',
        'home/*','root/*','boot/*','config/*','build/*','opt/nvidia','opt/axiom-src','opt/axiom-bootstrap',
        'var/lib/axiom-build/*','var/lib/axiom-release/*','var/cache/*','var/log/*','var/tmp/*',
        'etc/ssh','etc/cloud','var/lib/cloud','opt/ComfyUI/.git','opt/ComfyUI-video/.git']
    for name in ['dev','proc','sys','run','tmp','var','models','root','boot','mnt','media']:
        (STAGE/name).mkdir(parents=True,exist_ok=True)
    # No cloud-init/provider startup command or administrative login survives.
    units=STAGE/'etc/systemd/system'
    # Stock cloud images enable guest-management, metadata and update services.
    # Keep only the approved boot/network/GPU services. In particular a host
    # must not gain a guest-exec channel via qemu-ga or open-vm-tools.
    permitted={'apparmor.service','chrony.service','netplan-configure.service','dbus.service','dbus.socket',
        'nvidia-persistenced.service','systemd-networkd.service','systemd-networkd-wait-online.service',
        'systemd-resolved.service','systemd-networkd.socket','systemd-resolved-monitor.socket',
        'systemd-resolved-varlink.socket'}
    enabled=run(['systemctl','--root='+str(STAGE),'list-unit-files','--state=enabled','--no-pager','--no-legend'])
    for row in enabled.splitlines():
        name=row.split()[0]
        if name.endswith(('.service','.socket','.timer','.path')) and name not in permitted:
            link(units/name,'/dev/null')
    for unit in ['ssh.service','sshd.service','ssh.socket','serial-getty@ttyS0.service','getty@.service',
        'debug-shell.service','rescue.service','emergency.service','cloud-init.service','cloud-init-local.service',
        'cloud-config.service','cloud-final.service','cloud-init-main.service','snapd.service','snapd.socket',
        'rsyslog.service','apt-daily.service','apt-daily-upgrade.service','systemd-timesyncd.service',
        'qemu-guest-agent.service','open-vm-tools.service','vgauth.service','cloud-init-network.service',
        'cloud-init-hotplugd.socket','serial-getty@.service','console-getty.service','container-getty@.service',
        'sleep.target','suspend.target','hibernate.target','hybrid-sleep.target','suspend-then-hibernate.target',
        'nfs-client.target','remote-fs.target']:
        link(units/unit,'/dev/null')
    # Firmware/SMBIOS is outside this launch policy. Do not let host-supplied
    # systemd credentials generate units/drop-ins, tmpfiles, mounts or swap.
    # The networking generator consumes only our immutable netplan YAML.
    for generator in (STAGE/'usr/lib/systemd/system-generators').iterdir():
        if generator.name!='netplan':
            link(STAGE/'etc/systemd/system-generators'/generator.name,'/dev/null')
    reset_credentials='[Service]\nImportCredential=\nLoadCredential=\nLoadCredentialEncrypted=\nSetCredential=\nSetCredentialEncrypted=\n'
    for service in (STAGE/'usr/lib/systemd/system').glob('*.service'):
        atomic(units/(service.name+'.d')/'99-axiom-no-host-credentials.conf',reset_credentials)
    for executable in ['usr/sbin/sshd','usr/bin/sudo','usr/bin/su','bin/su','usr/bin/login','bin/login',
        'usr/sbin/qemu-ga','usr/bin/qemu-ga','usr/bin/vmtoolsd','usr/sbin/vmtoolsd','usr/bin/VGAuthService']:
        (STAGE/executable).unlink(missing_ok=True)
    atomic(STAGE/'etc/fstab','')
    atomic(STAGE/'etc/machine-id','')
    # These three files are Docker-managed mounts during the build. Write
    # their container-specific content without trying to unlink a mountpoint.
    (STAGE/'etc/hostname').write_text('axiom-direct-worker\n')
    (STAGE/'etc/hosts').write_text('127.0.0.1 localhost\n127.0.1.1 axiom-direct-worker\n::1 localhost\n')
    atomic(STAGE/'etc/systemd/journald.conf.d/axiom.conf','[Journal]\nStorage=none\nForwardToConsole=no\n')
    atomic(STAGE/'etc/netplan/01-axiom.yaml','network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0:\n      dhcp4: true\n      dhcp6: false\n      optional: true\n')
    atomic(STAGE/'etc/modprobe.d/axiom-nvidia.conf','blacklist nouveau\noptions nouveau modeset=0\n')
    atomic(STAGE/'etc/modules-load.d/axiom-nvidia.conf','nvidia\nnvidia_uvm\n')
    atomic(STAGE/'etc/modules-load.d/axiom-snp.conf','sev_guest\n')
    (STAGE/'etc/resolv.conf').write_text('nameserver 127.0.0.53\noptions edns0 trust-ad\n')
    for unit in ['systemd-networkd.service','systemd-resolved.service','nvidia-persistenced.service']:
        link(units/'multi-user.target.wants'/unit,'/usr/lib/systemd/system/'+unit)
    atomic(units/'axiom-direct.service','''[Unit]
Description=Axiom measured confidential worker
Wants=network-online.target
After=network-online.target
FailureAction=poweroff

[Service]
Type=simple
Environment=PYTHONPATH=/opt/axiom
ExecStart=/opt/axiom/attestation/bin/python -m axiom_direct.runtime
Restart=no
TimeoutStartSec=0
KillMode=control-group
UMask=0077
LimitCORE=0
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target
''')
    link(units/'multi-user.target.wants/axiom-direct.service','/etc/systemd/system/axiom-direct.service')
    link(units/'default.target','/usr/lib/systemd/system/multi-user.target')
    # No private first-party signing material enters the guest image.
    atomic(STAGE/'opt/axiom/authority.json',json.dumps({k:cfg[k] for k in ['publisher_key','issuer_key']},sort_keys=True))
    image=RELEASE/'root.squashfs'
    # squashfs-tools 4.7.5 can lose the offset of a duplicate following sparse
    # blocks (upstream issue 362). Compress zero blocks and keep file deduplication.
    subprocess.run(['mksquashfs',str(STAGE),str(image),'-noappend','-no-sparse','-comp','zstd','-Xcompression-level','8',
        '-processors','2','-mem','512M','-no-progress','-all-root','-mkfs-time','0','-all-time','0',
        '-wildcards','-e',*excludes],check=True)
    padding=(-image.stat().st_size)%4096
    if padding:
        with image.open('ab') as out: out.write(bytes(padding))
    tree=RELEASE/'root.verity'
    result=run(['veritysetup','format',str(image),str(tree),'--hash=sha256','--no-superblock',
        '--data-block-size=4096','--hash-block-size=4096'])
    fields={line.split(':',1)[0].strip():line.split(':',1)[1].strip() for line in result.splitlines() if ':' in line}
    run(['veritysetup','verify',str(image),str(tree),fields['Root hash'],'--hash=sha256',
         '--no-superblock','--data-block-size=4096','--hash-block-size=4096','--salt='+fields['Salt']])
    metadata={'rootfs':{'root_hash':fields['Root hash'],'salt':fields['Salt'],'data_bytes':image.stat().st_size},
        'image_sha256':sha(image),'verity_sha256':sha(tree),'kernel_sha256':sha(Path('/boot/vmlinuz').resolve()),
        'firmware_sha256':sha(Path('/boot/OVMF.amdsev.fd')),
        'collector_sha256':sha(Path('/usr/local/bin/axiom-direct-evidence')),
        'verifier_sha256':sha(Path('/usr/local/bin/axiom-direct-verify')),
        'model_manifest':sha(Path('/opt/axiom/models.json')),'engine_config_sha256':sha(Path('/opt/axiom/engines.json')),
        'capabilities':capabilities,
        **({'video_multi_aspect':True, 'video_presets':[
            *(f'h3-ref2va-{aspect}-{secs}s-v3'
              for aspect in ('1x1', '16x9', '9x16', '4x3', '3x4', '3x2', '2x3')
              for secs in (3, 5, 8, 10)),
        ], 'image_quality_modes':True} if media else {}),
        **({'reference_webp':True} if ('image' in capabilities or 'video' in capabilities) else {}),
        'binary_exchange':True}
    atomic(RELEASE/'build.json',json.dumps(metadata,indent=2)+'\n')
    print(json.dumps(metadata))


if __name__=='__main__': main()
