import os

import pytest

from axiom_direct.boot_commit import write_boot_links


def test_separate_boot_partition_links_resolve_without_root(tmp_path):
    boot=tmp_path/'boot'; boot.mkdir()
    kernel=boot/'axiom-vmlinuz-test'; kernel.write_bytes(b'kernel')
    initrd=boot/'axiom-initrd-test.img'; initrd.write_bytes(b'initrd')
    # This was the failed activation layout: aliases in both filesystems and
    # absolute targets which are wrong when /boot is mounted on its own.
    for directory in (tmp_path,boot):
        (directory/'vmlinuz').symlink_to('/boot/old-kernel')
        (directory/'initrd.img').symlink_to('/boot/old-initrd')
    write_boot_links(tmp_path,'/boot/'+kernel.name,'/boot/'+initrd.name)
    assert os.readlink(boot/'vmlinuz')==kernel.name
    assert os.readlink(boot/'initrd.img')==initrd.name
    assert (boot/'vmlinuz').read_bytes()==b'kernel'
    assert (boot/'initrd.img').read_bytes()==b'initrd'
    assert not (tmp_path/'vmlinuz').is_symlink()
    assert not (tmp_path/'initrd.img').is_symlink()


def test_unexpected_root_boot_file_is_preserved(tmp_path):
    boot=tmp_path/'boot'; boot.mkdir()
    (boot/'axiom-kernel').write_bytes(b'kernel')
    (boot/'axiom-initrd').write_bytes(b'initrd')
    sentinel=tmp_path/'initrd.img'; sentinel.write_bytes(b'do not replace')
    with pytest.raises(ValueError):
        write_boot_links(tmp_path,'/boot/axiom-kernel','/boot/axiom-initrd')
    assert sentinel.read_bytes()==b'do not replace'
    assert not (boot/'vmlinuz').is_symlink()


def test_measured_loader_retries_only_a_committed_candidate_three_times(tmp_path):
    import subprocess
    from pathlib import Path
    init=(Path(__file__).resolve().parents[3]/'deploy/direct/init').read_text()
    snippet=init[init.index('# Only a previously admitted'):init.index('\nsync\n',init.index('# Only a previously admitted'))]
    host=tmp_path/'host'; (host/'boot').mkdir(parents=True)
    release=host/'var/lib/axiom-release'; release.mkdir(parents=True)
    variables={'STOCK_KERNEL':'/boot/vmlinuz-stock','STOCK_INITRD':'/boot/initrd-stock',
        'CANDIDATE_KERNEL':'/boot/axiom-vmlinuz-approved','CANDIDATE_INITRD':'/boot/axiom-initrd-approved',
        'RECOVERY_MARKER':'boot-committed-approved'}
    script=snippet.replace('/host',str(host))
    def boot():
        subprocess.run(['/bin/sh','-eu','-c',script],env=variables,check=True)
        return os.readlink(host/'boot/vmlinuz')
    assert boot()=='vmlinuz-stock'
    marker=release/variables['RECOVERY_MARKER']; marker.write_text('0\n')
    for expected in (1,2,3):
        assert boot()=='axiom-vmlinuz-approved'
        assert marker.read_text()==str(expected)+'\n'
    assert boot()=='vmlinuz-stock'
    assert not marker.exists()
    marker.write_text('untrusted invalid input\n')
    assert boot()=='vmlinuz-stock'


def test_stock_recovery_checks_measured_hashes_and_removes_rearming_marker(tmp_path):
    import hashlib
    from axiom_direct.stock_next import select_stock
    boot=tmp_path/'boot'; boot.mkdir()
    release=tmp_path/'var/lib/axiom-release'; release.mkdir(parents=True)
    control={'kernel_path':'/boot/axiom-vmlinuz-'+'a'*16}
    for kind,name in [('kernel','vmlinuz-stock'),('initrd','initrd.img-stock')]:
        raw=kind.encode(); (boot/name).write_bytes(raw)
        control['stock_'+kind+'_path']='/boot/'+name
        control['stock_'+kind+'_sha256']=hashlib.sha256(raw).hexdigest()
    marker=release/('boot-committed-'+'a'*16); marker.write_text('0\n')
    (boot/'vmlinuz').symlink_to('axiom-vmlinuz-'+'a'*16)
    (boot/'initrd.img').symlink_to('axiom-initrd.img')
    (boot/'initrd.img-stock').write_bytes(b'tampered')
    with pytest.raises(ValueError,match='hash'):
        select_stock(tmp_path,control)
    assert marker.exists()
    assert os.readlink(boot/'vmlinuz').startswith('axiom-')
    (boot/'initrd.img-stock').write_bytes(b'initrd')
    select_stock(tmp_path,control)
    assert not marker.exists()
    assert os.readlink(boot/'vmlinuz')=='vmlinuz-stock'
    assert os.readlink(boot/'initrd.img')=='initrd.img-stock'


@pytest.mark.parametrize('device',['','/dev/vda13'])
@pytest.mark.parametrize('selection_fails',[False,True])
def test_stock_next_main_mounts_only_configured_boot_partition_and_always_restores_readonly(tmp_path,monkeypatch,device,selection_fails):
    import json
    from axiom_direct import stock_next
    host=tmp_path/'host'; (host/'boot').mkdir(parents=True)
    control_path=tmp_path/'boot-control.json'; control_path.write_text(json.dumps({'boot_partition':device}))
    calls=[]
    def command(args,**kwargs):
        assert kwargs=={'check':True}
        calls.append(args)
    def select(actual_host,control):
        assert actual_host==host and control=={'boot_partition':device}
        calls.append(['select-stock'])
        if selection_fails: raise ValueError('selection failed')
    monkeypatch.setattr(stock_next.subprocess,'run',command)
    monkeypatch.setattr(stock_next,'select_stock',select)
    if selection_fails:
        with pytest.raises(ValueError,match='selection failed'): stock_next.main(control_path,host)
    else: stock_next.main(control_path,host)
    expected=[['/usr/bin/mount','-o','remount,rw',str(host)]]
    if device:
        expected.append(['/usr/bin/mount','-t','ext4','-o','rw,nosuid,nodev,noexec',device,str(host/'boot')])
    expected.append(['select-stock'])
    if device: expected.append(['/usr/bin/umount',str(host/'boot')])
    expected.append(['/usr/bin/mount','-o','remount,ro',str(host)])
    assert calls==expected


def test_boot_cleanup_attempts_both_and_preserves_both_failures(tmp_path,monkeypatch):
    from axiom_direct import boot_commit
    calls=[]
    def fail(command,check):
        assert check
        calls.append(command)
        raise OSError(command[0])
    monkeypatch.setattr(boot_commit.subprocess,'run',fail)
    with pytest.raises(ExceptionGroup) as errors:
        boot_commit.restore_mounts(tmp_path,True)
    assert [str(error) for error in errors.value.exceptions]==['/usr/bin/umount','/usr/bin/mount']
    assert calls[-1][-2:]==['remount,ro',str(tmp_path)]


def test_activation_runtime_checked_before_boot_changes(monkeypatch,tmp_path):
    import subprocess
    from pathlib import Path
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3]/'scripts'))
    import direct_deploy
    calls=[]
    def remote(host, command):
        calls.append(command)
        if not (tmp_path/command[0].lstrip('/')).is_file():
            raise subprocess.CalledProcessError(127,command)
        return 'ok'
    monkeypatch.setattr(direct_deploy,'remote',remote)
    with pytest.raises(RuntimeError,match='activation-runtime'):
        direct_deploy.activate('fixture')
    assert len(calls)==1 and calls[0][1:3]==['-I','-c']
    # Run the documented stage against an empty temporary prefix. Every
    # external program is a fixture and the command path is isolated.
    script=(Path(__file__).resolve().parents[3]/'deploy/direct/prepare.sh').read_text()
    for name,body in {
        'apt-get':'exit 0',
        'python3':'/bin/mkdir -p "$3/bin"; /bin/cp "$PATH/bootstrap" "$3/bin/python"',
        'bootstrap':'/bin/cp "$PATH/uv" "${0%/*}/uv"',
        'uv': '''case "$1" in
            python) exit 0 ;;
            venv) /bin/mkdir -p "$4/bin"; /bin/cp "$0" "$4/bin/python" ;;
            pip) [[ "$2" == install || "$2" == check ]] ;;
            *) exit 1 ;;
        esac'''
    }.items():
        fake=tmp_path/name
        fake.write_text('#!/bin/bash\nset -eu\n'+body+'\n')
        fake.chmod(0o700)
    subprocess.run(['/bin/bash','-s','--','activation-runtime'],text=True,check=True,
                   env={'PATH':str(tmp_path)},input=script.replace('/opt/',str(tmp_path)+'/opt/'))
    assert not (tmp_path/'opt/axiom/vllm').exists()
    assert direct_deploy.activate('fixture')=='ok'
    assert calls[1]==calls[0]
    assert calls[-1]==['/opt/axiom/attestation/bin/python','/opt/axiom-src/deploy/direct/activate_boot.py']
