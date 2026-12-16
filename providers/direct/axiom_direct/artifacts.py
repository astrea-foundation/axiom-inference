"""Retrieve reviewed Git artifacts on the trusted build host, never on a GPU."""
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile

from .strict import require


def validate_git_artifact(spec):
    require(isinstance(spec,dict) and set(spec)=={'repository','commit','path'}, 'pinned Git artifact required')
    require(isinstance(spec['repository'],str) and re.fullmatch(
        r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git',spec['repository']), 'HTTPS Git artifact repository required')
    require(isinstance(spec['commit'],str) and re.fullmatch(r'[0-9a-f]{40}',spec['commit']), 'immutable Git artifact commit required')
    path=PurePosixPath(spec['path'])
    require(path.as_posix()==spec['path'] and not path.is_absolute() and '..' not in path.parts
        and spec['path'].startswith('models/loras/'), 'canonical model artifact path required')


def fetch_git(item, destination, repository):
    spec=item['git_artifact']; validate_git_artifact(spec)
    destination=Path(destination); destination.parent.mkdir(parents=True,exist_ok=True)
    env={**os.environ,'GIT_TERMINAL_PROMPT':'0'}
    command=['git','-C',str(repository)]
    reference=spec['commit']+':'+spec['path']
    exists=subprocess.run([*command,'cat-file','-e',reference],env=env,
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    if exists.returncode:
        # A shallow/filtered checkout can lack the historical blob. Use the
        # build host's existing Git credentials; never copy them into an image.
        subprocess.run([*command,'fetch','--no-tags','--no-write-fetch-head','--no-filter',
            spec['repository'],spec['commit']],env=env,check=True,timeout=180)
    descriptor,name=tempfile.mkstemp(prefix='.artifact-',dir=destination.parent)
    temporary=Path(name)
    child=None
    try:
        with os.fdopen(descriptor,'wb') as output:
            child=subprocess.Popen([*command,'cat-file','blob',reference],env=env,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            digest=hashlib.sha256(); total=0
            with child.stdout:
                while chunk:=child.stdout.read(4*1024*1024):
                    total+=len(chunk); require(total<=item['bytes'], 'artifact exceeds reviewed size')
                    digest.update(chunk); output.write(chunk)
            require(child.wait(timeout=30)==0,'pinned Git artifact unavailable')
            require(total==item['bytes'] and digest.hexdigest()==item['sha256'], 'artifact hash/size differs')
            output.flush(); os.fsync(output.fileno()); os.fchmod(output.fileno(),0o444)
        temporary.replace(destination)
    finally:
        if child is not None and child.poll() is None:
            child.kill(); child.wait()
        temporary.unlink(missing_ok=True)


def verify_file(item, source):
    descriptor=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,'rb') as stream:
        import stat
        info=os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size==item['bytes'], 'artifact size/type differs')
        require(hashlib.file_digest(stream,'sha256').hexdigest()==item['sha256'], 'artifact hash differs')
