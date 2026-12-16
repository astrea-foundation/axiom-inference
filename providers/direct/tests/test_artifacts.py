import hashlib
import os
from pathlib import Path
import subprocess

import pytest
from axiom_direct.artifacts import fetch_git, validate_git_artifact, verify_file


def local_artifact(tmp_path):
    repo=tmp_path/'repo'; repo.mkdir()
    env={**os.environ,'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull}
    def git(*args):
        return subprocess.check_output(['git','-C',str(repo),*args],env=env,text=True).strip()
    git('init','-q'); (repo/'models/loras').mkdir(parents=True)
    (repo/'models/loras/test.safetensors').write_bytes(b'pinned model')
    git('add','.'); git('-c','user.name=Fixture','-c','user.email=fixture@example.test','commit','-qm','artifact')
    return repo, {'path':'image/loras/uncensored.safetensors','bytes':12,
        'sha256':hashlib.sha256(b'pinned model').hexdigest(),
        'git_artifact':{'repository':'https://github.com/example/private.git',
        'commit':git('rev-parse','HEAD'),'path':'models/loras/test.safetensors'}}


def test_pinned_git_artifact_retrieval_works_from_history_without_worktree_file_or_network(tmp_path):
    repo,item=local_artifact(tmp_path)
    (repo/'models/loras/test.safetensors').unlink()
    output=tmp_path/'artifact/model'
    fetch_git(item,output,repo)
    verify_file(item,output)
    assert output.read_bytes()==b'pinned model'
    assert output.stat().st_mode & 0o222==0


def test_wrong_git_artifact_hash_never_replaces_final_file(tmp_path):
    repo,item=local_artifact(tmp_path); item['sha256']='a'*64
    output=tmp_path/'model'; output.write_bytes(b'previous verified artifact')
    with pytest.raises(ValueError,match='hash/size'): fetch_git(item,output,repo)
    assert output.read_bytes()==b'previous verified artifact'
    assert not list(tmp_path.glob('.artifact-*'))


@pytest.mark.parametrize('field,value',[('commit','main'),('path','../key'),
    ('repository','https://user:secret@github.com/example/private.git')])
def test_mutable_or_unsafe_git_artifact_sources_rejected(field,value):
    spec={'repository':'https://github.com/example/private.git','commit':'a'*40,'path':'models/loras/model'}
    spec[field]=value
    with pytest.raises(ValueError): validate_git_artifact(spec)
