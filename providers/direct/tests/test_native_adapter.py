"""Operator paths invoke a pinned native process and retain failure bounds."""
import hashlib
import sys

import pytest

from axiom_direct.verify import verify


def executable(tmp_path, body):
    path=tmp_path/'fixture-verifier'
    path.write_text('#!'+sys.executable+'\n'+body)
    path.chmod(0o755)
    return {'binary':str(path),'binary_sha256':hashlib.sha256(path.read_bytes()).hexdigest()}


async def test_operator_adapter_requires_installed_digest_and_rejects_failed_process(tmp_path):
    spec=executable(tmp_path,'import sys\nsys.exit(1)\n')
    with pytest.raises(ValueError,match='rejected'):
        await verify({},spec)
    with pytest.raises(ValueError,match='digest'):
        await verify({},{**spec,'binary_sha256':'00'*32})


async def test_operator_adapter_rejects_oversized_or_ambiguous_process_output(tmp_path):
    for body in ["print('x'*65537)\n", 'print(\'{"duplicate":0,"duplicate":1}\')\n']:
        with pytest.raises(ValueError):
            await verify({},executable(tmp_path,body))
