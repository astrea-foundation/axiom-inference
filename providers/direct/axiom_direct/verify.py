"""Local operator adapter for the native verifier; no Python appraisal fallback.

The independent implementation lives in crates/axiom-direct-verifier. The old
appraisal is retained only in tests/python_reference_verifier.py for equivalence.
"""
import asyncio
import hashlib
from pathlib import Path
import shutil

from .strict import canonical, decode_json, require


async def verify(value, verifier=None):
    raw=canonical(value)
    require(len(raw)<=8*1024*1024,'verifier input limit')
    if verifier is None:
        binary=shutil.which('axiom-direct-verify')
        require(binary is not None,'install the native axiom-direct-verify executable')
    else:
        binary=verifier['binary']
        path=Path(binary)
        require(path.is_absolute() and path.is_file() and path.stat().st_size<=128*1024*1024,
                'installed native verifier required')
        require(hashlib.sha256(path.read_bytes()).hexdigest()==verifier['binary_sha256'],
                'installed verifier digest mismatch')
    process=await asyncio.create_subprocess_exec(str(binary),env={},
        stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
    async def exchange():
        process.stdin.write(raw)
        await process.stdin.drain()
        process.stdin.close()
        out=await process.stdout.read(64*1024+1)
        require(len(out)<=64*1024,'verifier output bound')
        require(await process.wait()==0,'direct workload attestation rejected')
        return decode_json(out,64*1024)
    try:
        return await asyncio.wait_for(exchange(),60)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
