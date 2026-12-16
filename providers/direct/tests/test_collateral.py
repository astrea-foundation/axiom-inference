from concurrent.futures import ThreadPoolExecutor
import json
import threading
import time

import pytest

from test_snp import amd
from axiom_direct import collateral


def test_concurrent_collectors_share_only_public_endorsements_and_refresh_after_one_minute(amd,tmp_path,monkeypatch):
    count=0
    guard=threading.Lock()
    async def download(info,http):
        nonlocal count
        with guard:count+=1
        time.sleep(.02)
        return [amd['vcek'],amd['chain'],amd['crl']()]
    monkeypatch.setattr(collateral,'fetch_collateral',download)
    raw=amd['report']()
    with ThreadPoolExecutor(max_workers=8) as workers:
        results=list(workers.map(lambda _:collateral.shared_collateral(raw,tmp_path),range(8)))
    assert count==1 and all(value==results[0] for value in results)
    cache=tmp_path/'amd-collateral.json'
    value=json.loads(cache.read_bytes())
    assert set(value)=={'key','at','collateral'} and set(value['collateral'])=={'vcek','chain','crl'}
    assert cache.stat().st_mode&0o077==0
    value['at']-=61;cache.write_text(json.dumps(value))
    collateral.shared_collateral(raw,tmp_path)
    assert count==2


def test_collateral_cache_refuses_an_external_symlink_before_network_or_read(amd,tmp_path,monkeypatch):
    target=tmp_path/'unrelated';target.write_text('preserve unrelated file')
    (tmp_path/'amd-collateral.json').symlink_to(target)
    with pytest.raises(ValueError,match='ordinary collateral cache'):
        collateral.shared_collateral(amd['report'](),tmp_path)
    assert target.read_text()=='preserve unrelated file'
