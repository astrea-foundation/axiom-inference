import copy
import json
from pathlib import Path

import pytest
from axiom_direct.models import inventory
from axiom_direct.wire import decode_json


def locked():
    return json.loads((Path(__file__).resolve().parents[3]/'deploy/direct/models.lock.json').read_text())


def test_actual_complete_inventory_is_deterministic_and_covers_all_model_components():
    raw=inventory(locked())
    value=decode_json(raw)
    assert len(value['files'])==23
    assert sum(item['bytes'] for item in value['files'])==48_252_847_850
    assert any(item['path']=='image/loras/uncensored.safetensors' for item in value['files'])
    assert inventory(locked())==raw


@pytest.mark.parametrize('change',[{'path':'../escape'},{'path':'/tmp/model'},{'path':'llm/../escape'},
    {'path':'llm//model'},{'revision':'main'},{'sha256':'not-a-hash'},{'bytes':True}])
def test_model_paths_mutable_revisions_and_invalid_limits_rejected(change):
    value=locked(); value['files'][0].update(change)
    with pytest.raises(ValueError): inventory(value)


def test_duplicate_artifacts_and_arbitrary_bundled_sources_rejected():
    value=locked(); value['files'].append(value['files'][0])
    with pytest.raises(ValueError): inventory(value)
    value=locked(); value['files'][-1]={'path':'image/loras/uncensored.safetensors', 'bytes':1, 'sha256':'a'*64, 'bundled_source':'../../credentials'}
    with pytest.raises(ValueError): inventory(value)


def tiny_model():
    from axiom_direct.strict import sha256
    return {'path':'llm/model.bin','bytes':7,'sha256':sha256(b'model!!'),
        'repository':'org/model','revision':'a'*40,'filename':'model.bin'}


@pytest.mark.asyncio
@pytest.mark.parametrize('seed_state',['valid','corrupt','missing'])
async def test_read_only_seed_authenticates_private_bytes_and_never_receives_writes(tmp_path,seed_state):
    import httpx
    from axiom_direct.models import materialize

    item=tiny_model()
    seed,cache=tmp_path/'seed',tmp_path/'boot-cache'
    object_path=seed/item['sha256']
    if seed_state!='missing':
        seed.mkdir()
        object_path.write_bytes(b'model!!' if seed_state=='valid' else b'corrupt')
    calls=[]
    def respond(request):
        calls.append(request.url.host)
        return httpx.Response(200,content=b'model!!')
    output=tmp_path/'private/model'
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        result=await materialize(item,output,http,seed=seed,cache=cache)
    assert output.read_bytes()==b'model!!' and output.stat().st_mode & 0o222==0
    if seed_state=='valid':
        assert result=='cache' and not calls and not cache.exists()
    else:
        assert result=='source' and calls==['huggingface.co']
        assert (cache/item['sha256']).read_bytes()==b'model!!'
    if seed_state=='missing':
        assert not seed.exists()
    else:
        assert list(seed.iterdir())==[object_path]
        assert object_path.read_bytes()==(b'model!!' if seed_state=='valid' else b'corrupt')

    if seed_state=='corrupt':
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
            retry=await materialize(item,tmp_path/'private/retry',http,seed=seed,cache=cache)
        assert retry=='cache' and calls==['huggingface.co']
        assert object_path.read_bytes()==b'corrupt'


@pytest.mark.parametrize('server', ['range', 'whole', 'wrong_offset', 'wrong_bytes', 'short', 'first_retry', 'first_bad'])
@pytest.mark.asyncio
async def test_large_model_download_authenticates_every_range_and_final_file(tmp_path, monkeypatch, server):
    import hashlib
    import httpx
    from axiom_direct import model_download, models

    data = bytes(range(31))
    item = {**tiny_model(), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
    monkeypatch.setattr(model_download, 'PARALLEL_THRESHOLD', 5)
    monkeypatch.setattr(model_download, 'RANGE_BYTES', 5)
    async def skip_retry_delay(_):
        return None
    monkeypatch.setattr(models.asyncio, 'sleep', skip_retry_delay)
    ranges = []

    def respond(request):
        assert request.headers['Accept-Encoding'] == 'identity'
        if server == 'whole':
            return httpx.Response(200, content=data)
        start, end = map(int, request.headers['Range'].removeprefix('bytes=').split('-'))
        ranges.append((start, end))
        if start == 0 and (server == 'first_bad' or (server == 'first_retry' and len(ranges) == 1)):
            return httpx.Response(503)
        body = data[start:end + 1]
        returned_end = end
        if start == 10:
            if server == 'wrong_offset':
                returned_end -= 1
            elif server == 'wrong_bytes':
                body = b'?' * len(body)
            elif server == 'short':
                body = body[:-1]
        return httpx.Response(206, content=body, headers={'Content-Range': f'bytes {start}-{returned_end}/{len(data)}'})

    dest = tmp_path/'private'/'model'
    cache = tmp_path/'cache'
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        if server in ('whole', 'range', 'first_retry'):
            await models.materialize(item, dest, http, cache=cache)
            assert dest.read_bytes() == data and (cache/item['sha256']).read_bytes() == data
            if server == 'first_retry':
                assert ranges.count((0,4)) == 2
            if server == 'range':
                assert sorted(ranges) == [(s, min(s + 4, len(data) - 1)) for s in range(0, len(data), 5)]
        else:
            with pytest.raises(ValueError):
                await models.materialize(item, dest, http, cache=cache)
            assert not dest.exists() and not list(dest.parent.iterdir()) and not (cache/item['sha256']).exists()


@pytest.mark.parametrize('valid', [True, False])
async def test_source_ignoring_ranges_is_not_bound_by_the_range_deadline_or_retried_in_place(tmp_path, monkeypatch, valid):
    import asyncio
    import hashlib
    import httpx
    from axiom_direct import model_download

    data = bytes(range(12))
    item = {**tiny_model(), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
    monkeypatch.setattr(model_download, 'PARALLEL_THRESHOLD', 5)
    monkeypatch.setattr(model_download, 'RANGE_BYTES', 5)
    monkeypatch.setattr(model_download, 'RANGE_SECONDS', 0.05)
    requests = []

    async def body():
        yield data[:6]
        await asyncio.sleep(0.2)
        yield data[6:] if valid else b'?' * 6

    def respond(request):
        requests.append(request)
        return httpx.Response(200, content=body())

    path = tmp_path/'model'
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        if valid:
            await model_download.download(http, 'https://models.example.com/model', path, item)
            assert path.read_bytes() == data
        else:
            with pytest.raises(ValueError, match='hash/size'):
                await model_download.download(http, 'https://models.example.com/model', path, item)
    assert len(requests) == 1


@pytest.mark.asyncio
async def test_verified_cache_hit_requires_no_remote_download_and_private_copy_is_read_only(tmp_path):
    import httpx
    from axiom_direct.models import materialize
    item=tiny_model(); cache=tmp_path/'cache'; cache.mkdir()
    (cache/item['sha256']).write_bytes(b'model!!')
    def reject(request): raise AssertionError('cache hit contacted remote')
    async with httpx.AsyncClient(transport=httpx.MockTransport(reject)) as http:
        output=tmp_path/'private/model'
        assert await materialize(item,output,http,cache=cache)=='cache'
    assert output.read_bytes()==b'model!!'
    assert output.stat().st_mode & 0o222 == 0
    (cache/item['sha256']).write_bytes(b'corrupt')
    assert output.read_bytes()==b'model!!'


@pytest.mark.asyncio
@pytest.mark.parametrize('bad_cache',['corrupt','symlink'])
async def test_bad_cache_is_replaced_only_after_verified_mirror_download(tmp_path,bad_cache):
    import httpx
    from axiom_direct.models import materialize
    item=tiny_model(); item['mirrors']=['https://mirror.example/pinned/model']
    cache=tmp_path/'cache'; cache.mkdir(); obj=cache/item['sha256']
    outside=tmp_path/'outside'; outside.write_bytes(b'model!!')
    if bad_cache=='symlink': obj.symlink_to(outside)
    else: obj.write_bytes(b'corrupt')
    calls=[]
    def respond(request):
        calls.append(request.url.host)
        return httpx.Response(503) if request.url.host=='huggingface.co' else httpx.Response(200,content=b'model!!')
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        output=tmp_path/'private/model'
        assert await materialize(item,output,http,cache=cache)=='source'
    assert calls==['huggingface.co','mirror.example']
    assert output.read_bytes()==obj.read_bytes()==b'model!!'
    assert not obj.is_symlink()
    assert outside.read_bytes()==b'model!!'
    assert list(cache.iterdir())==[obj]


@pytest.mark.asyncio
async def test_retry_is_bounded_and_partial_or_wrong_bytes_never_become_cache_objects(tmp_path,monkeypatch):
    import httpx
    from axiom_direct import models
    item=tiny_model(); calls=[]
    async def no_delay(_): pass
    monkeypatch.setattr(models.asyncio,'sleep',no_delay)
    def respond(request):
        calls.append(request.url)
        return httpx.Response(200,content=b'bad')
    cache=tmp_path/'cache'
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        with pytest.raises(ValueError,match='all pinned'):
            await models.materialize(item,tmp_path/'private/model',http,cache=cache)
    assert len(calls)==2
    assert not (tmp_path/'private/model').exists()
    assert list(cache.iterdir())==[]
    assert list((tmp_path/'private').iterdir())==[]


def test_mirrors_do_not_change_model_identity_but_are_bounded_https_sources():
    value=locked(); original=inventory(value)
    value['files'][0]['mirrors']=['https://mirror.example/pinned']
    assert inventory(value)==original
    for bad in [['http://mirror.example/file'],['https://user:secret@mirror.example/file'],['https://mirror.example/file']*4]:
        value['files'][0]['mirrors']=bad
        with pytest.raises(ValueError): inventory(value)


@pytest.mark.asyncio
async def test_cache_parent_symlink_cannot_redirect_reads_or_writes(tmp_path):
    import httpx
    from axiom_direct.models import materialize
    item=tiny_model(); outside=tmp_path/'outside'; outside.mkdir()
    link=tmp_path/'cache'; link.symlink_to(outside,target_is_directory=True)
    (outside/item['sha256']).write_bytes(b'corrupt')
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200,content=b'model!!'))) as http:
        output=tmp_path/'private/model'
        await materialize(item,output,http,cache=link)
    assert output.read_bytes()==b'model!!'
    assert (outside/item['sha256']).read_bytes()==b'corrupt'
    assert len(list(outside.iterdir()))==1


def test_interrupted_cache_rename_leaves_previous_object_and_no_partial_commit(tmp_path,monkeypatch):
    from axiom_direct import models
    item=tiny_model(); cache=tmp_path/'cache'; cache.mkdir()
    old=cache/item['sha256']; old.write_bytes(b'old-cache')
    source=tmp_path/'verified'; source.write_bytes(b'model!!')
    def interrupted(*args,**kwargs): raise OSError('interrupted before atomic rename')
    monkeypatch.setattr(models.os,'rename',interrupted)
    with pytest.raises(OSError): models.store_cache(source,cache,item)
    assert old.read_bytes()==b'old-cache'
    assert list(cache.iterdir())==[old]


@pytest.mark.asyncio
async def test_load_makes_only_verified_private_copies_read_only_and_preserves_identity(tmp_path,monkeypatch):
    import httpx
    from axiom_direct import models
    item=tiny_model(); lock={'schema_version':1,'files':[item]}
    lockfile=tmp_path/'lock'; lockfile.write_text(json.dumps(lock))
    manifest=tmp_path/'manifest'; manifest.write_bytes(inventory(lock))
    root=tmp_path/'private'; root.mkdir()
    cache=tmp_path/'cache'; cache.mkdir(); (cache/item['sha256']).write_bytes(b'model!!')
    mounts=[]
    monkeypatch.setattr(models.subprocess,'run',lambda args,**kwargs: mounts.append(args))
    def reject(request): raise AssertionError('cached boot must not use the network')
    client=httpx.AsyncClient(transport=httpx.MockTransport(reject))
    monkeypatch.setattr(models.httpx,'AsyncClient',lambda **kwargs:client)
    result=await models.load(lockfile,manifest,root=root,cache=cache)
    assert result['cache_hits']==1
    assert result['model_manifest']==models.sha256(inventory(lock))
    assert (root/item['path']).read_bytes()==b'model!!'
    assert mounts==[['mount','-o','remount,ro,nosuid,nodev,noexec',str(root)]]


@pytest.mark.asyncio
async def test_range_download_caches_redirect_url_refreshes_expired_cdn_and_honors_retry_after(tmp_path, monkeypatch):
    import hashlib
    import httpx
    from axiom_direct import model_download, models

    data = bytes(range(40))
    item = {**tiny_model(), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
    monkeypatch.setattr(model_download, 'PARALLEL_THRESHOLD', 5)
    monkeypatch.setattr(model_download, 'RANGE_BYTES', 5)
    monkeypatch.setattr(model_download, 'RANGE_WORKERS', 1)

    sleeps = []
    async def record_sleep(seconds):
        sleeps.append(seconds)
    monkeypatch.setattr(model_download.asyncio, 'sleep', record_sleep)

    hub_hits = []
    cdn_hits = []
    expired_once = {'done': False}
    throttled_once = {'done': False}

    def respond(request):
        host = request.url.host
        if host == 'huggingface.co':
            hub_hits.append(str(request.url))
            token = 'fresh' if expired_once['done'] else 'initial'
            return httpx.Response(302, headers={'Location': f'https://cdn.example/blob?token={token}'})
        assert host == 'cdn.example'
        cdn_hits.append(str(request.url))
        start, end = map(int, request.headers['Range'].removeprefix('bytes=').split('-'))
        if start == 10 and not expired_once['done']:
            expired_once['done'] = True
            return httpx.Response(403)
        if start == 20 and not throttled_once['done']:
            throttled_once['done'] = True
            return httpx.Response(429, headers={'Retry-After': '7'})
        body = data[start:end + 1]
        return httpx.Response(206, content=body, headers={'Content-Range': f'bytes {start}-{end}/{len(data)}'})

    dest = tmp_path / 'private' / 'model'
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond), follow_redirects=True) as http:
        await models.materialize(item, dest, http)

    assert dest.read_bytes() == data
    # Hub hit only twice: initial 302 + one refresh after CDN 403 (not once per chunk).
    assert len(hub_hits) == 2
    assert any('token=initial' in u for u in cdn_hits)
    assert any('token=fresh' in u for u in cdn_hits)
    assert 7.0 in sleeps


def test_manifest_inventory_rejects_external_urls_and_download_url_blocks_ssrf():
    from axiom_direct.models import download_url, manifest_inventory, validate_sources
    from axiom_direct.strict import sha256

    digest = sha256(b'weights')
    valid_manifest = {
        'schema_version': 1,
        'files': [{'path': 'video/diffusion_models/video_dit.safetensors', 'bytes': 7, 'sha256': digest}],
    }
    assert decode_json(manifest_inventory(valid_manifest)) == valid_manifest
    with pytest.raises(ValueError, match='source-free'):
        manifest_inventory({
            'schema_version': 1,
            'files': [{
                'path': 'video/diffusion_models/video_dit.safetensors',
                'bytes': 7,
                'sha256': digest,
                'repository': 'org/repo',
                'revision': 'a' * 40,
                'filename': 'model.safetensors',
            }],
        })

    for bad_url in [
        'https://127.0.0.1/model',
        'https://169.254.169.254/latest/meta-data/',
        'https://10.0.0.5/internal',
        'https://[::1]/secret',
        'https://localhost/secret',
        'https://metadata.google.internal/computeMetadata',
        'https://nas.local/model',
    ]:
        with pytest.raises(ValueError, match='public HTTPS model host'):
            download_url(bad_url)
        with pytest.raises(ValueError, match='public HTTPS model host'):
            validate_sources({'schema_version': 1, 'sources': {digest: {'artifact_urls': [bad_url]}}})


@pytest.mark.asyncio
async def test_decoupled_manifest_loads_from_seed_or_external_sources_and_blocks_symlinks_and_ssrf_redirects(tmp_path, monkeypatch):
    import httpx
    from axiom_direct import models
    from axiom_direct.strict import sha256

    real_async_client = httpx.AsyncClient

    payload = b'decoupled-weights'
    digest = sha256(payload)
    manifest_doc = {
        'schema_version': 1,
        'files': [{'path': 'video/diffusion_models/video_dit.safetensors', 'bytes': len(payload), 'sha256': digest}],
    }
    manifest_file = tmp_path / 'models.json'
    manifest_file.write_bytes(models.manifest_inventory(manifest_doc))

    mounts = []
    monkeypatch.setattr(models.subprocess, 'run', lambda args, **kwargs: mounts.append(args))

    # 1. Offline boot from read-only seed volume needs zero sources file and zero network.
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / digest).write_bytes(payload)
    root_offline = tmp_path / 'models_offline'
    root_offline.mkdir()
    def reject_net(request):
        raise AssertionError('seed hit must not touch network')
    client_offline = httpx.AsyncClient(transport=httpx.MockTransport(reject_net))
    monkeypatch.setattr(models.httpx, 'AsyncClient', lambda **kwargs: client_offline)
    res = await models.load(None, manifest_file, root=root_offline, seed=seed, sources_path=tmp_path / 'missing.json')
    assert res['cache_hits'] == 1
    assert (root_offline / 'video/diffusion_models/video_dit.safetensors').read_bytes() == payload

    # 2. Cold boot resolves URLs from external models.sources.json and verifies SHA-256 against sealed manifest.
    sources_file = tmp_path / 'models.sources.json'
    sources_file.write_text(json.dumps({
        'schema_version': 1,
        'sources': {digest: {'artifact_urls': ['https://models.example/objects/' + digest]}},
    }))
    root_cold = tmp_path / 'models_cold'
    root_cold.mkdir()
    seen_hosts = []
    def serve_valid(request):
        seen_hosts.append(request.url.host)
        return httpx.Response(200, content=payload)
    monkeypatch.setattr(
        models.httpx,
        'AsyncClient',
        lambda **kwargs: real_async_client(transport=httpx.MockTransport(serve_valid), **{k: v for k, v in kwargs.items() if k != 'limits'}),
    )
    res_cold = await models.load(None, manifest_file, root=root_cold, sources_path=sources_file)
    assert res_cold['cache_hits'] == 0 and seen_hosts == ['models.example']
    assert (root_cold / 'video/diffusion_models/video_dit.safetensors').read_bytes() == payload

    # 3. Host symlink disguised as models.sources.json is rejected (O_NOFOLLOW).
    symlink_sources = tmp_path / 'symlink.sources.json'
    symlink_sources.symlink_to(sources_file)
    root_sym = tmp_path / 'models_sym'
    root_sym.mkdir()
    with pytest.raises(OSError):
        await models.load(None, manifest_file, root=root_sym, sources_path=symlink_sources)

    # 4. External source returning 302 redirect to cloud metadata IP is blocked by outbound request hook.
    root_ssrf = tmp_path / 'models_ssrf'
    root_ssrf.mkdir()
    async def no_sleep(_): pass
    monkeypatch.setattr(models.asyncio, 'sleep', no_sleep)
    def ssrf_redirect(request):
        if request.url.host == 'models.example':
            return httpx.Response(302, headers={'Location': 'https://169.254.169.254/latest/meta-data/'})
        raise AssertionError('SSRF redirect target must never be contacted')
    monkeypatch.setattr(
        models.httpx,
        'AsyncClient',
        lambda **kwargs: real_async_client(transport=httpx.MockTransport(ssrf_redirect), **{k: v for k, v in kwargs.items() if k != 'limits'}),
    )
    with pytest.raises(ExceptionGroup) as exc_info:
        await models.load(None, manifest_file, root=root_ssrf, sources_path=sources_file)
    assert len(exc_info.value.exceptions) == 1
    err = exc_info.value.exceptions[0]
    assert isinstance(err, ValueError) and 'all pinned model sources failed' in str(err)
    assert isinstance(err.__cause__, ValueError) and 'public HTTPS model host' in str(err.__cause__)

