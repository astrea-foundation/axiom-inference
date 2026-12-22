"""Measured read-only guest supervisor and TLS ciphertext relay."""

import asyncio
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import secrets
import signal
import ssl
import subprocess
from urllib.parse import urlsplit

from aiohttp import web
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .cli import hardware_check, read
from .models import load
from .release import MANIFEST_DOMAIN, verify_release, capabilities
from .strict import canonical, decode_json, require, sha256, signed_payload


def tls_context(origin, state):
    key = ec.generate_private_key(ec.SECP384R1())
    host = urlsplit(origin).hostname
    try: san = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError: san = x509.DNSName(host)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
        # RFC 5280 section 4.1.2.5: no well-defined expiration date. This leaf
        # is trusted only after fresh CPU binding and changes on every boot.
        .not_valid_after(datetime(9999,12,31,23,59,59,tzinfo=timezone.utc))
        .add_extension(x509.SubjectAlternativeName([san]),critical=False)
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .sign(key,hashes.SHA384()))
    private = state/'tls-private.pem'
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    private.chmod(0o600)
    public = state/'tls-certificate.pem'
    public.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (state/'tls-certificate.der').write_bytes(certificate.public_bytes(serialization.Encoding.DER))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(public,private)
    return context


WORKER = 'http://127.0.0.1:8005'
EXCHANGE_LIMIT = 288 * 1024**2
BODY_LIMITS = {
    '/v1/exchange': EXCHANGE_LIMIT,
    '/v1/attestation': 1024,
    '/v1/admission': 16 * 1024,
    '/v1/maintenance': 16 * 1024,
    '/v1/control': 64 * 1024,
}
STATUS_PATHS = {'/healthz', '/livez', '/bootstrap/healthz'}

# A connection that sends no complete request is closed after this time. It also
# closes idle connections: clients drop theirs after 90 seconds, so they never
# send a request on one that is being closed here.
HEADER_SECONDS = 120
# The small bodies must arrive completely within this time.
CONTROL_BODY_SECONDS = 15
# An exchange upload may be slow, but it has to keep moving. The worker refuses
# a request whose proof is older than 120 seconds, so a later end is useless.
UPLOAD_IDLE_SECONDS = 30
UPLOAD_SECONDS = 150
# A client that takes no data for this long loses its connection.
WRITE_SECONDS = 60
# Reads on after an early refusal, so that the client still receives it.
LINGER_SECONDS = 10
CHUNK_BYTES = 64 * 1024
CONTROL_RESPONSE_LIMIT = 8 * 1024**2
EXCHANGE_RESPONSE_LIMIT = 128 * 1024**2


async def relay_body(request, limit):
    exchange = request.path == '/v1/exchange'
    idle, seconds = (UPLOAD_IDLE_SECONDS, UPLOAD_SECONDS) if exchange else (CONTROL_BODY_SECONDS,) * 2
    loop = asyncio.get_running_loop()
    until = loop.time() + seconds
    chunks = aiter(request.content.iter_chunked(CHUNK_BYTES))
    total = 0
    while True:
        try:
            async with asyncio.timeout_at(min(until, loop.time() + idle)):
                chunk = await anext(chunks, None)
        except TimeoutError:
            # Clients recognize an expired upload by the worker's own refusal.
            error = (web.HTTPForbidden(text='pool request rejected') if exchange and loop.time() >= until
                     else web.HTTPRequestTimeout())
            error.force_close()
            raise error from None
        if chunk is None:
            return
        total += len(chunk)
        if total > limit:
            raise web.HTTPRequestEntityTooLarge(max_size=limit, actual_size=total)
        yield chunk


async def deliver(request, step):
    """Finish one write, or drop a client that stopped reading."""
    try:
        async with asyncio.timeout(WRITE_SECONDS):
            await step
    except TimeoutError:
        if request.transport is not None:
            request.transport.abort()
        raise ConnectionResetError('client stopped reading') from None


def response_headers(upstream):
    headers = {'cache-control':'no-store'}
    for name in ('content-type','axiom-pool-response-nonce'):
        if name in upstream.headers: headers[name]=upstream.headers[name]
    return headers


async def relay(request):
    # The TLS certificate is itself CPU-bound. Public evidence is fetched
    # before trusting this certificate; inference uses the attested pin.
    if request.path not in STATUS_PATHS and request.path not in BODY_LIMITS or request.query_string:
        raise web.HTTPNotFound()
    if request.method not in ('GET','POST'):
        raise web.HTTPMethodNotAllowed(request.method,['GET','POST'])
    limit = BODY_LIMITS.get(request.path, 0)
    if request.content_length is not None and request.content_length > limit:
        raise web.HTTPRequestEntityTooLarge(max_size=limit, actual_size=request.content_length)
    if request.path != '/v1/exchange':
        return await relay_control(request, limit)
    body = relay_body(request, limit)
    raw_content_type = request.headers.get('content-type', '').split(';', 1)[0].strip().lower()
    content_type = (
        'application/octet-stream'
        if raw_content_type == 'application/octet-stream'
        else 'application/json'
    )
    async with request.app['http'].stream(request.method,WORKER+request.path,content=body,
            headers={'content-type':content_type}) as upstream:
        response = web.StreamResponse(status=upstream.status_code,headers=response_headers(upstream))
        await deliver(request, response.prepare(request))
        total=0
        async for chunk in upstream.aiter_bytes():
            total+=len(chunk)
            require(total<=EXCHANGE_RESPONSE_LIMIT,'ciphertext response limit')
            await deliver(request, response.write(chunk))
        await deliver(request, response.write_eof())
        return response


async def relay_control(request, limit):
    # Only the worker's own time counts against a slot. Neither a slow body nor
    # a slow reader may keep others from evidence, admission or status checks.
    body = b''.join([chunk async for chunk in relay_body(request, limit)])
    slots = request.app['status_slots' if request.path in STATUS_PATHS else 'control_slots']
    if slots.locked(): raise web.HTTPTooManyRequests()
    async with slots:
        async with request.app['http'].stream(request.method,WORKER+request.path,content=body,
                headers={'content-type':'application/json'}) as upstream:
            answer = bytearray()
            async for chunk in upstream.aiter_bytes():
                answer += chunk
                require(len(answer)<=CONTROL_RESPONSE_LIMIT,'control response limit')
    response = web.StreamResponse(status=upstream.status_code,headers=response_headers(upstream))
    await deliver(request, response.prepare(request))
    for start in range(0, len(answer), CHUNK_BYTES):
        await deliver(request, response.write(answer[start:start + CHUNK_BYTES]))
    await deliver(request, response.write_eof())
    return response


@web.middleware
async def bounded_requests(request,handler):
    # An exchange streams both ways, so it owns its slot from start to end.
    if request.path!='/v1/exchange': return await handler(request)
    slots=request.app['exchange_slots']
    if slots.locked(): raise web.HTTPTooManyRequests()
    async with slots:
        return await handler(request)


def relay_runner(http):
    app=web.Application(client_max_size=EXCHANGE_LIMIT,middlewares=[bounded_requests])
    app['http']=http
    app['exchange_slots']=asyncio.Semaphore(16)
    app['control_slots']=asyncio.Semaphore(4)
    app['status_slots']=asyncio.Semaphore(4)
    app.router.add_route('*','/{path:.*}',relay)
    return web.AppRunner(app,access_log=None,keepalive_timeout=HEADER_SECONDS,
        lingering_time=LINGER_SECONDS)


async def ready(children, endpoint, seconds):
    until=asyncio.get_running_loop().time()+seconds
    async with httpx.AsyncClient(trust_env=False,follow_redirects=False,timeout=3) as http:
        while asyncio.get_running_loop().time()<until:
            require(all(c.poll() is None for c in children),'private workload process failed')
            try:
                if (await http.get(endpoint)).status_code==200: return
            except httpx.HTTPError: pass
            await asyncio.sleep(1)
    raise TimeoutError('private workload readiness deadline')


ENGINE_HEALTH = {
    'llm': 'http://127.0.0.1:10101/health',
    'image': 'http://127.0.0.1:8080/axiom/v1/health',
    'video': 'http://127.0.0.1:8081/axiom/v1/health',
}
WORKER_LIVE = WORKER + '/livez'
GIB = 1024**3
MEDIA_RUNTIME_RESERVE_GIB = 12


def engine_profile(engines, caps):
    names = [name for name in ENGINE_HEALTH if name in engines]
    require(set(names) == {name for name, cap in [('llm','chat'),('image','image'),('video','video')]
                           if cap in caps}, 'engine profile differs from signed capabilities')
    fractions = engines.get('cuda_memory_fractions', {})
    if 'video' in names:
        require(set(fractions) == set(names) and all(type(f) is float and 0 < f < 1 for f in fractions.values())
                and sum(fractions.values()) < 1, 'invalid media CUDA memory partition')
    return names


def check_media_guest_ram(model_manifest, guest_bytes):
    # These are the signed public weights copied into the guest's private tmpfs.
    files = decode_json(model_manifest, 1024 * 1024)['files']
    weight_bytes = sum(item['bytes'] for item in files)
    required_gib = (weight_bytes + GIB - 1) // GIB + MEDIA_RUNTIME_RESERVE_GIB
    require(guest_bytes >= required_gib * GIB,
            f'media workload requires at least {required_gib} GiB usable guest RAM')


async def supervise(children, http, *, endpoints=None, interval=5, failures=3):
    """Never reuse a quarantined worker or restart one engine in isolation."""
    failed=0
    if endpoints is None:
        endpoints=(ENGINE_HEALTH['llm'], ENGINE_HEALTH['image'], WORKER_LIVE)
    while True:
        require(all(child.poll() is None for child in children),'private process exited')
        try:
            checks=await asyncio.gather(*(http.get(endpoint,timeout=5) for endpoint in endpoints))
            okay=all(response.status_code==200 for response in checks)
        except httpx.HTTPError:
            okay=False
        failed=0 if okay else failed+1
        require(failed<failures,'private workload failed liveness')
        await asyncio.sleep(interval)


def stop_children(children):
    errors = []

    def signal_group(child, action):
        try:
            os.killpg(child.pid, action)
        except ProcessLookupError:
            pass  # The process group has already exited.
        except OSError as error:
            errors.append(error)

    # Descendants may still share a group after its leader exits.
    for child in reversed(children):
        signal_group(child, signal.SIGTERM)
    for child in children:
        try:
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                signal_group(child, signal.SIGKILL)
                child.wait(timeout=10)
        except (OSError, subprocess.SubprocessError) as error:
            errors.append(error)
    if errors:
        raise ExceptionGroup('workload teardown failed', errors)


async def run():
    require(os.geteuid()==0,'measured boot supervisor requires root')
    # No mutable root or provider cloud-init path can activate this runtime.
    mounts=Path('/proc/self/mountinfo').read_text().splitlines()
    require(any(line.split()[4]=='/' and 'ro' in line.split()[5].split(',') and ' - squashfs ' in line
        for line in mounts),'measured read-only root required')
    require(len(Path('/proc/swaps').read_text().splitlines())==1,'private guest memory must not use swap')
    state=Path('/run/axiom-state'); state.mkdir(mode=0o700)
    cfg=read('/run/axiom-release/worker.json')
    manifest_document=read(cfg['workload_manifest_file'])
    public=cfg['verifier']['publisher_key']
    authority=read('/opt/axiom/authority.json')
    require(public==authority['publisher_key'] and cfg['issuer_key']==authority['issuer_key'],
        'immutable publisher/issuer authority mismatch')
    manifest,raw=signed_payload(manifest_document,public,MANIFEST_DOMAIN)
    policy_document=read(cfg['policy_file'])
    model_manifest = Path(cfg['model_manifest_file']).read_bytes()
    declaration={'deployment_digest':sha256(raw),'worker_id':cfg['worker_id'],'logical_origin':cfg['public_origin'],
        'model_manifest':sha256(model_manifest)}
    require(declaration['deployment_digest']==cfg['deployment_digest'],'runtime release differs')
    manifest,policy,accepted=verify_release(manifest_document,policy_document,public,declaration,
        int(datetime.now(timezone.utc).timestamp()),cfg['verifier']['minimum_policy_sequence'])
    require(capabilities(manifest)==read('/opt/axiom/capabilities.json'),
        'signed capabilities differ from the immutable worker')
    print('Axiom boot: protected root and signed release policy verified.',flush=True)
    engine_bytes=Path('/opt/axiom/engines.json').read_bytes()
    require(sha256(engine_bytes)==manifest['engine_config_sha256'],'engine configuration differs from signed release')
    engines=read('/opt/axiom/engines.json')
    names=engine_profile(engines,capabilities(manifest))
    if 'video' in names:
        check_media_guest_ram(model_manifest, os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE'))
    for attempt in range(180):
        driver=subprocess.run(['nvidia-smi','-L'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if driver.returncode==0: break
        await asyncio.sleep(1)
    else: raise RuntimeError('confidential GPU driver unavailable')
    await hardware_check({'amd':policy['amd'],'nvidia_anchors':policy['nvidia_anchors']},accepted)
    print('Axiom boot: approved launch and confidential GPU verified.',flush=True)
    subprocess.run(['nvidia-smi','conf-compute','-srs','1'],check=True,stdout=subprocess.DEVNULL)
    # Persistent storage supplies untrusted cache bytes only. Every selected
    # object is copied and hashed in private RAM, then /models is made read-only.
    # Keep host writes confined to startup, before any workload/key admission.
    host=Path('/run/axiom-host')
    cache=None
    try:
        subprocess.run(['mount','-o','remount,rw',str(host)],check=True,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cache=host/'var/cache/axiom-models'
    except subprocess.CalledProcessError:
        print('Axiom persistent model cache unavailable; using pinned sources.',flush=True)
    seed=Path('/run/axiom-public-models')
    lock_file=Path('/opt/axiom/models.lock.json')
    sources_file=host/'var/lib/axiom-release/models.sources.json'
    try:
        await load(
            lock_file if lock_file.is_file() else None,
            cfg['model_manifest_file'],
            cache=cache,
            seed=seed if seed.is_mount() else None,
            sources_path=sources_file if not lock_file.is_file() else None,
        )
    finally:
        if cache is not None:
            subprocess.run(['mount','-o','remount,ro',str(host)],check=True)
    print('Axiom boot: model inventory verified and made read-only.',flush=True)
    context=tls_context(cfg['public_origin'],state)
    env={**os.environ,**engines['environment']}
    tokens={name: {f'AXIOM_{name.upper()}_ENGINE_TOKEN': secrets.token_hex(32)}
            for name in names if name in ('image','video')}
    env.pop('VLLM_API_KEY',None); env.pop('VLLM_MARLIN_INPUT_DTYPE',None)
    children=[]
    runner=None
    def start(args, private_env):
        child=subprocess.Popen(args,env={**env, **private_env},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,close_fds=True,start_new_session=True)
        children.append(child)
    try:
        fractions=engines.get('cuda_memory_fractions', {})
        parallel_engines=len(names)>1 and set(fractions)==set(names)
        if parallel_engines:
            for name in names:
                private_env=tokens.get(name, {}).copy()
                private_env['AXIOM_CUDA_MEMORY_FRACTION']=str(fractions[name])
                if name in ('image','video'):
                    private_env['AXIOM_MODELS_PREVERIFIED']='1'
                start(engines[name],private_env)
            async def await_engine(engine_name):
                await ready(children,ENGINE_HEALTH[engine_name],1800)
                print(f'Axiom boot: private {engine_name} engine ready.',flush=True)
            async with asyncio.TaskGroup() as group:
                for name in names:
                    group.create_task(await_engine(name))
        else:
            for name in names:
                private_env=tokens.get(name, {}).copy()
                if name in fractions:
                    private_env['AXIOM_CUDA_MEMORY_FRACTION']=str(fractions[name])
                if name in ('image','video'):
                    private_env['AXIOM_MODELS_PREVERIFIED']='1'
                start(engines[name],private_env)
                await ready(children,ENGINE_HEALTH[name],1800)
                print(f'Axiom boot: private {name} engine ready.',flush=True)
        start(['/usr/local/bin/axiom-worker','/run/axiom-release/worker.json','--direct'],
              {key:value for token in tokens.values() for key,value in token.items()})
        await ready(children,WORKER+'/bootstrap/healthz',180)
        http=httpx.AsyncClient(trust_env=False,follow_redirects=False,timeout=610)
        runner=relay_runner(http)
        await runner.setup()
        await web.TCPSite(runner,'0.0.0.0',urlsplit(cfg['public_origin']).port or 443,ssl_context=context).start()
        print('Axiom boot: public evidence endpoint ready; operator admission required.',flush=True)
        await supervise(children,http,endpoints=[*(ENGINE_HEALTH[n] for n in names),WORKER_LIVE])
    finally:
        try:
            if runner: await runner.cleanup()
        finally:
            stop_children(children)


def main():
    try: asyncio.run(run())
    except BaseException as error:
        print('direct workload unavailable: '+type(error).__name__,flush=True)
        # No interactive rescue shell and no frontend-only key reuse.
        subprocess.run(['systemctl','poweroff','--no-block'],check=False)
        raise SystemExit(1)


if __name__=='__main__': main()
