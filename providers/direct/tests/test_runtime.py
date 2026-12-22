import asyncio
from datetime import datetime, timezone
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import serialization
import pytest

from axiom_direct.runtime import tls_context


@pytest.mark.asyncio
async def test_cpu_bound_tls_leaf_and_wrong_pin(tmp_path):
    actual=tmp_path/'actual'; actual.mkdir()
    other=tmp_path/'other'; other.mkdir()
    context=tls_context('https://127.0.0.1:8443',actual)
    tls_context('https://127.0.0.1:8443',other)
    cert=x509.load_der_x509_certificate((actual/'tls-certificate.der').read_bytes())
    # rustls rejects a CA certificate used as a server leaf.
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert cert.not_valid_after_utc == datetime(9999,12,31,23,59,59,tzinfo=timezone.utc)
    assert (actual/'tls-private.pem').stat().st_mode & 0o077 == 0

    async def respond(reader,writer):
        try:
            await reader.readexactly(4)
            writer.write(b'pong'); await writer.drain()
        finally:
            writer.close(); await writer.wait_closed()

    server=await asyncio.start_server(respond,'127.0.0.1',0,ssl=context)
    port=server.sockets[0].getsockname()[1]
    try:
        trusted=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trusted.load_verify_locations(cafile=str(actual/'tls-certificate.pem'))
        reader,writer=await asyncio.open_connection('127.0.0.1',port,ssl=trusted,server_hostname='127.0.0.1')
        assert writer.get_extra_info('ssl_object').getpeercert(binary_form=True)==cert.public_bytes(serialization.Encoding.DER)
        writer.write(b'ping'); await writer.drain()
        assert await reader.readexactly(4)==b'pong'
        writer.close(); await writer.wait_closed()
        wrong=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        wrong.load_verify_locations(cafile=str(other/'tls-certificate.pem'))
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection('127.0.0.1',port,ssl=wrong,server_hostname='127.0.0.1')
    finally:
        server.close(); await server.wait_closed()


@pytest.mark.asyncio
async def test_quarantine_and_engine_health_trigger_complete_shutdown_not_lease_expiry():
    import httpx
    from axiom_direct.runtime import supervise
    class Child:
        def poll(self): return None
    paths=[]
    def respond(request):
        paths.append(request.url.path)
        return httpx.Response(503 if request.url.path=='/livez' else 200)
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        with pytest.raises(ValueError,match='liveness'):
            await supervise([Child()],http,interval=0,failures=3)
    assert paths.count('/livez')==3
    assert '/healthz' not in paths


@pytest.mark.asyncio
async def test_dead_process_requires_immediate_complete_shutdown():
    import httpx
    from axiom_direct.runtime import supervise
    class Child:
        def poll(self): return 1
    async with httpx.AsyncClient() as http:
        with pytest.raises(ValueError,match='process exited'):
            await supervise([Child()],http,interval=0)


@pytest.mark.asyncio
async def test_relay_forwards_binary_content_type_only_for_exchange():
    import httpx
    from aiohttp.test_utils import make_mocked_request
    from axiom_direct.runtime import relay

    seen = []

    def handler(request):
        seen.append((request.url.path, request.headers.get("content-type"), request.content))
        return httpx.Response(200, content=b"ok", headers={"content-type": "application/octet-stream"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        app = {"http": http, "control_slots": asyncio.Semaphore(4)}

        class Payload:
            async def iter_chunked(self, size):
                yield b"\x01\x02\x03"

        for path, headers, expected_ct in [
            ("/v1/exchange", {"Content-Type": "application/octet-stream"}, "application/octet-stream"),
            ("/v1/exchange", {"Content-Type": "application/json"}, "application/json"),
            ("/v1/exchange", {}, "application/json"),
            ("/v1/attestation", {"Content-Type": "application/octet-stream"}, "application/json"),
        ]:
            req = make_mocked_request("POST", path, headers=headers, app=app, payload=Payload())
            prepared = []
            async def noop_prepare(r): prepared.append(True)
            # Use aiohttp's StreamResponse prepare/write with a dummy writer
            with pytest.MonkeyPatch.context() as mp:
                from aiohttp import web
                written = bytearray()
                class DummyStream:
                    async def write(self, data): written.extend(data)
                    async def write_eof(self, data=b""): pass
                mp.setattr(web.StreamResponse, "prepare", lambda self, req: asyncio.sleep(0, result=DummyStream()))
                mp.setattr(web.StreamResponse, "write", lambda self, data: asyncio.sleep(0, result=None))
                mp.setattr(web.StreamResponse, "write_eof", lambda self, data=b"": asyncio.sleep(0, result=None))
                await relay(req)
            assert seen[-1][0] == path
            assert seen[-1][1] == expected_ct


@pytest.mark.parametrize('direct',[True,False])
def test_child_exit_during_term_or_kill_does_not_skip_reaping(monkeypatch,direct):
    import subprocess
    from pathlib import Path
    from unittest.mock import Mock
    if direct:
        from axiom_direct import runtime as supervisor
    else:
        monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3]/'deploy'))
        import supervise as supervisor
    children=[Mock(pid=i) for i in (1,2,3)]
    children[-1].poll.return_value=0
    children[0].wait.side_effect=[subprocess.TimeoutExpired('fake',10),0]
    monkeypatch.setattr(supervisor.os,'killpg',Mock(side_effect=[
        ProcessLookupError(),PermissionError('denied'),None,ProcessLookupError()]))
    with pytest.raises(ExceptionGroup) as errors:
        supervisor.stop_children(children)
    assert [str(error) for error in errors.value.exceptions]==['denied']
    assert supervisor.os.killpg.call_count==4
    assert [child.wait.call_count for child in children]==[2,1,1]


async def test_maximum_relay_bodies_stream_concurrently_with_control_capacity():
    import tracemalloc
    from types import SimpleNamespace
    from axiom_direct.runtime import bounded_requests, relay_body, BODY_LIMITS
    from aiohttp import web
    app={'exchange_slots':asyncio.Semaphore(16),'control_slots':asyncio.Semaphore(4)}
    blocked=asyncio.Event()
    release=asyncio.Event()
    class Payload:
        def __init__(self,length): self.length=length
        async def iter_chunked(self,size):
            if app['exchange_slots'].locked(): blocked.set()
            while self.length:
                await asyncio.sleep(0)  # A socket returns to the event loop between reads.
                size=min(size,self.length)
                self.length-=size
                yield bytes(size)
    def request(path,extra=0):
        return SimpleNamespace(path=path,app=app,content=Payload(BODY_LIMITS[path]+extra))
    async def consume(req):
        total=0
        async for chunk in relay_body(req,BODY_LIMITS[req.path]):
            if req.path=='/v1/exchange' and not total: await release.wait()
            total+=len(chunk)
        return total
    measure=not tracemalloc.is_tracing()
    if measure: tracemalloc.start()
    try:
        jobs=[asyncio.create_task(bounded_requests(request('/v1/exchange'),consume)) for _ in range(16)]
        await asyncio.wait_for(blocked.wait(),2)
        assert await bounded_requests(request('/v1/admission'),consume)==16*1024
        with pytest.raises(web.HTTPRequestEntityTooLarge):
            await bounded_requests(request('/v1/attestation',1),consume)
        release.set()
        assert await asyncio.gather(*jobs)==[288*1024**2]*16
        if measure:
            peak=tracemalloc.get_traced_memory()[1]
            print(f'peak fixture bytes: {peak}')
            assert peak < 8*1024**2
    finally:
        release.set()
        if measure: tracemalloc.stop()
