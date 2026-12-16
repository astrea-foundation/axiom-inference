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
        app = {"http": http}

        async def _read_payload(payload: bytes):
            async def _read():
                return payload
            return _read

        for path, headers, expected_ct in [
            ("/v1/exchange", {"Content-Type": "application/octet-stream"}, "application/octet-stream"),
            ("/v1/exchange", {"Content-Type": "application/json"}, "application/json"),
            ("/v1/exchange", {}, "application/json"),
            ("/v1/attestation", {"Content-Type": "application/octet-stream"}, "application/json"),
        ]:
            req = make_mocked_request("POST", path, headers=headers, app=app)
            req.read = await _read_payload(b"\x01\x02\x03")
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
