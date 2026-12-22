"""The relay over real local sockets, with connections that stop moving."""
import asyncio
from contextlib import asynccontextmanager
import hashlib
import socket
import ssl

from aiohttp import web
import httpx
import pytest

from axiom_direct import runtime

# Larger than the buffers that the system keeps for one connection.
EVIDENCE = b'{"evidence":"' + b"e" * (7 * 1024**2) + b'"}'


@asynccontextmanager
async def relayed(monkeypatch, tmp_path):
    """Serve the relay with TLS in front of a small synthetic worker."""
    held = {}

    async def worker(request):
        digest = hashlib.sha256()
        async for chunk in request.content.iter_chunked(64 * 1024):
            digest.update(chunk)
        if request.path in held:
            await held[request.path].wait()
        if request.path == "/v1/attestation":
            return web.Response(body=EVIDENCE, content_type="application/json")
        return web.json_response({"path": request.path, "body": digest.hexdigest()})

    app = web.Application(client_max_size=runtime.EXCHANGE_LIMIT)
    app.router.add_route("*", "/{path:.*}", worker)
    upstream = web.AppRunner(app, access_log=None, shutdown_timeout=0)
    await upstream.setup()
    await web.TCPSite(upstream, "127.0.0.1", 0).start()
    monkeypatch.setattr(runtime, "WORKER", "http://127.0.0.1:%d" % upstream.addresses[0][1])
    monkeypatch.setattr(runtime, "LINGER_SECONDS", 0.5)
    async with httpx.AsyncClient(trust_env=False, timeout=610) as http:
        runner = runtime.relay_runner(http)
        await runner.setup()
        context = runtime.tls_context("https://127.0.0.1:8443", tmp_path)
        await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context).start()
        peer = Peer(runner, tmp_path / "tls-certificate.pem", held)
        try:
            yield peer
        finally:
            for writer in peer.opened:
                writer.transport.abort()
            await asyncio.wait_for(runner.cleanup(), 30)
            await upstream.cleanup()


class Peer:
    def __init__(self, runner, certificate, held):
        self.app, self.port, self.held = runner.app, runner.addresses[0][1], held
        self.tls = ssl.create_default_context(cafile=str(certificate))
        self.opened = []

    def hold(self, path):
        """Make the worker wait before it answers this path."""
        return self.held.setdefault(path, asyncio.Event())

    async def open(self, window=None):
        sock = socket.socket()
        sock.setblocking(False)
        if window:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, window)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", self.port))
        reader, writer = await asyncio.open_connection(
            sock=sock, ssl=self.tls, server_hostname="127.0.0.1", limit=window or 2**16)
        self.opened.append(writer)
        return reader, writer

    async def begin(self, path, length, body=b"", window=None):
        """Send complete headers and only the first part of the body."""
        reader, writer = await self.open(window)
        writer.write(b"POST %s HTTP/1.1\r\nHost: worker\r\nContent-Length: %d\r\n\r\n"
                     % (path.encode(), length) + body)
        await writer.drain()
        return reader, writer

    async def request(self, method, path, body=None):
        async with httpx.AsyncClient(verify=self.tls, trust_env=False, timeout=5) as http:
            return await http.request(method, "https://127.0.0.1:%d%s" % (self.port, path), content=body)

    async def check(self):
        """The answers to attestation and to every status check."""
        answers = await asyncio.wait_for(asyncio.gather(
            self.request("POST", "/v1/attestation", b'{"challenge":"synthetic"}'),
            *(self.request("GET", path) for path in ("/healthz", "/livez", "/bootstrap/healthz"))), 5)
        return [answer.status_code for answer in answers]


async def status(reader):
    return int((await reader.readline()).split()[1])


async def closed(reader):
    try:
        while await reader.read(64 * 1024):
            pass
    except ConnectionError:
        pass


@pytest.mark.asyncio
async def test_stalled_bodies_never_hold_the_control_routes(monkeypatch, tmp_path):
    async with relayed(monkeypatch, tmp_path) as peer:
        for path in ("/v1/attestation", "/v1/admission", "/v1/control", "/v1/maintenance"):
            for _ in range(4):
                await peer.begin(path, 100, b"{")
        await asyncio.sleep(0.2)
        assert await peer.check() == [200] * 4


@pytest.mark.asyncio
async def test_readers_that_stop_never_hold_the_control_routes(monkeypatch, tmp_path):
    async with relayed(monkeypatch, tmp_path) as peer:
        body = b'{"challenge":"synthetic"}'
        for _ in range(8):
            # Complete requests whose large answers are never read.
            await peer.begin("/v1/attestation", len(body), body, window=4096)
            await asyncio.sleep(0.1)
        await asyncio.sleep(0.5)
        assert await peer.check() == [200] * 4


@pytest.mark.asyncio
async def test_busy_attestation_leaves_status_checks_reachable(monkeypatch, tmp_path):
    async with relayed(monkeypatch, tmp_path) as peer:
        release = peer.hold("/v1/attestation")
        busy = [asyncio.create_task(peer.request("POST", "/v1/attestation", b"{}")) for _ in range(4)]
        await asyncio.sleep(0.2)
        assert (await peer.request("POST", "/v1/attestation", b"{}")).status_code == 429
        for path in ("/healthz", "/livez", "/bootstrap/healthz"):
            assert (await peer.request("GET", path)).status_code == 200
        release.set()
        assert [answer.status_code for answer in await asyncio.gather(*busy)] == [200] * 4


@pytest.mark.asyncio
async def test_connections_that_stop_moving_are_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime, "HEADER_SECONDS", 0.4)
    monkeypatch.setattr(runtime, "CONTROL_BODY_SECONDS", 0.4)
    monkeypatch.setattr(runtime, "UPLOAD_IDLE_SECONDS", 0.4)
    monkeypatch.setattr(runtime, "WRITE_SECONDS", 0.4)
    async with relayed(monkeypatch, tmp_path) as peer:
        silent, _ = await peer.open()
        headers, writer = await peer.open()
        writer.write(b"POST /v1/attestation HTTP/1.1\r\nHost: wor")
        for reader in (silent, headers):
            await asyncio.wait_for(closed(reader), 3)

        for path in ("/v1/attestation", "/v1/exchange"):
            reader, writer = await peer.begin(path, 100, b"{")
            assert await asyncio.wait_for(status(reader), 3) == 408

        # Without a deadline this answer would wait for its reader forever.
        reader, writer = await peer.begin("/v1/attestation", 2, b"{}", window=4096)
        await asyncio.sleep(1)
        received = 0
        try:
            while part := await asyncio.wait_for(reader.read(64 * 1024), 3):
                received += len(part)
        except ConnectionError:
            pass
        assert received < len(EVIDENCE)


@pytest.mark.asyncio
async def test_stalled_uploads_release_their_exchange_slots(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime, "UPLOAD_IDLE_SECONDS", 0.5)
    async with relayed(monkeypatch, tmp_path) as peer:
        stalled = [await peer.begin("/v1/exchange", 1000, b"x") for _ in range(16)]
        await asyncio.sleep(0.1)
        assert (await peer.request("POST", "/v1/exchange", b"{}")).status_code == 429
        assert await peer.check() == [200] * 4
        for reader, _ in stalled:
            assert await asyncio.wait_for(status(reader), 3) == 408
        assert (await peer.request("POST", "/v1/exchange", b"{}")).status_code == 200


@pytest.mark.asyncio
async def test_a_large_upload_on_a_slow_link_completes(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime, "UPLOAD_IDLE_SECONDS", 0.5)
    monkeypatch.setattr(runtime, "CONTROL_BODY_SECONDS", 0.5)
    async with relayed(monkeypatch, tmp_path) as peer:
        part, parts = b"i" * (2 * 1024**2), 12
        reader, writer = await peer.begin("/v1/exchange", len(part) * parts)
        for _ in range(parts):  # Three times as long as the longest allowed pause.
            await asyncio.sleep(0.15)
            writer.write(part)
            await writer.drain()
        assert await asyncio.wait_for(status(reader), 5) == 200
        head = await reader.readuntil(b"\r\n\r\n")
        assert hashlib.sha256(part * parts).hexdigest().encode() in head + await reader.read(4096)


@pytest.mark.asyncio
async def test_an_upload_that_outlives_its_proof_is_refused_like_the_worker_does(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime, "UPLOAD_SECONDS", 0.6)
    async with relayed(monkeypatch, tmp_path) as peer:
        reader, writer = await peer.begin("/v1/exchange", 1000)
        for _ in range(8):
            await asyncio.sleep(0.1)
            writer.write(b"x")
        assert await asyncio.wait_for(status(reader), 3) == 403
        assert b"pool request rejected" in await asyncio.wait_for(reader.read(4096), 3)


@pytest.mark.asyncio
async def test_size_limits_are_unchanged(monkeypatch, tmp_path):
    async with relayed(monkeypatch, tmp_path) as peer:
        for path, limit in {"/v1/attestation": 1024, "/v1/admission": 16 * 1024,
                            "/v1/maintenance": 16 * 1024, "/v1/control": 64 * 1024}.items():
            assert (await peer.request("POST", path, b"x" * limit)).status_code == 200
            assert (await peer.request("POST", path, b"x" * (limit + 1))).status_code == 413

            async def chunked():
                yield b"x" * limit
                yield b"x"
            assert (await peer.request("POST", path, chunked())).status_code == 413
        assert (await peer.request("POST", "/healthz", b"x")).status_code == 413
        reader, _ = await peer.begin("/v1/exchange", 288 * 1024**2 + 1)
        assert await asyncio.wait_for(status(reader), 3) == 413
