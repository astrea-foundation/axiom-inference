"""Download immutable public weights into one private file and authenticate its exact bytes."""
import asyncio
import hashlib
import ipaddress
from urllib.parse import urlsplit

import httpx

from .strict import require


RANGE_BYTES = 64 * 1024**2
PARALLEL_THRESHOLD = 128 * 1024**2
RANGE_WORKERS = 12
RANGE_RETRIES = 6
RANGE_SECONDS = 300


def validate_public_https_url(url):
    require(isinstance(url, str) and len(url) <= 4096, 'bounded model URL required')
    parsed = urlsplit(url)
    host = (parsed.hostname or '').rstrip('.').lower()
    require(
        parsed.scheme == 'https'
        and host
        and not parsed.username
        and not parsed.password
        and not parsed.fragment,
        'HTTPS model URL required',
    )
    require(
        host != 'localhost'
        and not host.endswith(('.localhost', '.local', '.internal', '.invalid', '.home.arpa')),
        'public HTTPS model host required',
    )
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        require(address.is_global, 'public HTTPS model host required')
    return url


def _safe_redirect_url(url):
    try:
        return validate_public_https_url(str(url))
    except ValueError:
        return None


def _retry_delay(attempt, retry_after=None):
    if retry_after is not None:
        try:
            seconds = float(retry_after.strip())
            if seconds > 0:
                return min(60.0, max(1.0, seconds))
        except ValueError:
            pass
    return min(30.0, float(1 << attempt))


class _RangeHttpError(ValueError):
    def __init__(self, status_code, retry_after=None):
        super().__init__(f'model range download returned HTTP {status_code}')
        self.status_code = status_code
        self.retry_after = retry_after


async def _copy_range(response, output, start, end, size):
    if response.status_code in (401, 403, 404, 410, 429, 500, 502, 503, 504):
        raise _RangeHttpError(response.status_code, response.headers.get('Retry-After'))
    expected = f'bytes {start}-{end}/{size}'
    require(response.status_code == 206 and response.headers.get('Content-Range') == expected,
            'model download returned a different range')
    require(response.headers.get('Content-Encoding', 'identity').lower() == 'identity',
            'unexpected model transfer encoding')
    output.seek(start)
    offset = start
    async for block in response.aiter_bytes(1024**2):
        offset += len(block)
        require(offset <= end + 1, 'model range too large')
        output.write(block)
    require(offset == end + 1, 'incomplete model range')


async def _copy_whole(response, output, item):
    require(response.status_code == 200, 'model download unavailable')
    count = 0
    digest = hashlib.sha256()
    async for block in response.aiter_bytes(4 * 1024**2):
        count += len(block)
        require(count <= item['bytes'], 'model exceeds reviewed size')
        digest.update(block)
        output.write(block)
    require(count == item['bytes'] and digest.hexdigest() == item['sha256'], 'model hash/size differs')


def _matches(path, item):
    with path.open('rb') as stream:
        return path.stat().st_size == item['bytes'] and hashlib.file_digest(stream, 'sha256').hexdigest() == item['sha256']


async def download(http, url, path, item):
    size = item['bytes']
    def headers(start, end):
        return {'Range': f'bytes={start}-{end}', 'Accept-Encoding': 'identity'}

    first_end = min(RANGE_BYTES, size) - 1
    parallel = size >= PARALLEL_THRESHOLD
    target = {'url': url}

    async def copy_part(output, start, end):
        for attempt in range(RANGE_RETRIES):
            current_url = target['url']
            whole = False
            try:
                async with asyncio.timeout(RANGE_SECONDS) as limit:
                    async with http.stream('GET', current_url, headers=headers(start, end)) as response:
                        if start == 0 and response.status_code == 200:
                            # This source ignores ranges. The caller bounds the
                            # complete transfer and rotates sources if it fails.
                            whole = True
                            limit.reschedule(None)
                            output.seek(0)
                            output.truncate()
                            await _copy_whole(response, output, item)
                            return True
                        await _copy_range(response, output, start, end, size)
                        # Reuse the resolved CDN URL to avoid repeating hub 302
                        # redirects on every range. Final bytes are still
                        # authenticated against item['sha256'] before publication.
                        if current_url == url:
                            refreshed = _safe_redirect_url(response.url)
                            if refreshed:
                                target['url'] = refreshed
                return False
            except _RangeHttpError as error:
                # A signed CDN redirect URL may expire mid-download; fall
                # back to the pinned origin URL so the next attempt refreshes it.
                if error.status_code in (401, 403, 404, 410) and current_url != url:
                    target['url'] = url
                    if attempt < RANGE_RETRIES - 1:
                        continue
                if attempt == RANGE_RETRIES - 1:
                    raise
                await asyncio.sleep(_retry_delay(attempt, error.retry_after))
            except (OSError, ValueError, httpx.HTTPError, TimeoutError):
                if current_url != url and attempt >= 1:
                    target['url'] = url
                if whole or attempt == RANGE_RETRIES - 1:
                    raise
                await asyncio.sleep(_retry_delay(attempt))

    with path.open('xb') as output:
        if not parallel:
            async with http.stream('GET', url) as response:
                await _copy_whole(response, output, item)
            return
        if await copy_part(output, 0, first_end):
            return

    # Each task owns its file offset. Cancellation joins every writer before
    # callers discard this temporary file or retry a different pinned source.
    starts = iter(range(first_end + 1, size, RANGE_BYTES))

    async def worker():
        with path.open('r+b') as output:
            for start in starts:
                await copy_part(output, start, min(start + RANGE_BYTES, size) - 1)

    try:
        async with asyncio.TaskGroup() as group:
            for _ in range(min(RANGE_WORKERS, (size - 1) // RANGE_BYTES)):
                group.create_task(worker())
    except ExceptionGroup as errors:
        raise ValueError('model range download failed') from errors
    require(await asyncio.to_thread(_matches, path, item), 'model hash/size differs')
