"""Authenticate every model into CPU-private RAM before making it read-only."""

import asyncio
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import stat
import tempfile
import secrets

import httpx

from .artifacts import validate_git_artifact
from .model_download import download as download_file, validate_public_https_url
from .strict import canonical, decode_json, hex_bytes, integer, require, sha256


def _validate_manifest_entry(item, names):
    require(isinstance(item, dict), "invalid model record")
    path = item.get("path")
    require(isinstance(path, str) and len(path) <= 512, "model path required")
    relative = PurePosixPath(path)
    require(
        relative.as_posix() == path
        and not relative.is_absolute()
        and ".." not in relative.parts
        and path.startswith(("llm/", "image/", "video/"))
        and path not in names,
        "canonical unique model path required",
    )
    names.add(path)
    integer(item["bytes"], 1, 200 * 1024**3)
    hex_bytes(item["sha256"], 32)
    return {k: item[k] for k in ("path", "bytes", "sha256")}


def manifest_inventory(manifest):
    """Validate a source-free sealed model manifest ({path, bytes, sha256} only)."""
    require(
        isinstance(manifest, dict)
        and set(manifest) == {"schema_version", "files"}
        and manifest["schema_version"] == 1,
        "model manifest schema",
    )
    require(isinstance(manifest["files"], list) and 1 <= len(manifest["files"]) <= 4096, "model file count")
    files, names = [], set()
    for item in manifest["files"]:
        require(isinstance(item, dict) and set(item) == {"path", "bytes", "sha256"}, "source-free model record required")
        files.append(_validate_manifest_entry(item, names))
    return canonical({"schema_version": 1, "files": sorted(files, key=lambda f: f["path"])})


def _source_urls(source):
    require(isinstance(source, dict), "invalid model source record")
    mirrors = source.get("mirrors", [])
    require(isinstance(mirrors, list) and len(mirrors) <= 3, "bounded model mirrors required")
    for url in mirrors:
        download_url(url)
    record = {k: v for k, v in source.items() if k != "mirrors"}
    if "artifact_urls" in record:
        require(set(record) == {"artifact_urls"}, "invalid artifact source record")
        require(
            isinstance(record["artifact_urls"], list) and 1 <= len(record["artifact_urls"]) <= 4,
            "bounded pinned artifact sources required",
        )
        urls = [download_url(url) for url in record["artifact_urls"]]
    else:
        require(set(record) == {"repository", "revision", "filename"}, "invalid download source record")
        require(
            isinstance(record["repository"], str)
            and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", record["repository"])
            and isinstance(record["revision"], str)
            and re.fullmatch(r"[0-9a-f]{40}", record["revision"]),
            "pinned model repository required",
        )
        filename = PurePosixPath(record["filename"])
        require(
            filename.as_posix() == record["filename"]
            and not filename.is_absolute()
            and ".." not in filename.parts,
            "canonical model filename required",
        )
        urls = [
            download_url(
                f"https://huggingface.co/{record['repository']}/resolve/{record['revision']}/{record['filename']}"
            )
        ]
    return [*urls, *mirrors]


def validate_sources(document):
    """Validate an operator-supplied external source map keyed by immutable SHA-256."""
    require(
        isinstance(document, dict)
        and set(document) == {"schema_version", "sources"}
        and document["schema_version"] == 1,
        "model sources schema",
    )
    sources = document["sources"]
    require(isinstance(sources, dict) and len(sources) <= 4096, "model sources map required")
    resolved = {}
    for digest, entry in sources.items():
        hex_bytes(digest, 32)
        resolved[digest] = _source_urls(entry)
    return resolved


def inventory(lock):
    require(isinstance(lock,dict) and set(lock)=={"schema_version","files"} and lock["schema_version"]==1,
            "model lock schema")
    require(isinstance(lock["files"],list) and 1<=len(lock["files"])<=4096,"model file count")
    files, names = [], set()
    for item in lock["files"]:
        entry = _validate_manifest_entry(item, names)
        mirrors = item.get("mirrors", [])
        require(isinstance(mirrors,list) and len(mirrors)<=3, "bounded model mirrors required")
        for url in mirrors: download_url(url)
        if 'git_artifact' in item:
            require('bundled_source' in item, "Git artifact must be staged by the trusted build")
            validate_git_artifact(item['git_artifact'])
        record = {k:v for k,v in item.items() if k not in ("mirrors","git_artifact")}
        if "bundled_source" in item:
            require(set(record)=={"path","bytes","sha256","bundled_source"}
                and item["bundled_source"]=="models/loras/uncensored.safetensors","unapproved bundled model")
        elif "artifact_urls" in item:
            require(set(record)=={"path","bytes","sha256","artifact_urls"}, "invalid artifact record")
            require(isinstance(item['artifact_urls'],list) and 1<=len(item['artifact_urls'])<=4,
                "bounded pinned artifact sources required")
            for url in item['artifact_urls']: download_url(url)
        else:
            require(set(record)=={"path","bytes","sha256","repository","revision","filename"},"invalid download record")
            require(isinstance(item["repository"],str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",item["repository"])
                and isinstance(item["revision"],str) and re.fullmatch(r"[0-9a-f]{40}",item["revision"]),"pinned model repository required")
            filename = PurePosixPath(item["filename"])
            require(filename.as_posix()==item["filename"] and not filename.is_absolute() and ".." not in filename.parts,
                "canonical model filename required")
        files.append(entry)
    return canonical({"schema_version":1,"files":sorted(files,key=lambda f:f["path"])})


def download_url(url):
    return validate_public_https_url(url)


def open_cache_directory(path, *, create=False):
    path=Path(path)
    require(path.is_absolute(), "absolute model cache required")
    # Walk using directory descriptors: mutable host parents cannot redirect
    # a cache read/write into private guest state between check and open.
    descriptor=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for component in path.parts[1:]:
            if create:
                try: os.mkdir(component,mode=0o700,dir_fd=descriptor)
                except FileExistsError: pass
            child=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=descriptor)
            os.close(descriptor); descriptor=child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def verified_copy(source, destination, item):
    # A hostile cache can change while read. Authenticate the exact copied
    # bytes in private RAM, rather than trusting an earlier hash of the source.
    if isinstance(source,tuple):
        parent,name=source
        descriptor=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    else:
        descriptor=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,'rb') as incoming:
        info=os.fstat(incoming.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size==item['bytes'], "model source size/type differs")
        digest=hashlib.sha256(); total=0
        with destination.open('xb') as output:
            while chunk:=incoming.read(4*1024*1024):
                total+=len(chunk); require(total<=item['bytes'], "model exceeds reviewed size")
                digest.update(chunk); output.write(chunk)
        require(total==item['bytes'] and digest.hexdigest()==item['sha256'], "model hash/size differs")


def store_cache(source, cache, item):
    directory=open_cache_directory(cache, create=True)
    name='.pending-'+secrets.token_hex(16)
    try:
        space=os.fstatvfs(directory)
        require(space.f_bavail*space.f_frsize > item['bytes']+512*1024**2, "insufficient model cache space")
        descriptor=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
        with os.fdopen(descriptor,'wb') as output, source.open('rb') as incoming:
            shutil.copyfileobj(incoming,output,4*1024*1024)
            output.flush(); os.fsync(output.fileno()); os.fchmod(output.fileno(),0o444)
        os.rename(name,item['sha256'],src_dir_fd=directory,dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try: os.unlink(name,dir_fd=directory)
        except FileNotFoundError: pass
        os.close(directory)


async def materialize(item, destination, http, *, cache=None, seed=None, bundled=Path('/opt/axiom/bundled'), urls=None):
    destination.parent.mkdir(parents=True,exist_ok=True)
    descriptor,name=tempfile.mkstemp(prefix='.model-',dir=destination.parent)
    os.close(descriptor)
    temporary=Path(name); temporary.unlink()
    try:
        for source,create in ((seed,False),(cache,True)):
            if source is None:
                continue
            try:
                directory=open_cache_directory(source,create=create)
                try: await asyncio.to_thread(verified_copy,(directory,item['sha256']),temporary,item)
                finally: os.close(directory)
                temporary.chmod(0o444); temporary.replace(destination)
                return 'cache'
            except (OSError,ValueError):
                temporary.unlink(missing_ok=True)
        if 'bundled_source' in item:
            await asyncio.to_thread(verified_copy,bundled/'uncensored.safetensors',temporary,item)
        else:
            if urls is not None:
                resolved_urls = [download_url(u) for u in urls]
            elif 'artifact_urls' in item:
                resolved_urls = [*item['artifact_urls'], *item.get('mirrors', [])]
            elif 'repository' in item:
                resolved_urls = [
                    f"https://huggingface.co/{item['repository']}/resolve/{item['revision']}/{item['filename']}",
                    *item.get('mirrors', []),
                ]
            else:
                resolved_urls = []
            require(bool(resolved_urls), 'no verified cache, seed, or download source for model')
            last=None
            for attempt in range(2):
                for url in resolved_urls:
                    try:
                        # Budget for a slow but steadily progressing cold download.
                        seconds = min(7200, max(1800, item['bytes'] // (5 * 1024**2)))
                        async with asyncio.timeout(seconds):
                            await download_file(http, download_url(url), temporary, item)
                        last=None
                        break
                    except (OSError,ValueError,httpx.HTTPError,TimeoutError) as error:
                        last=error; temporary.unlink(missing_ok=True)
                if last is None: break
                if attempt==0: await asyncio.sleep(1)
            if last is not None: raise ValueError('all pinned model sources failed') from last
        temporary.chmod(0o444); temporary.replace(destination)
        if cache is not None:
            try: await asyncio.to_thread(store_cache,destination,cache,item)
            except (OSError,ValueError):
                print('Axiom model cache unavailable; verified private copy retained.',flush=True)
        return 'source'
    finally:
        temporary.unlink(missing_ok=True)


def _read_regular_file_nofollow(path, limit=1024*1024):
    path = Path(path)
    parent = open_cache_directory(path.parent, create=False)
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, 'invalid external model sources file')
        data = stream.read(limit + 1)
        require(len(data) <= limit, 'model sources file limit')
        return data


async def load(lock_path, manifest_path, root=Path('/models'), bundled=Path('/opt/axiom/bundled'), *, cache=None, seed=None, sources_path=None):
    manifest_bytes = Path(manifest_path).read_bytes()
    manifest = decode_json(manifest_bytes, 1024*1024)
    raw = manifest_inventory(manifest)
    require(raw == manifest_bytes, "model inventory differs from immutable release")
    source_map = {}
    if lock_path is not None:
        lock = decode_json(Path(lock_path).read_bytes(), 1024*1024)
        require(inventory(lock) == manifest_bytes, "model inventory differs from immutable release")
        items = lock['files']
    else:
        items = manifest['files']
        if sources_path is not None:
            try:
                source_raw = _read_regular_file_nofollow(sources_path)
            except FileNotFoundError:
                source_map = {}
            else:
                source_map = validate_sources(decode_json(source_raw, 1024*1024))
    require(root.is_dir() and not root.is_symlink() and not any(root.iterdir()),"fresh private model mount required")
    total=sum(item['bytes'] for item in items)
    require(shutil.disk_usage(root).free > total + 1024**3,"insufficient private model RAM")
    semaphore=asyncio.Semaphore(3)
    limits=httpx.Limits(max_connections=64, max_keepalive_connections=64, keepalive_expiry=60.0)
    async def check_outbound_url(request):
        download_url(str(request.url))
    async with httpx.AsyncClient(
        trust_env=False,
        follow_redirects=True,
        timeout=httpx.Timeout(120,connect=15),
        max_redirects=5,
        limits=limits,
        event_hooks={'request': [check_outbound_url]},
    ) as http:
        async def download(item):
            async with semaphore:
                return await materialize(
                    item,
                    root/item['path'],
                    http,
                    cache=cache,
                    seed=seed,
                    bundled=bundled,
                    urls=source_map.get(item['sha256']) if lock_path is None else None,
                )
        # TaskGroup cancels and joins siblings before propagating a failed load.
        async with asyncio.TaskGroup() as group:
            tasks=[group.create_task(download(item)) for item in items]
    subprocess.run(['mount','-o','remount,ro,nosuid,nodev,noexec',str(root)],check=True)
    return {'files':len(items),'bytes':total,'model_manifest':sha256(raw),
        'cache_hits':sum(task.result()=='cache' for task in tasks)}
