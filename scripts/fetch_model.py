#!/usr/bin/env python3
"""Fetch one or all models from a lock or decoupled manifest+sources pair, with boot integrity checks."""
import argparse
import asyncio
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'providers/direct'))
import httpx
from axiom_direct.models import download_url, inventory, manifest_inventory, materialize, store_cache, validate_sources
from axiom_direct.artifacts import fetch_git
from axiom_direct.strict import decode_json, require


async def fetch(args):
    if args.manifest is not None:
        manifest=decode_json(args.manifest.read_bytes(),1024*1024)
        manifest_inventory(manifest)
        require(args.sources is not None,'--sources is required with --manifest')
        source_map=validate_sources(decode_json(args.sources.read_bytes(),1024*1024))
        items=manifest['files']
    else:
        lock=decode_json(args.lock.read_bytes(),1024*1024)
        inventory(lock)
        source_map=None
        items=lock['files']

    if args.all:
        require(args.cache is not None,'--all requires --cache to populate content-addressed SHA-256 objects')
        selected=items
    else:
        require(args.output is not None,'--output is required when fetching a single path')
        selected=[item for item in items if item['path']==args.path]
        require(len(selected)==1,'exact locked model path required')

    async def check_outbound_url(request):
        download_url(str(request.url))

    async with httpx.AsyncClient(
        trust_env=False,
        follow_redirects=True,
        timeout=httpx.Timeout(120,connect=15),
        max_redirects=5,
        event_hooks={'request': [check_outbound_url]},
    ) as http:
        for item in selected:
            urls=source_map.get(item['sha256']) if source_map is not None else None
            if 'git_artifact' in item:
                out=args.output.resolve() if args.output else (args.cache.resolve()/('.stage-'+item['sha256']))
                await asyncio.to_thread(fetch_git,item,out,ROOT)
                if args.cache:
                    await asyncio.to_thread(store_cache,out,args.cache.resolve(),item)
                if not args.output:
                    out.unlink(missing_ok=True)
                print('Verified '+item['sha256']+' '+item['path'])
                continue
            dest=args.output.resolve() if not args.all else (args.cache.resolve()/('.stage-'+item['sha256']))
            try:
                await materialize(
                    item,
                    dest,
                    http,
                    cache=args.cache.resolve() if args.cache else None,
                    urls=urls,
                )
            finally:
                if args.all:
                    dest.unlink(missing_ok=True)
            print('Verified '+item['sha256']+' '+item['path'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lock',type=Path,default=ROOT/'deploy/direct/models.lock.json')
    parser.add_argument('--manifest',type=Path,help='source-free sealed model manifest (e.g., deploy/direct/media/models.manifest.json)')
    parser.add_argument('--sources',type=Path,help='operator-private models.sources.json mapping SHA-256 -> download URLs')
    parser.add_argument('--path',default='image/loras/uncensored.safetensors')
    parser.add_argument('--output',type=Path)
    parser.add_argument('--cache',type=Path)
    parser.add_argument('--all',action='store_true',help='populate --cache with every file in the manifest/lock')
    asyncio.run(fetch(parser.parse_args()))


if __name__=='__main__': main()
