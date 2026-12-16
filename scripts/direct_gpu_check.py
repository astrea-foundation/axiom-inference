#!/usr/bin/env python3
"""Synthetic text/vision/image checks through the private engine interfaces.

This checks workload functionality before image publication. It is not an
attestation verifier or production-admission bypass and never sends user data.
"""
import argparse
import asyncio
import ast
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import struct
import time
import zlib

import httpx


def blue_png():
    def chunk(kind,raw):return struct.pack('>I',len(raw))+kind+raw+struct.pack('>I',zlib.crc32(kind+raw)&0xffffffff)
    raw=(b'\0'+b'\x20\x60\xff'*1024)*1024
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1024,1024,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(raw))+chunk(b'IEND',b'')


def coding_answer(text,tag):
    if tag not in text:raise ValueError('coding request identity differs')
    blocks=re.findall(r'```(?:python)?\s*\n(.*?)```',text,re.DOTALL)
    tree=ast.parse('\n'.join(blocks) if blocks else text)
    functions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='add']
    if len(functions)!=1:raise ValueError('addition function missing')
    function=functions[0]
    returns=[n for n in function.body if isinstance(n,ast.Return)]
    if (len(function.args.args)!=2 or len(returns)!=1 or not isinstance(returns[0].value,ast.BinOp)
        or not isinstance(returns[0].value.op,ast.Add)):
        raise ValueError('addition answer differs')
    value=returns[0].value
    if not isinstance(value.left,ast.Name) or not isinstance(value.right,ast.Name) or {value.left.id,value.right.id}!={a.arg for a in function.args.args}:
        raise ValueError('addition operands differ')


async def chat(http,vision=False):
    tag=secrets.token_hex(16)
    if vision:
        content=[{'type':'text','text':'What is the dominant color? Reply with only its name.'},
            {'type':'image_url','image_url':{'url':'data:image/png;base64,'+base64.b64encode(blue_png()).decode()}}]
    else:
        content=f"Return only Python code: first request_tag = '{tag}', then a function add(a, b) returning their sum, then assert add(2, 3) == 5."
    start=time.monotonic()
    r=await http.post('http://127.0.0.1:10101/v1/chat/completions',headers={'X-Request-Id':tag},json={
        'model':'Qwen3.8-27B-Uncensored','messages':[{'role':'user','content':content}],
        'max_tokens':768,'reasoning_effort':'medium','temperature':0,'cache_salt':secrets.token_hex(32)})
    r.raise_for_status(); data=r.json(); choice=data['choices'][0]; text=choice['message'].get('content') or ''
    if r.headers.get('x-request-id')!=tag:raise ValueError('engine request id missing')
    if vision:
        if 'blue' not in text.lower():raise ValueError('vision color mismatch')
    else:coding_answer(text,tag)
    return {'operation':'vision' if vision else 'chat','seconds':time.monotonic()-start,
        'completion_tokens':data['usage']['completion_tokens'],'prompt_tokens':data['usage']['prompt_tokens'],
        'finish_reason':choice['finish_reason'],'request_identity_verified':True,'answer_verified':True}


async def image(http,token,output,uncensored=False):
    job=secrets.token_hex(32)
    prompt='A solid blue square centered on a plain white background, simple geometric illustration.'
    digest=hashlib.sha256(prompt.encode()).hexdigest()
    start=time.monotonic()
    r=await http.post('http://127.0.0.1:8080/axiom/v1/generate',headers={'Authorization':'Bearer '+token},json={
        'job_id':job,'request_sha256':digest,'prompt':prompt,'seed':42,'width':512,'height':512,
        'references':[],'uncensored':uncensored})
    r.raise_for_status()
    result=None
    for line in r.content.splitlines():
        row=json.loads(line)
        if row['job_id']!=job or row['request_sha256']!=digest:raise ValueError('image request owner differs')
        if row['kind']=='error':raise ValueError('image engine failed')
        if row['kind']=='result':
            if result is not None:raise ValueError('duplicate image result')
            result=row
    if result is None:raise ValueError('image completion missing')
    png=base64.b64decode(result['image_base64'],validate=True)
    if (png[:8]!=b'\x89PNG\r\n\x1a\n' or struct.unpack('>II',png[16:24])!=(512,512)
        or hashlib.sha256(png).hexdigest()!=result['image_sha256']):raise ValueError('image result binding differs')
    if result.get('uncensored')!=uncensored:raise ValueError('image adapter selection differs')
    path=output/('uncensored.png' if uncensored else 'base.png'); path.write_bytes(png)
    return {'operation':'image','seconds':time.monotonic()-start,'image_bytes':len(png),'image_sha256':result['image_sha256'],
        'uncensored':uncensored,'lora':result.get('lora'),'request_identity_verified':True,'png_verified':True}


async def run(args):
    token=args.image_token_file.read_text().strip()
    if not re.fullmatch(r'[0-9a-f]{64}',token):raise ValueError('private image token required')
    args.output.mkdir(parents=True,exist_ok=True)
    async with httpx.AsyncClient(trust_env=False,follow_redirects=False,timeout=600) as http:
        for endpoint in ['http://127.0.0.1:10101/health','http://127.0.0.1:8080/axiom/v1/health']:
            (await http.get(endpoint)).raise_for_status()
        # Independent, unpredictable identities exercise actual co-residence.
        rows=await asyncio.gather(chat(http),chat(http),image(http,token,args.output))
        rows.append(await chat(http,vision=True))
        rows.append(await image(http,token,args.output,uncensored=True))
    report={'synthetic_only':True,'workload_attested':False,'checks':rows,'passed':True}
    (args.output/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image-token-file',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    asyncio.run(run(p.parse_args()))


if __name__=='__main__':main()
