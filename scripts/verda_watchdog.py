#!/usr/bin/env python3
"""Recover one pinned Verda CVM. Holds cloud credentials, never issuer keys.

Maintenance: create STATE/maintenance before stopping/staging the VM. Remove it
to resume. After investigating exhausted recovery, stop the watchdog and run --recover.
"""
import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import secrets
import ssl
import stat
import sys
import time
from urllib.parse import urlsplit

import httpx

from verda_instance import API, credentials, request_read, select_instance


DEFAULT_STARTUP_GRACE_SECONDS = 20 * 60
MAX_STARTUP_GRACE_SECONDS = 3 * 60 * 60


def startup_grace_seconds(config):
    value = config.get('startup_grace_seconds', DEFAULT_STARTUP_GRACE_SECONDS)
    if type(value) is not int or not 1 <= value <= MAX_STARTUP_GRACE_SECONDS:
        raise ValueError(f'startup_grace_seconds must be between 1 and {MAX_STARTUP_GRACE_SECONDS}')
    return value


def atomic(path, value):
    temporary=path.with_suffix('.new')
    temporary.unlink(missing_ok=True)
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as stream:
        json.dump(value,stream); stream.flush(); os.fsync(stream.fileno())
    temporary.replace(path)


def decide(state, now, status, probe, *, startup_grace=DEFAULT_STARTUP_GRACE_SECONDS):
    """One observable transition; never retry an ambiguous power submission."""
    if state.get('phase')=='blocked': return None
    phase=state.get('phase','starting')
    if phase in ('stopping','force-stopping'):
        if status=='offline':
            state.update(phase='starting',since=now,failures=0,started_running=False)
            return 'start'
        if probe=='healthy':
            state.update(phase='monitoring',failures=0,consecutive=0)
            return None
        if now-state['since']>600: state['phase']='blocked'
        elif phase=='stopping' and now-state['since']>120:
            state['phase']='force-stopping'
            return 'force_shutdown'
        return None
    if phase=='starting' and status=='running': state['started_running']=True
    if phase=='starting' and status=='offline' and state.get('started_running'):
        state['phase']='monitoring'; phase='monitoring'
    if phase=='starting' and now-state.get('since',now)<startup_grace:
        if probe=='healthy': state.update(phase='monitoring',failures=0,consecutive=0)
        return None
    if phase=='starting' and state.get('last_action')=='start' and status=='offline':
        state['phase']='blocked'; return None
    # An appraisal/vendor failure cannot authorize a destructive restart.
    if probe=='unverified':
        state['failures']=0
        return None
    if probe=='healthy':
        state.update(phase='monitoring',failures=0,consecutive=0)
        return None
    state['failures']=state.get('failures',0)+1
    if state['failures']<3: return None
    if now-state.get('window',now)>=3600:
        state.update(window=now,restarts=0)
    if state.get('restarts',0)>=3 or state.get('consecutive',0)>=3:
        state['phase']='blocked'; return None
    if status not in ('offline','running'): return None
    state.update(window=state.get('window',now),restarts=state.get('restarts',0)+1,
        consecutive=state.get('consecutive',0)+1,
        since=now,failures=0,started_running=False,phase='starting' if status=='offline' else 'stopping')
    return 'start' if status=='offline' else 'shutdown'


async def _read_liveness(reader):
    if await reader.readline()!=b'HTTP/1.1 200 OK\r\n': return False
    # /livez is small and Connection: close delimits the reply. Consume it before
    # closing TLS: unread application data can make OpenSSL reject shutdown and
    # turn a successful authenticated health response into a false outage.
    remaining=16*1024
    while True:
        chunk=await reader.read(min(4096,remaining+1))
        if not chunk: return True
        remaining-=len(chunk)
        if remaining<0: return False


async def probe(config):
    """Fetch public evidence, fully appraise, then pin the CPU-bound TLS leaf."""
    from axiom_direct.strict import decode_json
    from axiom_direct.verify import verify
    host=urlsplit(config['origin'])
    address=config['ip']; port=host.port or 443
    challenge=secrets.token_hex(32)
    # Bootstrap carries only a public challenge. No credentials/user content.
    try:
        async with httpx.AsyncClient(verify=False,trust_env=False,follow_redirects=False,timeout=15) as http:
            async with http.stream('POST',f'https://{address}:{port}/v1/attestation',
                    json={'challenge':challenge}) as response:
                # Evidence backpressure is not a dead worker. Treat it like
                # unavailable vendor appraisal, never as restart authority.
                if response.status_code in (429,503): return 'unverified'
                response.raise_for_status()
                raw=bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw)>8*1024*1024: return 'unverified'
                evidence=decode_json(bytes(raw),8*1024*1024)
    except (httpx.HTTPError,TimeoutError): return 'unavailable'
    try:
        accepted=await asyncio.wait_for(verify({'evidence':evidence,'nvidia':[],
            'context':{'challenge':challenge,'origin':config['origin'],
                'publisher_key':config['publisher_key'],'model_manifest':config['model_manifest'],
                'minimum_policy_sequence':config['minimum_policy_sequence'],'now':int(time.time())}}, config.get('verifier')),60)
        if accepted['worker']['deployment_digest']!=config['deployment_digest']: return 'unverified'
        der=base64.b64decode(evidence['document']['tls_certificate'],validate=True)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
    except Exception: return 'unverified'
    try:
        reader,writer=await asyncio.wait_for(asyncio.open_connection(address,port,ssl=context,
            server_hostname=host.hostname),10)
        try:
            if writer.get_extra_info('ssl_object').getpeercert(binary_form=True)!=der: return 'unverified'
            writer.write(('GET /livez HTTP/1.1\r\nHost: '+host.netloc+'\r\nConnection: close\r\n\r\n').encode())
            await writer.drain()
            healthy=await asyncio.wait_for(_read_liveness(reader),10)
            return 'healthy' if healthy else 'unavailable'
        finally:
            writer.close(); await writer.wait_closed()
    except (OSError,TimeoutError,ssl.SSLError): return 'unavailable'


class Cloud:
    def __init__(self, secret, config):
        self.secret=secret; self.config=config
        self.http=httpx.Client(trust_env=False,follow_redirects=False,timeout=30)
    def status(self):
        token=request_read(self.http,'POST','/oauth2/token',json={
            'grant_type':'client_credentials','client_id':self.secret['VERDA_CLIENT_ID'],
            'client_secret':self.secret['VERDA_CLIENT_SECRET']})
        self.http.headers['Authorization']='Bearer '+token['access_token']
        row=select_instance(request_read(self.http,'GET','/instances'),self.config['ip'])
        if row['id']!=self.config['instance_id']: raise ValueError('pinned instance ID changed')
        # API reports running instances as running; normalize active for older versions.
        return 'running' if row['status'] in ('running','active') else row['status']
    def action(self, action):
        if action not in ('start','shutdown','force_shutdown'): raise ValueError('fixed recovery action required')
        response=self.http.put(API+'/instances',json={'action':action,'id':self.config['instance_id']})
        if not response.is_success or response.status_code==207:
            raise RuntimeError('power submission ambiguous; observe status without replay')


def tick(cloud, config, directory, now):
    path=directory/'state.json'
    state=json.loads(path.read_bytes()) if path.exists() else {'phase':'starting','since':now}
    if (directory/'maintenance').exists(): return 'maintenance'
    if (directory/'blocked').exists() or state.get('phase') == 'blocked': return 'blocked'
    status=cloud.status()
    result=asyncio.run(probe(config)) if status=='running' else 'unavailable'
    action=decide(state,now,status,result,startup_grace=startup_grace_seconds(config))
    if state['phase']=='blocked': (directory/'blocked').touch(mode=0o600,exist_ok=True)
    # Persist intent BEFORE the one mutation. A timeout/crash cannot lead to
    # repeated submissions. A following tick must observe the resulting state.
    if action: state['last_action']=action
    atomic(path,state)
    if action and not (directory/'maintenance').exists():
        try: cloud.action(action)
        except Exception:
            # Preserve the observation phase after ambiguous submissions.
            return 'power-action-awaiting-observation'
        return 'power-action-'+action
    return result if state['phase']!='blocked' else 'blocked'


def validate_config(config):
    if set(config)-{'startup_grace_seconds','verifier'}!={'instance_id','ip','origin','publisher_key','model_manifest',
            'minimum_policy_sequence','deployment_digest'}: raise ValueError('fixed watchdog pins required')
    startup_grace_seconds(config)
    import ipaddress, uuid
    if str(uuid.UUID(config['instance_id']))!=config['instance_id']: raise ValueError('canonical instance required')
    ipaddress.IPv4Address(config['ip'])
    from axiom_direct.strict import hex_bytes
    for name in ('publisher_key','model_manifest','deployment_digest'): hex_bytes(config[name],32)
    url=urlsplit(config['origin'])
    if url.scheme!='https' or not url.hostname or url.path not in ('','/') or url.query or url.fragment or url.username:
        raise ValueError('fixed HTTPS origin required')
    if 'verifier' in config:
        from axiom_direct.verify import verifier_binary
        verifier = config['verifier']
        if not isinstance(verifier, dict) or set(verifier) != {'binary', 'binary_sha256'}:
            raise ValueError('verifier requires binary and binary_sha256')
        verifier_binary(verifier)


def recover(cloud, config, directory, now):
    marker = directory/'blocked'
    path = directory/'state.json'
    state = json.loads(path.read_bytes()) if path.exists() else {}
    if (directory/'maintenance').exists():
        raise ValueError('maintenance in progress')
    if not marker.exists() and state.get('phase') != 'blocked':
        return 'already-unblocked'
    if cloud.status() != 'running' or asyncio.run(probe(config)) != 'healthy':
        raise ValueError('recovery requires verified healthy instance')
    # Preserve the hourly rate limit. Either record alone blocks normal ticks.
    marker.touch(mode=0o600, exist_ok=True)
    state.update(phase='monitoring', since=now, failures=0, consecutive=0)
    state.pop('last_action', None)
    atomic(path, state)
    marker.unlink()
    return 'recovered'


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--env-file',type=Path,required=True)
    p.add_argument('--config',type=Path,required=True)
    p.add_argument('--state-dir',type=Path,required=True)
    p.add_argument('--recover',action='store_true')
    p.add_argument('--once',action='store_true')
    args=p.parse_args()
    os.umask(0o077)
    config=json.loads(args.config.read_bytes())
    validate_config(config)
    args.state_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
    mode=args.state_dir.lstat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid!=os.getuid() or mode.st_mode&0o077:
        raise ValueError('private regular state directory required')
    # One watchdog per instance. OS releases the lock after crashes.
    import fcntl
    lock=(args.state_dir/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    cloud=Cloud(credentials(args.env_file),config)
    if args.recover:
        print(json.dumps({'event': recover(cloud,config,args.state_dir,int(time.time()))}))
        return
    while True:
        try: event=tick(cloud,config,args.state_dir,int(time.time()))
        except Exception as error: event='observation-failed-'+type(error).__name__
        print(json.dumps({'event':event,'at':int(time.time())}),flush=True)
        if args.once: break
        time.sleep(30)


if __name__=='__main__': main()
