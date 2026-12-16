#!/usr/bin/env python3
"""Signed delayed-I/O and signer-chain expiry cases for the native verifier.

The Python reference's original post-I/O clock is preserved. The explicit
certificate-expiry cap is a stricter reusable-proof lifetime rule, recorded as
an intentional difference rather than silently modifying the reference.
"""
import argparse
import asyncio
import base64
import copy
import hashlib
import json
from pathlib import Path
import tempfile
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

from test_snp import amd
from test_nvidia import vendor
from test_verifier import complete
import python_reference_verifier as reference
from axiom_direct.nvidia import verify_bundle, NRAS
from axiom_direct.strict import canonical, sign_document
from axiom_direct.release import POLICY_DOMAIN


def url64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def signing_chain(now, lifetimes, kid):
    keys=[ec.generate_private_key(ec.SECP384R1()) for _ in range(3)]
    names=[x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'synthetic-'+kid+'-'+str(i))]) for i in range(3)]
    certs=[]
    instant=datetime.fromtimestamp(now,timezone.utc)
    for i,(key,name,ttl) in enumerate(zip(keys,names,lifetimes)):
        issuer=0 if i==0 else i-1
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(names[issuer])
            .public_key(key.public_key()).serial_number(i+1).not_valid_before(instant-timedelta(hours=1))
            .not_valid_after(instant+timedelta(seconds=ttl))
            .add_extension(x509.BasicConstraints(ca=i<2,path_length=(1-i) if i<2 else None),True)
            .sign(keys[issuer],hashes.SHA384()))
        certs.append(cert.public_bytes(serialization.Encoding.DER))
    return {'kid':kid,'x5c':[base64.b64encode(c).decode() for c in reversed(certs)]},hashlib.sha256(certs[0]).hexdigest(),keys[-1]


def sign(claims,key,kid):
    prefix=url64(canonical({'alg':'ES384','kid':kid}))+'.'+url64(canonical(claims))
    r,s=utils.decode_dss_signature(key.sign(prefix.encode(),ec.ECDSA(hashes.SHA384())))
    return prefix+'.'+url64(r.to_bytes(48,'big')+s.to_bytes(48,'big'))


async def generate(output):
    with pytest.MonkeyPatch.context() as patch, tempfile.TemporaryDirectory() as directory:
        cpu=amd.__wrapped__();gpu=vendor.__wrapped__()
        fixture=complete.__wrapped__(cpu,gpu,Path(directory),patch)
        base=fixture['input'];now=base['context']['now'];nonce=base['context']['challenge']
        gpu_claims=gpu[4]
        specs=[
            ('delayed-overall-age-out',5,(3600,3600,3600),False,now-119,now,now+120),
            ('delayed-fresh-issuance',35,(3600,3600,3600),False,now+35,now+35,now+155),
            ('signer-expires-during-io',5,(3600,3600,3),False,now,now,now+120),
            ('short-leaf-caps-reuse',5,(3600,3600,30),False,now,now,now+120),
            ('short-intermediate-caps-reuse',5,(3600,25,3600),False,now,now,now+120),
            ('short-root-caps-reuse',5,(20,3600,3600),False,now,now,now+120),
            ('detached-chain-caps-reuse',5,(3600,3600,30),True,now,now,now+120),
        ]
        cases=[]
        for name,delay,lifetimes,separate,overall_iat,device_iat,expiry in specs:
            key,anchor,private=signing_chain(now,lifetimes,'device')
            jwks={'keys':[key]};anchors=[anchor]
            if separate:
                overall_key,overall_anchor,overall_private=signing_chain(now,(3600,3600,3600),'overall')
                jwks['keys'].append(overall_key);anchors.append(overall_anchor);overall_kid='overall'
            else:
                overall_private=private;overall_kid='device'
            device=sign({**gpu_claims,'iat':device_iat,'exp':expiry},private,'device')
            overall={'iss':NRAS,'eat_nonce':nonce,'iat':overall_iat,'exp':expiry,
                     'x-nvidia-ver':'3.0','x-nvidia-overall-att-result':True,
                     'submods':{'gpu0':['DIGEST',['SHA-256',hashlib.sha256(device.encode()).hexdigest()]]}}
            bundle=[['JWT',sign(overall,overall_private,overall_kid)],{'gpu0':device}]
            value=copy.deepcopy(base)
            value['evidence']['policy']=sign_document({**fixture['policy'],'nvidia_anchors':anchors},fixture['publisher'],POLICY_DOMAIN)
            final=now+delay;clock=[now]
            async def appraise(_evidence,challenge,roots):
                clock[0]=final
                return verify_bundle(bundle,jwks,roots,challenge,final)
            patch.setattr(reference,'appraise_gpu',appraise)
            patch.setattr(reference.time,'time',lambda:clock[0])
            try:
                python_expected=await reference.verify(value)
            except Exception:
                python_expected=None
            expected=copy.deepcopy(python_expected)
            difference=None
            if expected is not None:
                cap=now+min(lifetimes)
                if cap<expected['expires_at']:
                    expected['expires_at']=cap
                    difference='Native reusable GPU proof is capped by every authenticated signer-chain notAfter; Python checked chain validity only at appraisal.'
            cases.append({'name':name,'start_now':now,'final_now':final,'input':value,'jwks':jwks,'bundle':bundle,
                          'python_expected':python_expected,'expected':expected,'intentional_difference':difference})
        assert cases[0]['python_expected'] is None
        assert cases[1]['python_expected'] is not None
        assert cases[2]['python_expected'] is None
        assert all(c['python_expected'] is not None and c['intentional_difference'] for c in cases[3:])
        output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps({'schema':1,'cases':cases},separators=(',',':'))+'\n')
        print(json.dumps({'cases':len(cases),'accepted':[c['name'] for c in cases if c['expected'] is not None],
                          'intentional_stricter_expiry':[c['name'] for c in cases if c['intentional_difference']]}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    asyncio.run(generate(parser.parse_args().output))
