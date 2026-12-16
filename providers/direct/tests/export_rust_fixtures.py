#!/usr/bin/env python3
"""Regenerate signed synthetic equivalence cases using the original verifier.

Run through the managed resource gate with the providers/direct dev environment.
No real provider/network traffic or production keys are used. Private fixture
keys are generated in memory and are never saved in the corpus.
"""
import argparse
import asyncio
import base64
import copy
import json
from pathlib import Path
import tempfile

import pytest

from test_snp import amd
from test_nvidia import vendor
from test_verifier import complete, vision_release
from axiom_direct.collect import report_data
from axiom_direct.strict import sign_document
from axiom_direct.release import POLICY_DOMAIN
from python_reference_verifier import verify


def b64(raw):
    return base64.b64encode(raw).decode()


async def generate(output):
    cases = []
    with pytest.MonkeyPatch.context() as patch, tempfile.TemporaryDirectory() as directory:
        cpu = amd.__wrapped__()
        gpu = vendor.__wrapped__()
        fixture = complete.__wrapped__(cpu, gpu, Path(directory), patch)
        base = fixture['input']
        jwks, _, _, _, claims, bundle = gpu
        original = bundle()
        cases.append(('valid', copy.deepcopy(base), original))
        cases.append(('vision-tools', vision_release(fixture, cpu, features=['chat','image','tools','vision']), original))
        def policy(name, **changes):
            value=copy.deepcopy(base)
            value['evidence']['policy']=sign_document({**fixture['policy'],**changes},fixture['publisher'],POLICY_DOMAIN)
            cases.append((name,value,original))
        policy('permanent-policy', expires_at=None)
        policy('rollback', sequence=6)
        policy('revoked-generation', minimum_generation=2)
        policy('expired-policy', expires_at=base['context']['now']-1)
        policy('future-policy', issued_at=base['context']['now']+31)
        policy('revoked-deployment', revoked_deployments=[base['evidence']['document']['worker']['deployment_digest']])
        policy('unapproved-measurement', releases=[{'deployment_digest':base['evidence']['document']['worker']['deployment_digest'],'measurement':'77'*48}])
        policy('unapproved-amd-root', amd={**cpu['policy'],'root_sha256':'00'*32})
        policy('firmware-floor', amd={**cpu['policy'],'minimum_tcb':{**cpu['policy']['minimum_tcb'],'microcode':99}})
        policy('unapproved-nvidia-root', nvidia_anchors=['00'*32])
        for field in ['encryption_key','boot_id']:
            value=copy.deepcopy(base);w=value['evidence']['document']['worker'];w[field]='ff'*32
            value['evidence']['identity']=sign_document({**fixture['statement'],'worker':w},fixture['identity'],'axiom-pool-identity-v1')
            cases.append(('substitute-'+field,value,original))
        for name in ['stale','revoked','short-expiry']:
            value=copy.deepcopy(base)
            value['evidence']['document']['amd_collateral']['crl']=b64(cpu['crl'](stale=name=='stale',revoked=name=='revoked',ttl=30 if name=='short-expiry' else 86400))
            cases.append(('crl-'+name,value,original))
        for bit in [18,19,21]:
            value=copy.deepcopy(base);d=value['evidence']['document']
            data=report_data(value['context']['challenge'],d['worker'],d['gpu_evidence'],d['tls_certificate'])
            d['snp_report']=b64(cpu['report'](data=data,policy=0x30000|(1<<bit)))
            cases.append(('cpu-policy-bit-'+str(bit),value,original))
        for name,mutate in [
            ('measurement',lambda raw:raw.__setitem__(144,raw[144]^1)),
            ('tcb',lambda raw:raw.__setitem__(496,raw[496]^1)),
            ('signer',lambda raw:raw.__setitem__(72,4)),
            ('alias',lambda raw:raw.__setitem__(64,raw[64]&~(1<<5))),
            ('vmpl',lambda raw:raw.__setitem__(48,1)),
        ]:
            value=copy.deepcopy(base);d=value['evidence']['document']
            data=report_data(value['context']['challenge'],d['worker'],d['gpu_evidence'],d['tls_certificate'])
            signed_report=cpu['report'](data=data,mutate=mutate)
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec,utils
            r=int.from_bytes(signed_report[672:744],'little');t=int.from_bytes(signed_report[744:816],'little')
            x509.load_der_x509_certificate(cpu['vcek']).public_key().verify(
                utils.encode_dss_signature(r,t),signed_report[:672],ec.ECDSA(hashes.SHA384()))
            d['snp_report']=b64(signed_report)
            cases.append(('cpu-'+name,value,original))
        # Signature corruption and noncanonical signature padding are separate
        # cases, deliberately outside the signed policy-negative corpus above.
        for name,offset in [('signature',672),('signature-padding',720)]:
            value=copy.deepcopy(base);d=value['evidence']['document'];raw=bytearray(base64.b64decode(d['snp_report']));raw[offset]^=1;d['snp_report']=b64(raw)
            cases.append(('cpu-'+name,value,original))
        for field in ['tls_certificate','gpu_evidence']:
            value=copy.deepcopy(base);d=value['evidence']['document']
            if field=='tls_certificate':d[field]=b64(b'other certificate')
            else:d[field][0]['evidence']=b64(b'other GPU report')
            cases.append(('substitute-'+field,value,original))
        for field in ['vcek','chain','crl']:
            value=copy.deepcopy(base);value['evidence']['document']['amd_collateral'][field]=b64(b'forged')
            cases.append(('forged-'+field,value,original))
        for field,new in [('dbgstat','enabled'),('secboot',False),('measres','failure'),('x-nvidia-gpu-driver-rim-signature-verified',False),('x-nvidia-attestation-warning',['warning'])]:
            cases.append(('gpu-'+field,copy.deepcopy(base),bundle({**claims,field:new})))
        bad=copy.deepcopy(claims);bad['x-nvidia-gpu-driver-rim-cert-chain']['x-nvidia-cert-ocsp-response-valid']=False
        cases.append(('gpu-stale-revocation',copy.deepcopy(base),bundle(bad)))
        cases.append(('gpu-v2-downgrade',copy.deepcopy(base),bundle(overall_changes={'x-nvidia-ver':'2.0'})))
        value=copy.deepcopy(base);value['context']['challenge']='ff'*32;cases.append(('nonce',value,original))
        value=copy.deepcopy(base);value['context']['origin']='https://other.test';cases.append(('origin',value,original))
        value=copy.deepcopy(base);value['context']['model_manifest']='ff'*32;cases.append(('model',value,original))
        value=copy.deepcopy(base);value['evidence']['document']['verified']=True;cases.append(('provider-boolean',value,original))
        value=copy.deepcopy(base);value['evidence']['identity']=sign_document({**fixture['statement'],'expires_at':base['context']['now']-1},fixture['identity'],'axiom-pool-identity-v1');cases.append(('identity-expiry',value,original))
        # AMD production collateral uses RSA-PSS CAs and a P384 VCEK. Keep a
        # positive case for that chain as well as the small EC synthetic chain.
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.x509.oid import NameOID
        from datetime import datetime, timedelta, timezone
        from axiom_direct.strict import sha256, canonical
        from axiom_direct.release import MANIFEST_DOMAIN
        root_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        ask_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        root_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'synthetic-rsa-ark')])
        ask_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'synthetic-rsa-ask')])
        instant=datetime.now(timezone.utc)
        pss=padding.PSS(mgf=padding.MGF1(hashes.SHA384()),salt_length=48)
        def certificate(subject,issuer,key,serial,ca):
            return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key)
                .serial_number(serial).not_valid_before(instant-timedelta(hours=1)).not_valid_after(instant+timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=ca,path_length=None),True))
        root=certificate(root_name,root_name,root_key.public_key(),1,True).sign(root_key,hashes.SHA384(),rsa_padding=pss)
        ask=certificate(ask_name,root_name,ask_key.public_key(),2,True).sign(root_key,hashes.SHA384(),rsa_padding=pss)
        leaf=x509.load_der_x509_certificate(cpu['vcek'])
        builder=certificate(leaf.subject,ask_name,leaf.public_key(),3,False)
        for ext in leaf.extensions:
            if not isinstance(ext.value,x509.BasicConstraints):builder=builder.add_extension(ext.value,ext.critical)
        leaf=builder.sign(ask_key,hashes.SHA384(),rsa_padding=pss)
        crl=(x509.CertificateRevocationListBuilder().issuer_name(root_name)
             .last_update(instant-timedelta(minutes=1)).next_update(instant+timedelta(days=1))
             .sign(root_key,hashes.SHA384(),rsa_padding=pss))
        value=copy.deepcopy(base)
        value['evidence']['document']['amd_collateral']={
            'vcek':b64(leaf.public_bytes(serialization.Encoding.DER)),
            'chain':b64(ask.public_bytes(serialization.Encoding.PEM)+root.public_bytes(serialization.Encoding.PEM)),
            'crl':b64(crl.public_bytes(serialization.Encoding.DER))}
        value['evidence']['policy']=sign_document({**fixture['policy'],'amd':{
            **cpu['policy'],'root_sha256':root.fingerprint(hashes.SHA256()).hex()}},fixture['publisher'],POLICY_DOMAIN)
        cases.append(('valid-rsa-pss-amd-chain',value,original))
        for name,change in [('untrusted-build',lambda m:m['build'].update(kind='provider-assertion')),
                            ('unpinned-os',lambda m:m['build'].update(base_image='ubuntu:latest')),
                            ('unsupported-capability',lambda m:m.update(capabilities=['chat','execute_code'])),
                            ('unaligned-rootfs',lambda m:m['rootfs'].update(data_bytes=4097))]:
            value=copy.deepcopy(base);e=value['evidence'];w=e['document']['worker']
            manifest=json.loads(base64.urlsafe_b64decode(e['manifest']['payload']+'='*(-len(e['manifest']['payload'])%4)))
            change(manifest);w['deployment_digest']=sha256(canonical(manifest))
            e['manifest']=sign_document(manifest,fixture['publisher'],MANIFEST_DOMAIN)
            e['policy']=sign_document({**fixture['policy'],'releases':[{'deployment_digest':w['deployment_digest'],'measurement':'55'*48}]},fixture['publisher'],POLICY_DOMAIN)
            e['identity']=sign_document({**fixture['statement'],'worker':w},fixture['identity'],'axiom-pool-identity-v1')
            d=e['document'];d['snp_report']=b64(cpu['report'](data=report_data(value['context']['challenge'],w,d['gpu_evidence'],d['tls_certificate'])))
            cases.append((name,value,original))
        # Match the original appraisal through injected, signed vendor responses.
        import python_reference_verifier as verifier_module
        from axiom_direct.nvidia import verify_bundle
        output_cases=[]
        for name,value,verdict in cases:
            async def appraise(_evidence,nonce,anchors):
                return verify_bundle(verdict,jwks,anchors,nonce,value['context']['now'])
            patch.setattr(verifier_module,'appraise_gpu',appraise)
            try:
                expected=await verify(value)
            except Exception:
                expected=None
            output_cases.append({'name':name,'input':value,'bundle':verdict,'expected':expected})
        required={'valid','vision-tools','permanent-policy','crl-short-expiry','valid-rsa-pss-amd-chain'}
        assert {c['name'] for c in output_cases if c['expected'] is not None}==required, 'required valid corpus cases must remain positive'
        output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps({'schema':1,'now':base['context']['now'],'jwks':jwks,'cases':output_cases},separators=(',',':'))+'\n')
        print(json.dumps({'cases':len(output_cases),'accepted':[c['name'] for c in output_cases if c['expected'] is not None],'output':str(output)}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    asyncio.run(generate(parser.parse_args().output))
