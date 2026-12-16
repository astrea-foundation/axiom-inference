"""End-to-end signed synthetic CPU/GPU evidence; all network traffic mocked."""
import base64
import copy
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from test_snp import amd
from test_nvidia import vendor
from axiom_direct.collect import report_data
from axiom_direct.release import MANIFEST_DOMAIN, POLICY_DOMAIN, policy_expiration, verify_release, capabilities
from axiom_direct.runtime import tls_context
from axiom_direct.strict import canonical, sha256, sign_document
from python_reference_verifier import verify


def vision_release(complete, amd, rebind_cpu=True, features=None):
    value = copy.deepcopy(complete['input'])
    evidence = value['evidence']
    encoded = evidence['manifest']['payload']
    manifest = json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
    manifest['capabilities'] = features or ['chat', 'image', 'vision']
    worker = evidence['document']['worker']
    worker['deployment_digest'] = sha256(canonical(manifest))
    evidence['manifest'] = sign_document(manifest, complete['publisher'], MANIFEST_DOMAIN)
    policy = {**complete['policy'], 'releases': [{'deployment_digest': worker['deployment_digest'], 'measurement': '55'*48}]}
    evidence['policy'] = sign_document(policy, complete['publisher'], POLICY_DOMAIN)
    evidence['identity'] = sign_document({**complete['statement'], 'worker': worker}, complete['identity'], 'axiom-pool-identity-v1')
    if rebind_cpu:
        doc = evidence['document']
        report = amd['report'](data=report_data(value['context']['challenge'], worker, doc['gpu_evidence'], doc['tls_certificate']))
        doc['snp_report'] = base64.b64encode(report).decode()
    return value


async def test_vision_requires_signed_release_and_exact_cpu_workload_binding(complete, amd):
    accepted = await verify(vision_release(complete, amd))
    assert accepted['capabilities'] == ['chat', 'image', 'vision']
    with pytest.raises(ValueError, match='binding mismatch'):
        await verify(vision_release(complete, amd, rebind_cpu=False))
    value = copy.deepcopy(complete['input'])
    encoded = value['evidence']['manifest']['payload']
    manifest = json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
    manifest['capabilities'] = ['chat', 'image', 'vision']
    value['evidence']['manifest']['payload'] = base64.urlsafe_b64encode(canonical(manifest)).decode().rstrip('=')
    with pytest.raises(Exception):
        await verify(value)


async def test_tools_require_a_new_signed_cpu_bound_release(complete, amd):
    features = ['chat', 'image', 'tools', 'vision']
    result = await verify(vision_release(complete, amd, features=features))
    assert result['capabilities'] == features
    with pytest.raises(ValueError, match='binding mismatch'):
        await verify(vision_release(complete, amd, rebind_cpu=False, features=features))
    legacy = await verify(complete['input'])
    assert 'tools' not in legacy['capabilities']


@pytest.mark.parametrize('value', [['chat', 'vision', 'vision'], ['chat', 'execute_code'], [False], ['chat', {}]])
def test_unknown_or_ambiguous_signed_capabilities_fail(value):
    with pytest.raises(ValueError):
        capabilities({'capabilities': value})


async def test_legacy_signed_release_does_not_authorize_vision(complete):
    result = await verify(complete['input'])
    assert result['capabilities'] == ['chat', 'image']


@pytest.fixture
def complete(amd,vendor,tmp_path,monkeypatch):
    jwks,nvidia_roots,nonce,now,_,bundle=vendor
    publisher=Ed25519PrivateKey.generate()
    identity=Ed25519PrivateKey.generate()
    manifest={'schema':MANIFEST_DOMAIN,'generation':1,'worker_id':'11'*16,'origin':'https://worker.test',
        'model_manifest':'33'*32,'rootfs':{'root_hash':'44'*32,'salt':'55'*32,'data_bytes':4096},
        'source_sha256':'66'*32,'engine_config_sha256':'77'*32,
        'build':{'kind':'local-oci','base_image':'docker.io/library/ubuntu@sha256:'+'88'*32,
            'builder_image_sha256':'99'*32,'recipe_sha256':'aa'*32},
        'boot':{'firmware_sha256':'88'*32,'kernel_sha256':'99'*32,'vcpus':30,'vcpu_sig':0xb00f00,'guest_features':1}}
    worker={'worker_id':manifest['worker_id'],'boot_id':'22'*32,
        'encryption_key':X25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
        'identity_key':identity.public_key().public_bytes_raw().hex(),'model_manifest':manifest['model_manifest'],
        'logical_origin':manifest['origin'],'evidence_profile':'axiom-snp-nvidia-v1',
        'deployment_digest':sha256(canonical(manifest))}
    policy={'schema':POLICY_DOMAIN,'sequence':7,'issued_at':now,'expires_at':now+600,'minimum_generation':1,
        'releases':[{'deployment_digest':worker['deployment_digest'],'measurement':'55'*48}],
        'revoked_deployments':[],'amd':amd['policy'],'nvidia_anchors':nvidia_roots}
    gpu=[{'arch':'BLACKWELL','evidence':base64.b64encode(b'synthetic gpu').decode(),
          'certificate':base64.b64encode(b'synthetic cert').decode()}]
    tls_context(manifest['origin'],tmp_path)
    tls=base64.b64encode((tmp_path/'tls-certificate.der').read_bytes()).decode()
    report=amd['report'](data=report_data(nonce,worker,gpu,tls))
    statement={'worker':worker,'challenge':nonce,'issued_at':now,'expires_at':now+240}
    evidence={'protocol':'axiom-pool-e2ee-v1','challenge':nonce,
        'identity':sign_document(statement,identity,'axiom-pool-identity-v1'),
        'document':{'profile':'axiom-snp-nvidia-v1','challenge':nonce,'worker':worker,'gpu_evidence':gpu,
            'tls_certificate':tls,'snp_report':base64.b64encode(report).decode(),
            'amd_collateral':{key:base64.b64encode(raw).decode() for key,raw in
                [('vcek',amd['vcek']),('chain',amd['chain']),('crl',amd['crl']())]}},
        'manifest':sign_document(manifest,publisher,MANIFEST_DOMAIN),'policy':sign_document(policy,publisher,POLICY_DOMAIN)}
    context={'challenge':nonce,'origin':worker['logical_origin'],'publisher_key':publisher.public_key().public_bytes_raw().hex(),
        'model_manifest':worker['model_manifest'],'now':now,'minimum_policy_sequence':7}
    calls=[]
    def handle(request):
        calls.append(request.url)
        assert request.url.scheme=='https'
        assert request.url.host in ('kdsintf.amd.com','nras.attestation.nvidia.com')
        if request.url.host=='kdsintf.amd.com':
            if request.url.path.endswith('cert_chain'): return httpx.Response(200,content=amd['chain'])
            if request.url.path.endswith('/crl'): return httpx.Response(200,content=amd['crl']())
            assert dict(request.url.params)=={'fmcSPL':'1','blSPL':'3','teeSPL':'2','snpSPL':'6','ucodeSPL':'98'}
            return httpx.Response(200,content=amd['vcek'])
        if request.method=='GET': return httpx.Response(200,json=jwks)
        assert request.url.path=='/v4/attest/gpu'
        return httpx.Response(200,json=bundle())
    original=httpx.AsyncClient
    monkeypatch.setattr(httpx,'AsyncClient',lambda **kwargs:original(transport=httpx.MockTransport(handle),**kwargs))
    return {'input':{'evidence':evidence,'context':context,'nvidia':[]},'publisher':publisher,'identity':identity,
            'statement':statement,'policy':policy,'calls':calls}


async def test_full_independent_cpu_gpu_workload_key_and_tls_appraisal(complete):
    result=await verify(complete['input'])
    assert result['worker']==complete['statement']['worker']
    assert result['policy_sequence']==7 and result['generation']==1
    assert result['expires_at']>int(time.time())
    assert len(complete['calls'])==2
    assert all(url.host=='nras.attestation.nvidia.com' for url in complete['calls'])


async def test_permanent_policy_keeps_fresh_proof_deadline(complete):
    value=copy.deepcopy(complete['input'])
    policy={**complete['policy'],'issued_at':complete['policy']['issued_at']-10*365*86400,'expires_at':None}
    value['evidence']['policy']=sign_document(policy,complete['publisher'],POLICY_DOMAIN)
    result=await verify(value)
    assert int(time.time()) < result['expires_at'] <= value['context']['now']+240
    value['evidence']['identity']=sign_document(
        {**complete['statement'],'expires_at':int(time.time())-1},complete['identity'],'axiom-pool-identity-v1')
    with pytest.raises(ValueError,match='expired worker identity'):
        await verify(value)


def test_permanent_approval_remains_valid_without_calendar_renewal(complete):
    value=complete['input']; policy={**complete['policy'],'expires_at':None}
    signed=sign_document(policy,complete['publisher'],POLICY_DOMAIN)
    verify_release(value['evidence']['manifest'],signed,value['context']['publisher_key'],
        complete['statement']['worker'],value['context']['now']+30*365*86400,7)


@pytest.mark.parametrize('change',[
    {'sequence':6}, {'minimum_generation':2}, {'revoked':True}, {'future_issue':True},
    {'expires_at':False}, {'expires_at':0}, {'omit_expiry':True},
])
async def test_permanent_policy_keeps_all_other_approval_checks(complete,change):
    value=copy.deepcopy(complete['input']); policy={**complete['policy'],'expires_at':None}
    if change.get('revoked'):
        policy['revoked_deployments']=[complete['statement']['worker']['deployment_digest']]
    elif change.get('future_issue'):
        policy['issued_at']=value['context']['now']+3600
    elif change.get('omit_expiry'):
        policy.pop('expires_at')
    else:
        policy.update(change)
    value['evidence']['policy']=sign_document(policy,complete['publisher'],POLICY_DOMAIN)
    with pytest.raises(ValueError): await verify(value)


def test_explicit_permanent_policy_creation_and_timed_bounds():
    assert policy_expiration(1000,0) is None
    assert policy_expiration(1000,300)==1300
    assert policy_expiration(1000,604800)==605800
    for invalid in [-1,1,299,604801,False,None]:
        with pytest.raises(ValueError): policy_expiration(1000,invalid)


@pytest.mark.parametrize('field',['encryption_key','boot_id','identity_key'])
async def test_worker_key_or_boot_substitution_cannot_reuse_cpu_report(complete,field):
    value=copy.deepcopy(complete['input'])
    worker=value['evidence']['document']['worker']
    if field=='identity_key':
        key=Ed25519PrivateKey.generate(); worker[field]=key.public_key().public_bytes_raw().hex()
    else:
        key=complete['identity']; worker[field]='ff'*32
    statement={**complete['statement'],'worker':worker}
    value['evidence']['identity']=sign_document(statement,key,'axiom-pool-identity-v1')
    with pytest.raises(ValueError,match='binding mismatch'): await verify(value)


@pytest.mark.parametrize('field',['gpu','tls','challenge'])
async def test_gpu_tls_or_challenge_substitution_rejected(complete,field):
    value=copy.deepcopy(complete['input'])
    doc=value['evidence']['document']
    if field=='gpu': doc['gpu_evidence'][0]['evidence']=base64.b64encode(b'other gpu').decode()
    elif field=='tls': doc['tls_certificate']=base64.b64encode(b'other certificate').decode()
    else: value['context']['challenge']='ff'*32
    with pytest.raises(ValueError): await verify(value)


async def test_policy_rollback_unapproved_boot_and_revoked_release_rejected(complete):
    for change in [ {'sequence':6}, {'releases':[{'deployment_digest':complete['statement']['worker']['deployment_digest'],
        'measurement':'77'*48}]}, {'revoked_deployments':[complete['statement']['worker']['deployment_digest']]},
        {'expires_at':int(time.time())-1} ]:
        value=copy.deepcopy(complete['input'])
        value['evidence']['policy']=sign_document({**complete['policy'],**change},complete['publisher'],POLICY_DOMAIN)
        with pytest.raises(ValueError): await verify(value)


async def test_no_provider_boolean_missing_field_or_identity_expiry_fallback(complete):
    value=copy.deepcopy(complete['input']); value['evidence']['document']['verified']=True
    with pytest.raises(ValueError): await verify(value)
    value=copy.deepcopy(complete['input']); value['evidence']['document'].pop('tls_certificate')
    with pytest.raises(ValueError): await verify(value)
    value=copy.deepcopy(complete['input']); value['evidence']['identity']=sign_document(
        {**complete['statement'],'expires_at':int(time.time())-1},complete['identity'],'axiom-pool-identity-v1')
    with pytest.raises(ValueError): await verify(value)


@pytest.mark.parametrize('part',['vcek','chain','crl'])
async def test_supplied_manufacturer_objects_are_independently_authenticated(complete,part):
    value=copy.deepcopy(complete['input'])
    value['evidence']['document']['amd_collateral'][part]=base64.b64encode(b'forged manufacturer object').decode()
    with pytest.raises(Exception): await verify(value)


@pytest.mark.parametrize('bad',['stale','revoked'])
async def test_shared_collateral_does_not_bypass_revocation_or_crl_dates(complete,amd,bad):
    value=copy.deepcopy(complete['input'])
    value['evidence']['document']['amd_collateral']['crl']=base64.b64encode(amd['crl'](stale=bad=='stale',revoked=bad=='revoked')).decode()
    with pytest.raises(ValueError,match=bad): await verify(value)


async def test_cpu_collateral_expiration_caps_the_accepted_proof(complete,amd):
    value=copy.deepcopy(complete['input'])
    value['evidence']['document']['amd_collateral']['crl']=base64.b64encode(amd['crl'](ttl=30)).decode()
    accepted=await verify(value)
    assert accepted['expires_at']<=amd['now']+30
