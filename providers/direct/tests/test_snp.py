"""Synthetic manufacturer keys for rejection tests; never production evidence."""

from datetime import datetime, timedelta, timezone
import struct
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID, ObjectIdentifier

from axiom_direct.snp import TCB_OIDS, parse_report, verify_report


@pytest.fixture
def amd():
    now = datetime.now(timezone.utc)
    root_key, ask_key, leaf_key = [ec.generate_private_key(ec.SECP384R1()) for _ in range(3)]
    def name(n): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'synthetic-'+n)])
    root_name, ask_name = name('ark'), name('ask')
    def builder(subject, issuer, key, ca, serial):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
            .serial_number(serial).not_valid_before(now-timedelta(hours=1)).not_valid_after(now+timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True))
    root = builder(root_name,root_name,root_key,True,1).sign(root_key,hashes.SHA384())
    ask = builder(ask_name,root_name,ask_key,True,2).sign(root_key,hashes.SHA384())
    tcb = dict(fmc=1,bootloader=3,tee=2,snp=6,microcode=98)
    chip = b'\x22'*8
    leaf = builder(name('vcek'),ask_name,leaf_key,False,3)
    for oid,value in [('1.3.6.1.4.1.3704.1.2',b'\x16\x05Turin'),('1.3.6.1.4.1.3704.1.4',chip)]:
        leaf=leaf.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(oid),value),critical=False)
    for field,oid in TCB_OIDS.items():
        leaf=leaf.add_extension(x509.UnrecognizedExtension(ObjectIdentifier('1.3.6.1.4.1.3704.1.3.'+str(oid)),
            bytes((2,1,tcb[field]))),critical=False)
    leaf=leaf.sign(ask_key,hashes.SHA384())
    def crl(revoked=False,stale=False,ttl=86400):
        b=x509.CertificateRevocationListBuilder().issuer_name(root_name)
        b=b.last_update(now-timedelta(days=2) if stale else now-timedelta(minutes=1))
        b=b.next_update(now-timedelta(days=1) if stale else now+timedelta(seconds=ttl))
        if revoked:
            b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(2)
                .revocation_date(now-timedelta(hours=1)).build())
        return b.sign(root_key,hashes.SHA384()).public_bytes(serialization.Encoding.DER)
    def report(data=b'\x44'*64,policy=0x30000,measurement=b'\x55'*48,mutate=None):
        raw=bytearray(1184)
        struct.pack_into('<I',raw,0,5)
        struct.pack_into('<Q',raw,8,policy)
        struct.pack_into('<I',raw,52,1)
        struct.pack_into('<Q',raw,64,1<<5)
        for offset in (56,384,480,496): raw[offset:offset+8]=bytes((1,3,2,6,0,0,0,98))
        raw[80:144],raw[144:192]=data,measurement
        raw[392:395]=bytes((26,2,1))
        raw[416:424]=chip
        # Fixture-only mutation before signing keeps policy negatives independent
        # of the signature check. The private VCEK key never leaves this closure.
        if mutate is not None: mutate(raw)
        r,s=utils.decode_dss_signature(leaf_key.sign(bytes(raw[:672]),ec.ECDSA(hashes.SHA384())))
        raw[672:744],raw[744:816]=r.to_bytes(72,'little'),s.to_bytes(72,'little')
        return bytes(raw)
    policy={'product':'Turin','root_sha256':root.fingerprint(hashes.SHA256()).hex(),'minimum_tcb':tcb}
    return {'report':report,'policy':policy,'vcek':leaf.public_bytes(serialization.Encoding.DER),
            'chain':ask.public_bytes(serialization.Encoding.PEM)+root.public_bytes(serialization.Encoding.PEM),
            'crl':crl,'now':int(time.time())}


def verify(amd,report=None,policy=None,crl=None,data=b'\x44'*64):
    return verify_report(report or amd['report'](),data,policy or amd['policy'],amd['vcek'],amd['chain'],
                         crl or amd['crl'](),amd['now'])


def test_valid_signed_turin_report_extensions_chain_crl_and_tcb(amd):
    assert verify(amd)['measurement']=='55'*48


@pytest.mark.parametrize('bit',[18,19,21])
def test_even_valid_vendor_signature_cannot_enable_debug_migration_or_cxl(amd,bit):
    with pytest.raises(ValueError): verify(amd,report=amd['report'](policy=0x30000|(1<<bit)))


def test_nonce_key_or_device_hash_substitution_fails(amd):
    with pytest.raises(ValueError,match='binding mismatch'): verify(amd,data=b'\x45'*64)
    altered=bytearray(amd['report']()); altered[144]^=1
    with pytest.raises(Exception): verify(amd,report=bytes(altered))


def test_revoked_or_stale_collateral_is_rejected(amd):
    with pytest.raises(ValueError,match='revoked'): verify(amd,crl=amd['crl'](revoked=True))
    with pytest.raises(ValueError,match='stale'): verify(amd,crl=amd['crl'](stale=True))


def test_root_and_minimum_firmware_are_installed_policy(amd):
    with pytest.raises(ValueError,match='root'): verify(amd,policy={**amd['policy'],'root_sha256':'00'*32})
    p={**amd['policy'],'minimum_tcb':{**amd['policy']['minimum_tcb'],'microcode':99}}
    with pytest.raises(ValueError,match='minimum TCB'): verify(amd,policy=p)


def test_tcb_downgrade_or_unsigned_report_layout_rejected(amd):
    raw=bytearray(amd['report']()); raw[496]=0
    with pytest.raises(ValueError,match='TCB mismatch'): parse_report(bytes(raw))
    raw=bytearray(amd['report']()); raw[72]=4
    with pytest.raises(ValueError,match='VCEK'): parse_report(bytes(raw))
    with pytest.raises(ValueError): parse_report(amd['report']()[:-1])
    raw=bytearray(amd['report']()); raw[64]=0
    with pytest.raises(ValueError,match='alias check'): parse_report(bytes(raw))


@pytest.mark.parametrize('bad_crl', [None, 'stale', 'revoked'])
async def test_public_collateral_retry_preserves_full_appraisal(amd, monkeypatch, bad_crl):
    import asyncio
    import httpx
    from axiom_direct.snp import appraise
    counts = {}
    async def no_wait(_): pass
    monkeypatch.setattr(asyncio, 'sleep', no_wait)
    def vendor(request):
        path = request.url.path.rsplit('/', 1)[-1]
        counts[path] = counts.get(path, 0) + 1
        if counts[path] == 1:
            return httpx.Response(429, headers={'retry-after': '1'})
        body = {'22'*8: amd['vcek'], 'cert_chain': amd['chain'],
                'crl': amd['crl'](stale=bad_crl == 'stale', revoked=bad_crl == 'revoked')}[path]
        return httpx.Response(200, content=body)
    async with httpx.AsyncClient(transport=httpx.MockTransport(vendor)) as http:
        if bad_crl:
            with pytest.raises(ValueError, match=bad_crl):
                await appraise(amd['report'](), b'\x44'*64, amd['policy'], amd['now'], http)
        else:
            result = await appraise(amd['report'](), b'\x44'*64, amd['policy'], amd['now'], http)
            assert result['measurement'] == '55'*48
    assert set(counts.values()) == {2}


@pytest.mark.parametrize('status, attempts', [(429, 4), (503, 4), (403, 1)])
async def test_public_collateral_unavailability_is_bounded(amd, monkeypatch, status, attempts):
    import asyncio
    import httpx
    from axiom_direct.snp import appraise
    requests = []
    async def no_wait(_): pass
    monkeypatch.setattr(asyncio, 'sleep', no_wait)
    def vendor(request):
        requests.append(request.url.path)
        return httpx.Response(status)
    async with httpx.AsyncClient(transport=httpx.MockTransport(vendor)) as http:
        with pytest.raises(ValueError, match='AMD collateral unavailable'):
            await appraise(amd['report'](), b'\x44'*64, amd['policy'], amd['now'], http)
    from collections import Counter
    assert set(Counter(requests).values()) == {attempts}
