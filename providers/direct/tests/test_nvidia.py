import base64
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import time

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

from axiom_direct.nvidia import NRAS, appraise, verify_bundle
from axiom_direct.wire import canonical


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@pytest.fixture
def vendor():
    # Synthetic CA only in tests. No production verifier accepts this anchor
    # unless the trusted caller explicitly installs it in its local policy.
    root_key, leaf_key = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic-nvidia-test-root")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic-test-signer")])
    now = datetime.now(timezone.utc)
    def cert(subject, issuer, public, ca, serial):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public)
                .serial_number(serial).not_valid_before(now - timedelta(hours=1))
                .not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
                .sign(root_key, hashes.SHA384()))
    root = cert(root_name, root_name, root_key.public_key(), True, 1).public_bytes(serialization.Encoding.DER)
    leaf = cert(leaf_name, root_name, leaf_key.public_key(), False, 2).public_bytes(serialization.Encoding.DER)
    jwks = {"keys": [{"kid": "test-key", "x5c": [base64.b64encode(c).decode() for c in (leaf, root)]}]}
    anchors = [hashlib.sha256(root).hexdigest()]
    nonce = "ab" * 32
    epoch = int(time.time())
    base = {"iss": NRAS, "eat_nonce": nonce, "iat": epoch, "exp": epoch + 120}
    def sign(claims):
        prefix = b64(canonical({"alg": "ES384", "kid": "test-key"})) + "." + b64(canonical(claims))
        r, s = utils.decode_dss_signature(leaf_key.sign(prefix.encode(), ec.ECDSA(hashes.SHA384())))
        return prefix + "." + b64(r.to_bytes(48, "big") + s.to_bytes(48, "big"))
    gpu = {**base, "secboot": True, "dbgstat": "disabled", "measres": "success"}
    for name in ("x-nvidia-gpu-attestation-report-parsed", "x-nvidia-gpu-attestation-report-signature-verified",
                 "x-nvidia-gpu-attestation-report-nonce-match", "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
                 "x-nvidia-gpu-driver-rim-signature-verified", "x-nvidia-gpu-vbios-rim-signature-verified"):
        gpu[name] = True
    for name in ("x-nvidia-gpu-attestation-report-cert-chain", "x-nvidia-gpu-driver-rim-cert-chain", "x-nvidia-gpu-vbios-rim-cert-chain"):
        gpu[name] = {"x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "good",
                     "x-nvidia-cert-ocsp-nonce-matches": True, "x-nvidia-cert-ocsp-response-valid": True}
    def bundle(claims=None, overall_changes=None):
        detached = sign(gpu if claims is None else claims)
        overall = {**base, "x-nvidia-ver": "3.0", "x-nvidia-overall-att-result": True,
                   "submods": {"gpu0": ["DIGEST", ["SHA-256", hashlib.sha256(detached.encode()).hexdigest()]]}}
        overall.update(overall_changes or {})
        return [["JWT", sign(overall)], {"gpu0": detached}]
    return jwks, anchors, nonce, epoch, gpu, bundle


def test_valid_overall_and_detached_vendor_signatures(vendor):
    jwks, anchors, nonce, now, _, bundle = vendor
    assert verify_bundle(bundle(), jwks, anchors, nonce, now) == now + 120
    for wrong_anchors, wrong_nonce, wrong_now in ((["00" * 32], nonce, now), (anchors, "cd" * 32, now), (anchors, nonce, now + 121)):
        with pytest.raises(ValueError):
            verify_bundle(bundle(), jwks, wrong_anchors, wrong_nonce, wrong_now)


@pytest.mark.parametrize("field,value", [
    ("dbgstat", "enabled"), ("secboot", False), ("measres", "failure"),
    ("x-nvidia-gpu-driver-rim-signature-verified", False),
    ("x-nvidia-attestation-warning", ["warning"]),
    ("x-nvidia-error-details", {"error": True}),
])
def test_strict_gpu_claims_even_with_valid_vendor_signature(vendor, field, value):
    jwks, anchors, nonce, now, gpu, bundle = vendor
    with pytest.raises(ValueError):
        verify_bundle(bundle({**gpu, field: value}), jwks, anchors, nonce, now)


def test_detached_token_substitution_and_stale_revocation(vendor):
    jwks, anchors, nonce, now, gpu, bundle = vendor
    original, swapped = bundle(), bundle({**gpu, "dbgstat": "enabled"})
    with pytest.raises(ValueError):
        verify_bundle([original[0], swapped[1]], jwks, anchors, nonce, now)
    stale = copy.deepcopy(gpu)
    stale["x-nvidia-gpu-driver-rim-cert-chain"]["x-nvidia-cert-ocsp-response-valid"] = False
    with pytest.raises(ValueError):
        verify_bundle(bundle(stale), jwks, anchors, nonce, now)


def test_signed_claims_downgrade_cannot_replace_granular_revocation_policy(vendor):
    jwks, anchors, nonce, now, _, bundle = vendor
    with pytest.raises(ValueError, match="overall appraisal failed"):
        verify_bundle(bundle(overall_changes={"x-nvidia-ver": "2.0"}), jwks, anchors, nonce, now)


async def test_remote_appraisal_uses_v4_api_with_strict_v3_claims(monkeypatch, vendor):
    jwks, anchors, nonce, now, _, bundle = vendor
    calls = []
    def handle(request):
        calls.append(str(request.url))
        assert "authorization" not in request.headers
        if request.method == "GET":
            assert str(request.url) == NRAS + "/.well-known/jwks.json"
            return httpx.Response(200, json=jwks)
        assert str(request.url) == NRAS + "/v4/attest/gpu"
        from axiom_direct.wire import decode_json
        payload = decode_json(request.content)
        assert payload == {"nonce": nonce, "arch": "BLACKWELL", "claims_version": "3.0",
                           "evidence_list": [{"evidence": "synthetic", "certificate": "synthetic"}]}
        return httpx.Response(200, json=bundle())
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs:
                        original(transport=httpx.MockTransport(handle), **kwargs))
    assert await appraise([{"arch": "BLACKWELL", "evidence": "synthetic", "certificate": "synthetic"}],
                         nonce, anchors) == now + 120
    assert len(calls) == 2
