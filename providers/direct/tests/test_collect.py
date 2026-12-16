import base64
import pytest
from axiom_direct import collect


class Nvml:
    cec_present=0
    environment,feature,devtools=2,1,0
    def nvmlInit_v2(self): return 0
    def nvmlShutdown(self): return 0
    def nvmlSystemGetConfComputeSettings(self,p):
        assert p._obj.version==0x1000014
        p._obj.environment=self.environment; p._obj.feature=self.feature; p._obj.devtools=self.devtools
        return 0
    def nvmlDeviceGetCount_v2(self,p): p._obj.value=1; return 0
    def nvmlDeviceGetHandleByIndex_v2(self,i,p): p._obj.value=1; return 0
    def nvmlDeviceGetArchitecture(self,d,p): p._obj.value=10; return 0
    def nvmlDeviceGetConfComputeGpuCertificate(self,d,p):
        p._obj.attestation_size=1; p._obj.attestation[0]=42; return 0
    def nvmlDeviceGetConfComputeGpuAttestationReport(self,d,p):
        p._obj.size=1; p._obj.report[0]=43
        p._obj.cec_present=self.cec_present; p._obj.cec_size=4096
        return 0


def test_absent_cec_capacity_is_ignored_but_unhandled_present_cec_rejected(monkeypatch):
    nvml=Nvml()
    monkeypatch.setattr(collect.c,'CDLL',lambda name:nvml)
    result=collect.gpu_evidence('ab'*32)
    assert result==[{'arch':'BLACKWELL','evidence':base64.b64encode(b'+').decode(),
                    'certificate':base64.b64encode(b'*').decode()}]
    nvml.cec_present=1
    with pytest.raises(ValueError,match='report layout'): collect.gpu_evidence('ab'*32)


@pytest.mark.parametrize('field,value',[('environment',0),('environment',1),('environment',3),('feature',0),('devtools',1)])
def test_nonproduction_or_unprotected_gpu_cannot_produce_bound_evidence(monkeypatch,field,value):
    nvml=Nvml(); setattr(nvml,field,value)
    monkeypatch.setattr(collect.c,'CDLL',lambda name:nvml)
    with pytest.raises(ValueError,match='production GPU confidential'): collect.gpu_evidence('ab'*32)
