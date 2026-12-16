import importlib.util
import json
from pathlib import Path
import sys

import httpx
import pytest


@pytest.fixture
def control():
    path=Path(__file__).resolve().parents[3]/'scripts/verda_instance.py'
    spec=importlib.util.spec_from_file_location('verda_instance',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def env_file(tmp_path):
    path=tmp_path/'private.env'
    path.write_text('VERDA_CLIENT_ID=test-client\nVERDA_CLIENT_SECRET=test-secret\n')
    path.chmod(0o600)
    return path


def test_credentials_require_private_regular_file(control,tmp_path):
    path=env_file(tmp_path)
    assert control.credentials(path)['VERDA_CLIENT_ID']=='test-client'
    link=tmp_path/'linked.env';link.symlink_to(path)
    with pytest.raises(ValueError):control.credentials(link)
    path.chmod(0o644)
    with pytest.raises(ValueError):control.credentials(path)


def test_target_must_be_exact_and_unique(control):
    row={'id':'00000000-0000-4000-8000-000000000001','ip':'203.0.113.11'}
    assert control.select_instance([row],'203.0.113.11')==row
    with pytest.raises(ValueError):control.select_instance([row],'203.0.113.12')
    with pytest.raises(ValueError):control.select_instance([row,row],'203.0.113.11')


def test_ambiguous_power_action_is_never_replayed(control,tmp_path,monkeypatch):
    events=[]
    def respond(request):
        assert request.url.host=='api.verda.com'
        events.append((request.method,request.url.path))
        if request.url.path.endswith('/oauth2/token'):
            return httpx.Response(200,json={'access_token':'test-bearer-token'})
        assert request.headers['Authorization']=='Bearer test-bearer-token'
        if request.method=='GET':
            return httpx.Response(200,json=[{
                'id':'00000000-0000-4000-8000-000000000001','ip':'203.0.113.11','status':'offline'}])
        assert json.loads(request.content)=={'action':'start','id':'00000000-0000-4000-8000-000000000001'}
        return httpx.Response(503,json={'error':'test-secret'})
    original=httpx.Client
    monkeypatch.setattr(control.httpx,'Client',lambda **kwargs:
        original(transport=httpx.MockTransport(respond),**kwargs))
    monkeypatch.setattr(sys,'argv',['verda_instance.py','start','--env-file',str(env_file(tmp_path)),
        '--ip','203.0.113.11'])
    with pytest.raises(RuntimeError) as error:control.main()
    assert 'test-secret' not in str(error.value) and 'test-bearer-token' not in str(error.value)
    assert sum(method=='PUT' for method,path in events)==1
