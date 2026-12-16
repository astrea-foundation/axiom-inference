import importlib.util
import asyncio
from pathlib import Path
import sys

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'scripts'))
import verda_watchdog as watchdog


@pytest.mark.asyncio
async def test_liveness_consumes_fragmented_response_before_tls_shutdown():
    reader=asyncio.StreamReader()
    reader.feed_data(b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n')
    task=asyncio.create_task(watchdog._read_liveness(reader))
    await asyncio.sleep(0)
    assert not task.done(), 'A status line must not leave TLS response bytes unread'
    reader.feed_data(b'{"ok":true}')
    await asyncio.sleep(0)
    assert not task.done()
    reader.feed_eof()
    assert await task is True
    assert reader.at_eof()


@pytest.mark.asyncio
async def test_liveness_rejects_oversized_response_without_waiting_for_eof():
    reader=asyncio.StreamReader()
    reader.feed_data(b'HTTP/1.1 200 OK\r\n'+b'x'*(16*1024+1))
    assert await watchdog._read_liveness(reader) is False


@pytest.mark.asyncio
@pytest.mark.parametrize('status',[b'HTTP/1.1 503 Service Unavailable\r\n',b''])
async def test_liveness_rejects_missing_or_unsuccessful_status(status):
    reader=asyncio.StreamReader()
    reader.feed_data(status)
    reader.feed_eof()
    assert await watchdog._read_liveness(reader) is False


def test_startup_grace_and_consecutive_failure_threshold():
    state={'phase':'starting','since':100}
    assert watchdog.decide(state,1100,'running','unavailable') is None
    assert watchdog.decide(state,1200,'running','healthy') is None
    for now in (1201,1231): assert watchdog.decide(state,now,'running','unavailable') is None
    assert watchdog.decide(state,1261,'running','unavailable')=='shutdown'
    assert state['phase']=='stopping'


@pytest.mark.parametrize('seconds',[2700,9000,watchdog.MAX_STARTUP_GRACE_SECONDS])
def test_cold_media_boot_gets_its_configured_grace(tmp_path,monkeypatch,seconds):
    watchdog.atomic(tmp_path/'state.json',{'phase':'starting','since':100,'last_action':'start'})
    monkeypatch.setattr(watchdog,'probe',lambda config: unavailable())
    actions=[]
    class Cloud:
        def status(self): return 'running'
        def action(self,action): actions.append(action)
    config={'startup_grace_seconds':seconds}
    cloud=Cloud()
    deadline=100+seconds
    for now in (1310,1340,1370,deadline-1,deadline,deadline+30):
        assert watchdog.tick(cloud,config,tmp_path,now)=='unavailable'
    assert not actions
    assert watchdog.tick(cloud,config,tmp_path,deadline+60)=='power-action-shutdown'
    assert actions==['shutdown']


@pytest.mark.parametrize('value',[True,0,-1,watchdog.MAX_STARTUP_GRACE_SECONDS+1,'2700'])
def test_invalid_startup_grace_is_rejected(value):
    with pytest.raises(ValueError,match='startup_grace_seconds'):
        watchdog.startup_grace_seconds({'startup_grace_seconds':value})


def test_ambiguous_shutdown_waits_for_observed_offline_without_replay():
    state={'phase':'stopping','since':100,'restarts':1}
    for now in (130,160,190): assert watchdog.decide(state,now,'running','unavailable') is None
    assert watchdog.decide(state,200,'offline','unavailable')=='start'
    assert watchdog.decide(state,230,'offline','unavailable') is None


def test_no_action_when_evidence_cannot_be_verified_or_provider_is_transitioning():
    state={'phase':'monitoring','failures':2}
    assert watchdog.decide(state,100,'running','unverified') is None
    for now in (130,160,190): assert watchdog.decide(state,now,'shutting_down','unavailable') is None


def test_restart_storm_is_bounded_and_stuck_poweroff_requires_operator():
    state={'phase':'monitoring','window':100,'restarts':3,'failures':2}
    assert watchdog.decide(state,200,'offline','unavailable') is None
    assert state['phase']=='blocked'
    state={'phase':'stopping','since':100}
    assert watchdog.decide(state,701,'running','unavailable') is None
    assert state['phase']=='blocked'


def test_maintenance_prevents_api_calls(tmp_path):
    (tmp_path/'maintenance').touch()
    class Cloud:
        def status(self): raise AssertionError('maintenance must not call provider')
    assert watchdog.tick(Cloud(),{},tmp_path,100)=='maintenance'


def test_intent_is_persisted_before_an_ambiguous_power_action(tmp_path,monkeypatch):
    watchdog.atomic(tmp_path/'state.json',{'phase':'monitoring','failures':2})
    monkeypatch.setattr(watchdog,'probe',lambda config: unavailable())
    class Cloud:
        def status(self): return 'running'
        def action(self,action):
            import json
            assert json.loads((tmp_path/'state.json').read_bytes())['phase']=='stopping'
            assert action=='shutdown'
            raise TimeoutError('synthetic secret must not be logged')
    assert watchdog.tick(Cloud(),{},tmp_path,100)=='power-action-awaiting-observation'
    assert watchdog.tick(Cloud(),{},tmp_path,130)=='unavailable'


async def unavailable(): return 'unavailable'


def test_unresponsive_vm_gets_one_force_shutdown_then_waits_for_observation():
    state={'phase':'stopping','since':100}
    assert watchdog.decide(state,221,'running','unavailable')=='force_shutdown'
    assert watchdog.decide(state,250,'running','unavailable') is None
    assert watchdog.decide(state,260,'offline','unavailable')=='start'


def test_unconfirmed_start_is_not_replayed_after_startup_grace():
    state={'phase':'starting','since':100,'last_action':'start'}
    assert watchdog.decide(state,1301,'offline','unavailable') is None
    assert state['phase']=='blocked'


def test_repeated_failed_cold_starts_are_bounded_across_the_hour_boundary():
    state={'phase':'starting','since':0,'window':0,'restarts':3,'consecutive':3,'failures':2}
    assert watchdog.decide(state,4000,'running','unavailable') is None
    assert state['phase']=='blocked'


def test_recovered_health_cancels_force_shutdown_and_resets_consecutive_failures():
    state={'phase':'stopping','since':0,'consecutive':2}
    assert watchdog.decide(state,200,'running','healthy') is None
    assert state['phase']=='monitoring' and state['consecutive']==0


@pytest.mark.asyncio
@pytest.mark.parametrize("status",[429,503])
async def test_public_attestation_overload_does_not_authorize_a_restart(monkeypatch,status):
    import httpx
    original=httpx.AsyncClient
    def respond(request):
        assert request.url.path=='/v1/attestation'
        return httpx.Response(status)
    monkeypatch.setattr(watchdog.httpx,'AsyncClient',lambda **kwargs:
        original(transport=httpx.MockTransport(respond),**kwargs))
    assert await watchdog.probe({'origin':'https://worker.invalid:8443','ip':'127.0.0.1'})=='unverified'


def test_observed_start_then_boot_failure_can_recover_without_replaying_an_unconfirmed_start():
    state={'phase':'starting','since':100,'last_action':'start','consecutive':1}
    assert watchdog.decide(state,130,'running','unavailable') is None
    assert state['started_running']
    for now in (160,190):assert watchdog.decide(state,now,'offline','unavailable') is None
    assert watchdog.decide(state,220,'offline','unavailable')=='start'
    assert state['consecutive']==2 and not state['started_running']
