#!/usr/bin/env python3
"""One measured container owns both private engines and encrypted ingress."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from urllib.request import ProxyHandler, Request, build_opener

children = []
stop = False


def shutdown(*_):
    global stop
    stop = True


def healthy(opener, url):
    try:
        with opener.open(Request(url), timeout=2) as response:
            return response.status == 200
    except Exception:
        return False


def start_child(arguments):
    children.append(subprocess.Popen(arguments, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True))


def stop_children(children):
    errors = []

    def signal_group(child, action):
        try:
            os.killpg(child.pid, action)
        except ProcessLookupError:
            pass  # The process group has already exited.
        except OSError as error:
            errors.append(error)

    # Descendants may still share a group after its leader exits.
    for child in reversed(children):
        signal_group(child, signal.SIGTERM)
    for child in children:
        try:
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                signal_group(child, signal.SIGKILL)
                child.wait(timeout=10)
        except (OSError, subprocess.SubprocessError) as error:
            errors.append(error)
    if errors:
        raise ExceptionGroup('workload teardown failed', errors)


def main():
    cfg = json.loads(os.environ['AXIOM_WORKER_CONFIG_JSON'])
    if (cfg.get('provider', 'tinfoil') != 'tinfoil' or cfg.get('fixture', False)
            or cfg['listen'] != '0.0.0.0:8005'):
        raise ValueError('production configuration required')
    for origin in ('public_origin', 'controller_origin', 'issuer'):
        if not cfg[origin].startswith('https://'):
            raise ValueError('HTTPS configuration required')
    state = Path(os.environ.get('AXIOM_WORKER_STATE_DIR', '/run/axiom-state'))
    if not state.is_dir() or (state / 'worker.boot').exists():
        raise ValueError('replace the complete VM after a worker epoch ends')
    cfg['boot_state_file'] = str(state / 'worker.boot')
    cfg['llm_origin'] = 'http://127.0.0.1:8000'
    if cfg.get('image_origin'):
        cfg['image_origin'] = 'http://127.0.0.1:8080'
    cfg['llm_model'] = 'Qwen3.8-27B-Uncensored'
    path = state / 'worker.json'
    with path.open('x') as stream:
        os.chmod(path, 0o600)
        json.dump(cfg, stream, separators=(',', ':'))
    os.environ['AXIOM_IMAGE_ENGINE_TOKEN'] = os.urandom(32).hex()
    # Engine logs may echo content. No prompt/output logs leave protected RAM.
    for script in ['start-llm.sh'] + (['start-image.sh'] if cfg.get('image_origin') else []):
        start_child(['bash', '/opt/axiom/' + script])
    opener = build_opener(ProxyHandler({}))
    endpoints = [cfg['llm_origin'] + '/health'] + (['http://127.0.0.1:8080/axiom/v1/health'] if cfg.get('image_origin') else [])
    until = time.monotonic() + 600
    while not all(healthy(opener, url) for url in endpoints):
        if stop or time.monotonic() > until or any(child.poll() is not None for child in children):
            raise RuntimeError('private engine startup failed')
        time.sleep(1)
    start_child(['/usr/local/bin/axiom-worker', str(path)])
    until = time.monotonic() + 180
    ready = False
    while not stop and all(child.poll() is None for child in children):
        current = healthy(opener, 'http://127.0.0.1:8005/healthz')
        if ready and not current:
            raise RuntimeError('worker quarantined; replace VM')
        ready |= current
        if not ready and time.monotonic() > until:
            raise RuntimeError('worker admission failed')
        time.sleep(1)
    if not stop:
        raise RuntimeError('measured workload process exited')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    code = 0
    try:
        main()
    except Exception:
        print('confidential workload unavailable; replace VM', file=sys.stderr)
        code = 1
    finally:
        stop_children(children)
    sys.exit(code)
