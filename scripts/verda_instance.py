#!/usr/bin/env python3
"""Control one explicitly selected Verda instance without logging credentials.

Power operations are submitted once. An accepted request is not evidence of a
successful boot; check status and then independently attest the worker.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import uuid

import httpx

API = 'https://api.verda.com/v1'


def credentials(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('credentials must be in a regular, owner-only file')
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, separator, value = line.partition('=')
        if not separator or not re.fullmatch(r'[A-Z][A-Z0-9_]*', key) or key in values:
            raise ValueError('invalid or duplicate credential field')
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        values[key] = value
    if not all(values.get(key) for key in ('VERDA_CLIENT_ID', 'VERDA_CLIENT_SECRET')):
        raise ValueError('VERDA_CLIENT_ID and VERDA_CLIENT_SECRET are required')
    return values


def request_read(client, method, path, **kwargs):
    # Only authentication and read requests are retried. Never replay a power
    # operation after a timeout or an ambiguous provider response.
    for attempt in range(3):
        response = client.request(method, API + path, **kwargs)
        if response.status_code not in (429, 500, 502, 503, 504) or attempt == 2:
            break
        time.sleep(2 ** attempt)
    if not response.is_success:
        raise RuntimeError('Verda read/authentication failed (HTTP ' + str(response.status_code) + ')')
    return response.json()


def select_instance(rows, address):
    if not isinstance(rows, list):
        raise ValueError('unexpected instance list')
    matches = [row for row in rows if row.get('ip') == address]
    if len(matches) != 1:
        raise ValueError('exactly one instance must match the requested IP')
    row = matches[0]
    if str(uuid.UUID(row['id'])) != row['id']:
        raise ValueError('canonical instance UUID required')
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['status', 'shutdown', 'start'])
    parser.add_argument('--env-file', type=Path, required=True)
    parser.add_argument('--ip', required=True, help='the exact public IP of the instance to control')
    args = parser.parse_args()
    address = str(ipaddress.ip_address(args.ip))
    secret = credentials(args.env_file)
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=30) as client:
        token = request_read(client, 'POST', '/oauth2/token', json={
            'grant_type': 'client_credentials', 'client_id': secret['VERDA_CLIENT_ID'],
            'client_secret': secret['VERDA_CLIENT_SECRET']})
        client.headers['Authorization'] = 'Bearer ' + token['access_token']
        row = select_instance(request_read(client, 'GET', '/instances'), address)
        selected = {key: row.get(key) for key in (
            'id', 'ip', 'hostname', 'status', 'instance_type', 'location', 'price_per_hour')}
        if args.action == 'status':
            print(json.dumps(selected))
            return
        response = client.put(API + '/instances', json={'action': args.action, 'id': row['id']})
        if not response.is_success or response.status_code == 207:
            raise RuntimeError('power action not confirmed (HTTP ' + str(response.status_code)
                + '); check status before trying again')
        print(json.dumps({'instance': selected['id'], 'ip': address, 'action': args.action,
            'accepted': True, 'http_status': response.status_code,
            'boot_and_attestation_verified': False}))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # All displayed validation/runtime messages are fixed strings. Network
        # exception strings and response bodies can contain sensitive data.
        message = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
        print('Verda operation failed: ' + message, file=sys.stderr)
        raise SystemExit(1)
