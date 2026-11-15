"""Run provider-traced native EC workflows on temporary HSM state."""
import collections
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time
import urllib.request


def run(directory, config, migrate=False):
    directory.mkdir(exist_ok=True)
    data = directory / 'native-data'
    data.mkdir()
    control = directory / 'ec-control'
    control.write_text('')
    trace = directory / 'ec-trace'
    trace.write_text('')
    gateway = directory / 'gateway.sock'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    pin = secrets.token_hex(16)
    token = None
    expected_public = None

    def execute(engine, selected_config, seed=False):
        nonlocal token
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        environment = dict(os.environ,
            HSM_DATA=str(data), HSM_LISTEN=f'127.0.0.1:{port}', HSM_CRYPTO_PROFILE='legacy',
            HSM_ENGINE=engine, HSM_MODULE='/opt/hsm/libhsm-gateway.so',
            HSM_GATEWAY_SOCKET=str(gateway),
            HSM_POLICY_SOCKET=str(directory / 'private' / 'policy.sock'),
            OPENSSL_CONF=str(selected_config), LD_PRELOAD='/opt/foundation/ec-provider-shim.so',
            HSM_EC_TEST_CONTROL=str(control), HSM_EC_TEST_TRACE=str(trace))
        server = subprocess.Popen(['/opt/foundation/hsm-server'], env=environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError('native_server_start_failed')
                try:
                    with opener.open(f'http://127.0.0.1:{port}/healthz', timeout=1) as response:
                        if response.status == 200:
                            break
                except OSError:
                    pass
                time.sleep(.1)
            else:
                raise RuntimeError('native_server_start_deadline')
            if token is None:
                credential = (data / 'bootstrap-admin.key').read_text().strip()
                request = urllib.request.Request(f'http://127.0.0.1:{port}/api/v1/tokens',
                    data=json.dumps({'label': 'provider-ec-fixture', 'pin': pin,
                                     'so_pin': secrets.token_hex(16)}).encode(),
                    headers={'Authorization': 'Bearer ' + credential, 'Content-Type': 'application/json'})
                with opener.open(request, timeout=30) as response:
                    token = json.load(response)['serial']
            native = subprocess.run(['python3', '/opt/foundation/native_ec.py'],
                input=json.dumps({'token': token, 'pin': pin, 'control': str(control),
                    'seed': seed, 'reuse': expected_public is not None, 'expected_public': expected_public}),
                env=dict(os.environ, OPENSSL_CONF='/dev/null', LD_PRELOAD='',
                    P11_KIT_SERVER_ADDRESS='unix:path=' + str(gateway)),
                capture_output=True, text=True, timeout=90)
            result = json.loads(native.stdout)
            result['provider_trace'] = dict(collections.Counter(trace.read_text().splitlines()))
            if native.returncode != 0:
                result['ok'] = False
            return result
        finally:
            control.write_text('')
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)

    if migrate:
        seed = execute('/opt/foundation/baseline-engine.so', '/dev/null', seed=True)
        if seed.get('ok') is not True:
            return {'ok': False, 'failure': 'baseline_seed_failed', 'seed': seed}
        expected_public = {entry['curve']: entry['public_sha256'] for entry in seed['curves']}
        trace.write_text('')
    result = execute('/opt/softhsm/lib/softhsm/libsofthsm2.so', config)
    if migrate:
        result['persisted_key_continuity'] = result.get('ok') is True
        result['baseline_public_keys'] = expected_public
    return result
