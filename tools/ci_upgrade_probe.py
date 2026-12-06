"""Disposable upgrade from the immutable previously released container, no Supervisor."""
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import time

OLD_IMAGES = (
    ("0.2.0", "ghcr.io/obiit/hadc-companion@sha256:f45af368d197b09ae4c5479fd37b22c9548e63711524bfbbe881d418b574c22e"),
    ("0.5.6", "ghcr.io/obiit/hadc-companion@sha256:c01161411593763d5735a6bc9056b35c2b05ff6439afcc3c65a08a06a5fbaa1e"),
    ("0.5.7", "ghcr.io/obiit/hadc-companion@sha256:fc3c39460ee43f5668fd3956efd387354e9687607c37ac76d1d0c77170379614"),
)
PORT = 18093
NAME = 'hadc-ci-upgrade'


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True).strip()


def request(path, pin=None, token=None, body=None):
    # The disposable server is self-signed. Check the actual TLS peer before
    # sending any authentication material, including on each reconnect.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection('127.0.0.1', PORT, context=context, timeout=3)
    try:
        conn.connect()
        observed = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if pin is not None and observed != pin:
            raise AssertionError('TLS identity changed')
        headers = {} if token is None else {'Authorization': 'Bearer ' + token}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        conn.request('POST' if body is not None else 'GET', path,
                     None if body is None else json.dumps(body), headers)
        response = conn.getresponse()
        return response.status, json.loads(response.read()), observed
    finally:
        conn.close()


def start(image, config, data, isolated=False):
    args = ['run', '-d', '--name', NAME, '-p', f'127.0.0.1:{PORT}:18091',
            '-v', f'{config}:/homeassistant:' + ('rw' if isolated else 'ro'),
            '-v', f'{data}:/data:rw']
    if isolated:
        args += ['--security-opt', 'apparmor=local_hadc_companion']
    docker(*args, image)


def stop():
    subprocess.run(['docker', 'rm', '-f', NAME], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=False)


def ready(version, access, pin=None):
    for _ in range(40):
        try:
            status, health, observed = request('/health', pin)
        except (OSError, http.client.HTTPException):
            if docker('inspect', '-f', '{{.State.Running}}', NAME) != 'true':
                break
            time.sleep(1)
            continue
        assert status == 200 and health['status'] == 'healthy'
        assert health['version'] == version and health['config_access'] == access
        assert health['protocol_version'] == 1 and health['data_schema_version'] == 1
        return observed
    raise AssertionError('Container did not become healthy')


def probe(image, version, mode, old_version, old_image):
    assert mode in ('read-only', 'isolated')
    isolated = mode == 'isolated'
    access = 'ISOLATED_READER_AND_BROKER' if isolated else 'READ_ONLY'
    docker('pull', old_image)
    assert docker('image', 'inspect', '-f', '{{index .Config.Labels "io.hass.version"}}', old_image) == old_version
    with tempfile.TemporaryDirectory(prefix='.ci-upgrade-', dir=Path.cwd()) as temp:
        root = Path(temp) / 'supervisor'
        config = root / 'homeassistant'
        data = root / 'apps/data/local_hadc_companion'
        config.mkdir(parents=True)
        data.mkdir(parents=True, mode=0o700)
        source = config / 'configuration.yaml'
        original = b'template: []\n'
        source.write_bytes(original)
        options = data / 'options.json'
        options.write_text(json.dumps({'scan_interval_minutes': 17, 'pairing_window_minutes': 10, 'max_file_size_kb': 2048}))
        original_options = options.read_bytes()
        try:
            start(old_image, config, data)
            pin = ready(old_version, 'READ_ONLY')
            logs = subprocess.check_output(['docker', 'logs', NAME], text=True, stderr=subprocess.STDOUT)
            code = re.search(r'PAIRING CODE: (\d{6})\b', logs)
            assert code is not None, 'No disposable pairing code'
            status, paired, _ = request('/api/v1/pair', pin, body={'code': code.group(1)})
            assert status == 200
            token = paired['api_token']
            assert paired['certificate_sha256'] == pin
            assert request('/api/v1/info', pin, token)[0] == 200
            stop()
            state = json.loads((data / 'state.json').read_text())
            assert state['api_token_sha256'] == hashlib.sha256(token.encode()).hexdigest()
            original_tls = {name: (data / 'tls' / name).read_bytes() for name in ('cert.pem', 'key.pem')}
            print(f'PASS: immutable {old_version} image started and paired', flush=True)
            for phase in ('upgrade', 'restart'):
                start(image, config, data, isolated)
                ready(version, access, pin)
                status, info, _ = request('/api/v1/info', pin, token)
                assert status == 200 and info['paired'] is True and info['certificate_sha256'] == pin
                assert info['version'] == version and info['config_access'] == access
                assert info['capabilities']['scalar_revision_v1'] is False
                assert info['capabilities']['target_file_checkpoint_v1'] is False
                assert info['local_source_review_enabled'] is False
                assert request('/api/v1/info', pin)[0] == 401
                assert request('/api/v1/info', pin, 'invalid-test-token')[0] == 401
                assert request('/api/v1/inventory', pin, token)[0] == 200
                stop()
                current = json.loads((data / 'state.json').read_text())
                assert all(current[key] == state[key] for key in ('api_token_sha256', 'created_at', 'paired_at', 'data_schema_version'))
                assert all((data / 'tls' / name).read_bytes() == value for name, value in original_tls.items())
                assert options.read_bytes() == original_options and source.read_bytes() == original
                print(f'PASS: {old_version} -> {version} {mode} {phase}, old token and TLS preserved, original data unchanged, writes disabled', flush=True)
        finally:
            stop()


def main():
    image, version, mode = sys.argv[1:]
    for old_version, old_image in OLD_IMAGES:
        probe(image, version, mode, old_version, old_image)


if __name__ == '__main__':
    main()
