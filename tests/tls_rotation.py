"""Synthetic renewal qualification helpers. Never accept working custody inputs."""
import base64
import hashlib
import json
import os
import socket
import ssl
import subprocess
import time
from pathlib import Path


def openssl(*args, check=True):
    result = subprocess.run(['openssl', *map(str, args)], capture_output=True, timeout=20)
    if check and result.returncode:
        raise RuntimeError('synthetic certificate operation failed; private output suppressed')
    return result


def certificates(directory):
    """An unchanged fixture CA and two independently keyed server leaves."""
    ca = directory / 'tls.crt'
    issuer = directory / 'issuer.key'
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', issuer,
            '-out', ca, '-days', '2', '-subj', '/CN=renewal-fixture-ca',
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-addext', 'subjectKeyIdentifier=hash')
    issuer.chmod(0o600)
    def leaf(name, hostname='witness', expired=False):
        key, csr, cert = (directory / (name + suffix) for suffix in ('.key', '.csr', '.crt'))
        openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
                '-out', csr, '-subj', '/CN=' + hostname)
        key.chmod(0o600)
        ext = directory / (name + '.ext')
        ext.write_text('basicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\n'
                       'authorityKeyIdentifier=keyid,issuer\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
                       'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:' + hostname +
                       (',IP:127.0.0.1' if hostname == 'witness' else '') + '\n')
        if expired:
            # Explicit past validity works with both LibreSSL and OpenSSL;
            # negative -days is not a portable fixture-generation contract.
            (directory/'index').touch()
            (directory/'serial').write_text('1000\n')
            cfg = directory/'issuer.conf'
            cfg.write_text('[ca]\ndefault_ca=fixture\n[fixture]\n'
                           f'database={directory}/index\nserial={directory}/serial\n'
                           f'new_certs_dir={directory}\ncertificate={ca}\nprivate_key={issuer}\n'
                           'default_md=sha256\npolicy=policy\n[policy]\ncommonName=supplied\n')
            openssl('ca', '-batch', '-notext', '-config', cfg, '-in', csr, '-out', cert,
                    '-startdate', '200101000000Z', '-enddate', '200102000000Z', '-extfile', ext)
        else:
            openssl('x509', '-req', '-in', csr, '-CA', ca, '-CAkey', issuer,
                    '-CAcreateserial', '-out', cert, '-days', '1', '-extfile', ext)
        return cert, key
    old = leaf('old')
    new = leaf('renewed')
    wrong_name = leaf('wrong-name', 'unapproved.invalid')
    expired = leaf('expired', expired=True)
    return {'ca': ca, 'old': old, 'new': new, 'wrong_name': wrong_name, 'expired': expired}


def validate_pair(ca, cert, key):
    """Validate before publishing a fixture certificate or restarting a service."""
    verify = openssl('verify', '-x509_strict', '-purpose', 'sslserver', '-verify_hostname',
                     'witness', '-CAfile', ca, cert, check=False)
    if verify.returncode:
        raise RuntimeError('replacement certificate chain, name, purpose or validity rejected')
    cert_public = openssl('x509', '-in', cert, '-pubkey', '-noout').stdout
    key_public = openssl('pkey', '-in', key, '-pubout').stdout
    if cert_public != key_public:
        raise RuntimeError('replacement certificate/key mismatch rejected')


def atomic_private(path, value):
    """Same-filesystem atomic replacement; no empty/missing credential interval."""
    path = Path(path)
    temporary = path.with_name(path.name + '.next')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w') as output:
            output.write(value)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def qualify(*, directory, material, kube, reconnect, observer_path, identity, pin, stream,
            api, admin, auditor, native_run, retention_state, retention_health,
            export_verify, receipt, passed):
    """Use only the caller's newly created namespace, synthetic API and private files."""
    ca = material['ca']
    hashes = {n: hashlib.sha256((identity / n).read_bytes()).hexdigest()
              for n in ('signing.seed', 'reader.key', 'writer.key', 'stream.id', 'public.key')}
    pvcs = json.loads(kube('get', 'pvc', '-o', 'json').stdout)
    pvc_uids = {i['metadata']['name']: i['metadata']['uid'] for i in pvcs['items']}
    ca_hash = hashlib.sha256(ca.read_bytes()).hexdigest()
    before = receipt['last_verification']['through_sequence']

    def tls_fingerprint(expected):
        config = json.loads(observer_path.read_text())
        port = int(config['url'].rsplit(':', 1)[1])
        ctx = ssl.create_default_context(cafile=str(ca))
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname='127.0.0.1') as connection:
                served = hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest()
        der = ssl.PEM_cert_to_DER_cert(expected.read_text())
        if served != hashlib.sha256(der).hexdigest():
            raise RuntimeError('served TLS leaf differs from reviewed replacement')
        return served

    def publish(pair):
        cert, key = pair
        validate_pair(ca, cert, key)
        patch = {'data': {n: base64.b64encode(p.read_bytes()).decode()
                          for n, p in [('tls.crt', cert), ('tls.key', key)]}}
        # JSON travels on stdin, never private key bytes in process arguments/logs.
        kube('patch', 'secret', 'witness-identity', '--type=merge', '--patch-file=/dev/stdin',
             body=json.dumps(patch).encode())

    def restart():
        kube('rollout', 'restart', 'deployment/witness')
        kube('rollout', 'status', 'deployment/witness', '--timeout=120s')
        # Existing kube port-forwards are bound to the old pod, so reconnect only owned children.
        reconnect()
        # Restart only the fixture collector separately below, retaining its custody directory.

    # Stop the host-side fixture collector before its selected endpoint changes.
    # The caller retains ownership of all process objects for unconditional cleanup.
    retainer = retention_state['process']
    retainer.terminate()
    retainer.wait(timeout=15)
    old_fingerprint = tls_fingerprint(material['old'][0])
    config = json.loads(observer_path.read_text())
    # An unrelated self-signed TLS anchor is generated only for this fixture.
    foreign_key, foreign_ca = directory/'foreign.key', directory/'foreign.crt'
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', foreign_key,
            '-out', foreign_ca, '-days', '1', '-subj', '/CN=foreign-fixture')
    foreign_key.chmod(0o600)
    for label, changes in [('wrong-trust', {'ca_file': str(foreign_ca)}),
                           ('wrong-pin', {'public_key': ('0' if pin[0] != '0' else '1') + pin[1:]})]:
        path = directory/(label+'.json')
        atomic_private(path, json.dumps({**config, **changes}))
        result = subprocess.run([str(directory/'hsm-audit'), '--head', '--witness-config', str(path)],
                                capture_output=True, timeout=10)
        assert result.returncode != 0
    port = int(config['url'].rsplit(':', 1)[1])
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with ssl.create_default_context(cafile=str(ca)).wrap_socket(raw, server_hostname='unapproved.invalid'):
                raise RuntimeError('wrong TLS server name admitted')
    except ssl.SSLCertVerificationError as error:
        assert error.verify_code == 62
    passed('live TLS verification rejects foreign CA and wrong hostname; independent witness verification rejects a changed signing pin')
    for pair in (material['wrong_name'], material['expired'],
                 (material['new'][0], material['old'][1]), (ca, material['old'][1])):
        try:
            validate_pair(ca, *pair)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('invalid renewal candidate admitted')
    tls_fingerprint(material['old'][0])
    passed('expired, wrong-name, CA-as-leaf and mismatched-key replacements reject before publication; original synthetic service remains usable')
    publish(material['new'])
    # A publication followed by interruption has not restarted/reloaded the running server.
    tls_fingerprint(material['old'][0])
    assert native_run('use')['verified']
    passed('interruption after Secret publication retains the running old valid leaf and protected signing; no hot-reload assumption')
    restart()
    new_fingerprint = tls_fingerprint(material['new'][0])
    assert new_fingerprint != old_fingerprint
    assert native_run('use')['verified']
    export_verify('renewed-tls')
    assert receipt['last_verification']['through_sequence'] > before
    passed('controlled witness restart serves the renewed independently keyed leaf under unchanged CA and verifies original signing pin, stream and prior checkpoint continuity')
    publish(material['old']); restart(); tls_fingerprint(material['old'][0])
    assert native_run('use')['verified']; export_verify('valid-leaf-rollback')
    publish(material['new']); restart(); tls_fingerprint(material['new'][0])
    assert native_run('use')['verified']; export_verify('renewal-resumed')
    passed('rollback to a still-valid trusted leaf and forward renewal preserve verified journal history; TLS rollback never rolls back witness state')

    # A restarted collector resumes the same durable custody directory, not a new history.
    process = retention_state['start']()
    retention_health()
    path = Path(retention_state['config']['credential_file'])
    secrets = [auditor]
    # Failed CLI saving must leave the current active credential usable.
    r = subprocess.run([str(directory/'hsmctl'), '--url', retention_state['config']['source_url'],
                        '--token-file', str(path), 'credential', 'rotate', '--output', str(path)],
                       capture_output=True, timeout=30)
    assert r.returncode != 0
    assert api(auditor, 'GET', 'credentials')['status'] == 'active'
    retention_health()
    issue = api(auditor, 'POST', 'credentials/rotate', {'ttl_seconds': 3600}, 201)
    secrets.append(issue['credential'])
    # Interruption before activation leaves old access intact; pending access is not general access.
    api(issue['credential'], 'GET', 'status', expected=401)
    assert api(auditor, 'GET', 'credentials')['status'] == 'active'
    retention_health()
    passed('failed private save and interrupted staged issuance leave old finite auditor access active; pending credentials cannot read management data')
    pending = directory/'collector-next.key'
    atomic_private(pending, issue['credential'])
    old = auditor
    api(issue['credential'], 'POST', 'credentials/activate', {'issue_id': issue['issue_id']})
    # Replay after a lost response must be safe and must not increment generation again.
    meta = api(issue['credential'], 'GET', 'credentials')
    api(issue['credential'], 'POST', 'credentials/activate', {'issue_id': issue['issue_id']})
    assert api(issue['credential'], 'GET', 'credentials')['generation'] == meta['generation']
    api(old, 'GET', 'credentials', expected=401)
    retention_health(False, 'source_authentication')
    auditor = issue['credential']
    atomic_private(path, pending.read_text())
    retention_health()
    api(auditor, 'PUT', 'policy', {'pin_limit': 1}, expected=403)
    assert native_run('use')['verified']
    passed('activation invalidates old access; collector reports authentication failure until atomic credential replacement, then resumes the same journal with auditor-only privileges')
    issue = api(auditor, 'POST', 'credentials/rotate', {'ttl_seconds': 5}, 201)
    secrets.append(issue['credential'])
    activated = api(issue['credential'], 'POST', 'credentials/activate', {'issue_id': issue['issue_id']})
    auditor = issue['credential']; atomic_private(path, auditor)
    # Expiry is real wall-clock authority, not a database edit or mocked authentication.
    deadline = time.monotonic() + 15
    expires = activated['expires_at']
    while time.time() <= expires and time.monotonic() < deadline:
        time.sleep(.2)
    api(auditor, 'GET', 'credentials', expected=401)
    retention_health(False, 'source_authentication')
    assert native_run('use')['verified']
    passed('actual short-lived auditor expiry denies source access and degrades collector readiness while protected HSM signing remains available')
    issue = api(admin, 'POST', 'identities/audit-observer/credentials/recover', {'ttl_seconds': 3600}, 201)
    secrets.append(issue['credential'])
    api(issue['credential'], 'POST', 'credentials/activate', {'issue_id': issue['issue_id']})
    auditor = issue['credential']; atomic_private(path, auditor); retention_health()
    api(admin, 'POST', 'identities/audit-observer/credentials/revoke', {'confirm': 'audit-observer'})
    api(auditor, 'GET', 'credentials', expected=401); retention_health(False, 'source_authentication')
    issue = api(admin, 'POST', 'identities/audit-observer/credentials/recover', {'ttl_seconds': 3600}, 201)
    secrets.append(issue['credential'])
    api(issue['credential'], 'POST', 'credentials/activate', {'issue_id': issue['issue_id']})
    auditor = issue['credential']; atomic_private(path, auditor); retention_health()
    exported = export_verify('collector-rotation-complete')
    content = exported.read_text()
    assert not any(secret in content for secret in secrets)
    assert 'credentials/activate' in content and 'credentials/revoke' in content
    assert hashes == {n: hashlib.sha256((identity/n).read_bytes()).hexdigest() for n in hashes}
    assert ca_hash == hashlib.sha256(ca.read_bytes()).hexdigest()
    after = json.loads(kube('get', 'pvc', '-o', 'json').stdout)
    assert pvc_uids == {i['metadata']['name']: i['metadata']['uid'] for i in after['items']}
    passed('authorized recovery and explicit revocation enforce current authority; final export verifies lifecycle audit without secrets and preserves all fixture PVCs and witness identity')
    receipt['tls_rotation'] = {'old_leaf_sha256': old_fingerprint, 'renewed_leaf_sha256': new_fingerprint,
                              'same_ca': True, 'same_signing_pin': pin, 'same_stream': stream,
                              'hot_reload_qualified': False, 'zero_downtime_qualified': False,
                              'issuer_or_signing_key_rotation_qualified': False,
                              'credential_expiry_used_real_clock': True}
    return auditor, process
