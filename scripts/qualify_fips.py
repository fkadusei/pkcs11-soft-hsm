#!/usr/bin/env python3
"""Qualify provider-foundation evidence in an owned disposable Kubernetes namespace."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
CHECKS = {
    'pinned_provider_self_tests_and_primitive_workflows',
    'signature_verified_outside_candidate_provider_and_mutation_rejected',
    'missing_provider_denied', 'changed_module_mac_denied',
    'changed_provider_binary_denied', 'simulated_self_test_failure_denied',
    'early_admission_denial_fips140-3-l1', 'early_admission_denial_worker',
    'early_admission_denial_platform-backup', 'early_admission_denial_platform-restore',
    'early_admission_denial_recover-management', 'early_admission_denial_misspelled-profile',
}
PROVIDER_CHECKS = {'self_tests', 'sha256_known_answer', 'provider_random',
                   'rsa_pss_signature', 'changed_message_rejection', 'non_covered_fetch_denial'}
BLOCKERS = {'native_ecdsa_and_ecdh_provider_bypass',
            'remaining_engine_services_and_parameters_unqualified',
            'management_and_archive_crypto_boundary_unassessed',
            'operational_environment_and_entropy_eligibility_unassessed',
            'pqc_services_absent_from_candidate_provider'}


LEGACY_PROFILE = 'fips-l1-provider-foundation-v1'
EC_PROFILE = 'fips-l1-ec-provider-v2'
EC_CHECK = 'native_ec_provider_routes_and_failures'
EC_BLOCKER = 'ec_key_bridge_and_approved_service_qualification_incomplete'


def validate_ec(evidence, provider, migration=False):
    if (evidence.get('ok') is not True or
        evidence.get('route') != 'p11-kit-client/gateway/engine/provider'):
        raise ValueError('native EC route evidence missing')
    curves = evidence.get('curves', [])
    if len(curves) != 2 or {entry.get('curve') for entry in curves} != {'P-256', 'P-384'}:
        raise ValueError('native EC curve coverage missing')
    for entry in curves:
        expected_size = 64 if entry['curve'] == 'P-256' else 96
        if (entry.get('signature_bytes') != expected_size or
            entry.get('hashed_mechanisms') != ['ECDSA-SHA256', 'ECDSA-SHA384'] or
            entry.get('raw_hashes') != ['SHA256', 'SHA384', 'SHA512']):
            raise ValueError('native EC encoding or mechanism evidence missing')
        for field in ['buffer_retries', 'multipart', 'changed_message_rejected',
                      'malformed_signature_rejected', 'ecdh_verified',
                      'ecdh_leading_zero_verified', 'invalid_peer_rejected',
                      'protected_keys', 'failure_recovery_verified']:
            if entry.get(field) is not True:
                raise ValueError('native EC check missing: ' + field)
        failures = entry.get('provider_failures', {})
        if (set(failures) != {'generate', 'import', 'sign', 'verify', 'derive'} or
            any(type(code) is not int or code <= 0 for code in failures.values())):
            raise ValueError('native EC failure injection incomplete')
    trace = evidence.get('provider_trace', {})
    expected = {operation + ':' + provider for operation in ['generate', 'import', 'sign', 'verify', 'derive']}
    expected |= {'denied-' + operation + ':missing' for operation in ['generate', 'import', 'sign', 'verify', 'derive']}
    if set(trace) != expected or any(type(count) is not int or count < 2 for count in trace.values()):
        raise ValueError('native EC provider attribution or injected rejection missing')
    if migration:
        fingerprints = evidence.get('baseline_public_keys', {})
        if (evidence.get('persisted_key_continuity') is not True or
            set(fingerprints) != {'P-256', 'P-384'} or
            any(not isinstance(value, str) or re.fullmatch('[0-9a-f]{64}', value) is None
                for value in fingerprints.values())):
            raise ValueError('persisted EC key continuity missing')


def validate(report, current=False):
    profile = report.get('candidate', {}).get('profile')
    if profile not in {LEGACY_PROFILE, EC_PROFILE} or report.get('profile', profile) != profile:
        raise ValueError('unknown qualification profile')
    ec_profile = profile == EC_PROFILE
    if current and not ec_profile:
        raise ValueError('current qualification requires the EC provider profile')
    checks = CHECKS | ({EC_CHECK} if ec_profile else set())
    blockers = (BLOCKERS - {'native_ecdsa_and_ecdh_provider_bypass'} | {EC_BLOCKER}) if ec_profile else BLOCKERS
    if report.get('qualification_verdict') != 'PASS':
        raise ValueError('foundation checks failed')
    if (report.get('validation_status') != 'unvalidated' or
        report.get('level1_readiness') != 'BLOCKED' or
        report.get('operational_environment_eligibility') != 'unassessed'):
        raise ValueError('unsupported assurance claim')
    if set(report.get('checks', [])) != checks or len(report['checks']) != len(checks):
        raise ValueError('incomplete foundation coverage')
    negatives = report.get('negative_results', {})
    negative_names = {'missing_provider_denied', 'changed_module_mac_denied',
                      'changed_provider_binary_denied', 'simulated_self_test_failure_denied'}
    if set(negatives) != negative_names or any(
        evidence.get('exit_code') != 1 or
        evidence.get('stage') not in {'configuration', 'provider-load', 'self-tests'}
        for evidence in negatives.values()
    ):
        raise ValueError('negative rejection evidence incomplete')
    if negatives['changed_provider_binary_denied'].get('pristine_copy_control') is not True:
        raise ValueError('binary tamper control missing')
    if set(report.get('blockers', [])) != blockers:
        raise ValueError('missing readiness blockers')
    probe = report.get('provider_probe', {})
    if (probe.get('ok') is not True or probe.get('provider') != 'fips' or
        probe.get('provider_version') != '3.1.2' or
        probe.get('legacy_ecdsa_bypass_observed') is not True or
        set(probe.get('checks', [])) != PROVIDER_CHECKS):
        raise ValueError('incomplete provider evidence')
    if not isinstance(report.get('engine_legacy_imports'), list) or set(report['engine_legacy_imports']) != (set() if ec_profile else {'ECDSA_do_sign', 'ECDSA_do_verify', 'ECDH_compute_key'}):
        raise ValueError('engine evidence changed')
    hashes = report.get('binary_sha256', {})
    binary_names = {'provider', 'engine', 'probe', 'server'} | ({'baseline_engine', 'ec_test_shim'} if ec_profile else set())
    if set(hashes) != binary_names or any(
        not isinstance(value, str) or re.fullmatch('[0-9a-f]{64}', value) is None
        for value in hashes.values()
    ):
        raise ValueError('binary provenance missing')
    expected = json.loads((ROOT / 'deploy/fips-provider.json').read_text())
    expected['profile'] = profile
    if report.get('candidate') != expected:
        raise ValueError('candidate manifest mismatch')
    if ec_profile:
        validate_ec(report.get('native_ec', {}), 'fips', migration=True)
        validate_ec(report.get('default_ec', {}), 'default')


def source_inventory():
    components = {
        'engine_build': ['Dockerfile', 'deploy/versions.env',
                         'gateway/OSSLProviderEC.h', 'scripts/patch_softhsm_provider_ec.py',
                         'scripts/patch_softhsm_object_ref.py'],
        'management_crypto': ['internal/control/store.go', 'internal/control/credentials.go'],
        'archive_crypto': ['internal/control/backup.go', 'internal/control/platform.go'],
        'foundation': ['Dockerfile.fips-readiness', 'deploy/fips-provider.json',
                       'tests/fips/provider_probe.c', 'tests/fips/run_foundation.py',
                       'tests/fips/ec_provider_shim.c', 'tests/fips/native_ec.py',
                       'tests/fips/run_native_ec.py',
                       'scripts/qualify_fips.py', 'internal/control/crypto_profile.go',
                       'cmd/hsm-server/main.go', 'internal/control/http.go'],
    }
    result = {}
    for component, paths in components.items():
        result[component] = []
        for relative in paths:
            path = ROOT / relative
            if not path.is_file():
                raise ValueError('inventory source missing: ' + relative)
            result[component].append({'path': relative,
                'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context', required=True)
    parser.add_argument('--image', default='hsm-lab/fips-readiness:local')
    parser.add_argument('--output', type=Path, default=ROOT / 'outputs/fips-foundation.json')
    args = parser.parse_args()
    namespace = 'hsm-fips-foundation-' + secrets.token_hex(4)
    base = ['kubectl', '--context', args.context, '-n', namespace]
    owned = False
    receipt = {'version': 1, 'qualification_verdict': 'FAIL', 'validation_status': 'unvalidated',
               'level1_readiness': 'BLOCKED', 'profile': EC_PROFILE,
               'namespace': namespace, 'context': args.context,
               'collected_at': datetime.datetime.now(datetime.timezone.utc).isoformat()}

    def kube(*arguments, body=None):
        process = subprocess.run(base + list(arguments), input=body, text=True,
                                 capture_output=True, timeout=180)
        if process.returncode:
            # This qualifier sends only a namespace and a secret-free foundation pod.
            # Preserve bounded API diagnostics so infrastructure failures are actionable.
            detail = re.sub(r'https?://[^\s]+', '<api-endpoint>', process.stderr)
            detail = ''.join(char for char in detail if char.isprintable() or char == '\n')[:2048].strip()
            receipt['kubernetes_failure'] = {'operation': arguments[0],
                'exit_code': process.returncode, 'detail': detail}
            raise RuntimeError('Kubernetes ' + arguments[0] + ' failed; see kubernetes_failure diagnostics')
        return process.stdout

    try:
        receipt['source_inventory'] = source_inventory()
        receipt['source_base'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        receipt['working_tree_dirty'] = bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT))
        kube('create', 'namespace', namespace)
        owned = True
        # Do not race the namespace controller's asynchronous default account.
        # This account has no role bindings and the pod mounts no API token.
        kube('create', 'serviceaccount', 'foundation')
        receipt['fixture_service_account'] = {'explicitly_created': True, 'token_automount': False}
        pod = {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'foundation'},
            'spec': {'restartPolicy': 'Never', 'automountServiceAccountToken': False,
                'serviceAccountName': 'foundation',
                'enableServiceLinks': False, 'activeDeadlineSeconds': 240,
                'securityContext': {'runAsNonRoot': True, 'runAsUser': 10001,
                    'runAsGroup': 10001, 'fsGroup': 10001,
                    'seccompProfile': {'type': 'RuntimeDefault'}},
                'containers': [{'name': 'foundation', 'image': args.image,
                    'imagePullPolicy': 'Never',
                    'securityContext': {'allowPrivilegeEscalation': False,
                        'readOnlyRootFilesystem': True, 'capabilities': {'drop': ['ALL']}},
                    'resources': {'requests': {'cpu': '100m', 'memory': '128Mi'},
                                  'limits': {'cpu': '2', 'memory': '1Gi'}},
                    'volumeMounts': [{'name': 'scratch', 'mountPath': '/tmp'}]}],
                'volumes': [{'name': 'scratch', 'emptyDir': {'medium': 'Memory', 'sizeLimit': '64Mi'}}]}}
        kube('create', '-f', '-', body=json.dumps(pod))
        deadline = time.monotonic() + 270
        while time.monotonic() < deadline:
            state = json.loads(kube('get', 'pod', 'foundation', '-o', 'json'))
            if state['status'].get('phase') in ('Succeeded', 'Failed'):
                break
            time.sleep(1)
        else:
            raise RuntimeError('foundation pod deadline')
        statuses = state['status'].get('containerStatuses', [])
        receipt['image_id'] = statuses[0].get('imageID') if statuses else None
        worker = json.loads(kube('logs', 'foundation'))
        receipt.update(worker)
        validate(receipt, current=True)
        if state['status']['phase'] != 'Succeeded' or not receipt['image_id']:
            raise ValueError('pod or image evidence incomplete')
    except Exception as error:
        receipt['qualification_verdict'] = 'FAIL'
        receipt['failure'] = str(error) if type(error) in (ValueError, RuntimeError) else type(error).__name__
    finally:
        if owned:
            try:
                kube('delete', 'namespace', namespace, '--wait=true', '--timeout=90s')
                receipt['namespace_cleaned'] = True
            except RuntimeError:
                receipt['namespace_cleaned'] = False
                receipt['qualification_verdict'] = 'FAIL'
                receipt['failure'] = 'owned_namespace_cleanup_failed'
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    print(receipt['qualification_verdict'] + ' provider foundation. Level 1 readiness BLOCKED. Validation status unvalidated.')
    print('Receipt saved to ' + str(args.output))
    return 0 if receipt['qualification_verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
