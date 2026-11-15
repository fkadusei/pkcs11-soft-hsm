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


def validate(report):
    if report.get('qualification_verdict') != 'PASS':
        raise ValueError('foundation checks failed')
    if (report.get('validation_status') != 'unvalidated' or
        report.get('level1_readiness') != 'BLOCKED' or
        report.get('operational_environment_eligibility') != 'unassessed'):
        raise ValueError('unsupported assurance claim')
    if set(report.get('checks', [])) != CHECKS or len(report['checks']) != len(CHECKS):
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
    if set(report.get('blockers', [])) != BLOCKERS:
        raise ValueError('missing readiness blockers')
    probe = report.get('provider_probe', {})
    if (probe.get('ok') is not True or probe.get('provider') != 'fips' or
        probe.get('provider_version') != '3.1.2' or
        probe.get('legacy_ecdsa_bypass_observed') is not True or
        set(probe.get('checks', [])) != PROVIDER_CHECKS):
        raise ValueError('incomplete provider evidence')
    if set(report.get('engine_legacy_imports', [])) != {'ECDSA_do_sign', 'ECDSA_do_verify', 'ECDH_compute_key'}:
        raise ValueError('engine evidence changed')
    hashes = report.get('binary_sha256', {})
    if set(hashes) != {'provider', 'engine', 'probe', 'server'} or any(
        not isinstance(value, str) or re.fullmatch('[0-9a-f]{64}', value) is None
        for value in hashes.values()
    ):
        raise ValueError('binary provenance missing')
    expected = json.loads((ROOT / 'deploy/fips-provider.json').read_text())
    if report.get('candidate') != expected:
        raise ValueError('candidate manifest mismatch')


def source_inventory():
    components = {
        'engine_build': ['Dockerfile', 'deploy/versions.env'],
        'management_crypto': ['internal/control/store.go', 'internal/control/credentials.go'],
        'archive_crypto': ['internal/control/backup.go', 'internal/control/platform.go'],
        'foundation': ['Dockerfile.fips-readiness', 'deploy/fips-provider.json',
                       'tests/fips/provider_probe.c', 'tests/fips/run_foundation.py',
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
               'level1_readiness': 'BLOCKED', 'profile': 'fips-l1-provider-foundation-v1',
               'namespace': namespace, 'context': args.context,
               'collected_at': datetime.datetime.now(datetime.timezone.utc).isoformat()}

    def kube(*arguments, body=None):
        process = subprocess.run(base + list(arguments), input=body, text=True,
                                 capture_output=True, timeout=180)
        if process.returncode:
            raise RuntimeError('Kubernetes ' + arguments[0] + ' failed')
        return process.stdout

    try:
        receipt['source_inventory'] = source_inventory()
        receipt['source_base'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        receipt['working_tree_dirty'] = bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT))
        kube('create', 'namespace', namespace)
        owned = True
        pod = {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'foundation'},
            'spec': {'restartPolicy': 'Never', 'automountServiceAccountToken': False,
                'enableServiceLinks': False, 'activeDeadlineSeconds': 150,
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
        deadline = time.monotonic() + 180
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
        validate(receipt)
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
