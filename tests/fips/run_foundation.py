#!/usr/bin/env python3
"""Execute synthetic provider evidence and expose current HSM readiness blockers."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile

BASE = Path('/opt/foundation')
LEGACY_SYMBOLS = {'ECDSA_do_sign', 'ECDSA_do_verify', 'ECDH_compute_key', 'EC_KEY_generate_key'}


def command(arguments, environment=None):
    return subprocess.run(arguments, env=environment, capture_output=True, text=True, timeout=45)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def configuration(directory, module, installation):
    path = directory / 'openssl.cnf'
    path.write_text(f"""config_diagnostics = 1
openssl_conf = initialization
.include {installation}
[initialization]
providers = providers
alg_section = algorithms
[providers]
fips = fips_sect
base = base_sect
[base_sect]
activate = 1
[algorithms]
default_properties = fips=yes
[fips_sect]
module = {module}
""")
    return path


def main():
    os.umask(0o077)
    manifest = json.loads((BASE / 'provider.json').read_text())
    report = {
        'version': 1,
        'profile': manifest['profile'],
        'qualification_verdict': 'FAIL',
        'level1_readiness': 'BLOCKED',
        'validation_status': 'unvalidated',
        'operational_environment_eligibility': 'unassessed',
        'candidate': manifest,
        'architecture': platform.machine(),
        'checks': [],
        'blockers': [],
        'negative_results': {},
    }
    try:
        report['library_version'] = command(['openssl', 'version']).stdout.strip()
        report['binary_sha256'] = {
            name: sha256(path) for name, path in {
                'provider': Path('/opt/fips/fips.so'),
                'probe': BASE / 'provider-probe',
                'engine': BASE / 'libsofthsm2.so',
                'server': BASE / 'hsm-server',
                'baseline_engine': BASE / 'baseline-engine.so',
                'ec_test_shim': BASE / 'ec-provider-shim.so',
            }.items()
        }
        symbols = command(['nm', '-D', '--undefined-only', str(BASE / 'libsofthsm2.so')])
        if symbols.returncode:
            raise RuntimeError('engine_symbol_inventory_failed')
        imported = {line.split()[-1].split('@')[0] for line in symbols.stdout.splitlines() if line.split()}
        observed = sorted(LEGACY_SYMBOLS & imported)
        if observed:
            raise RuntimeError('expected_legacy_engine_paths_changed_review_required')
        report['engine_legacy_imports'] = observed
        report['blockers'] = [
            'ec_key_bridge_and_approved_service_qualification_incomplete',
            'remaining_engine_services_and_parameters_unqualified',
            'management_and_archive_crypto_boundary_unassessed',
            'operational_environment_and_entropy_eligibility_unassessed',
            'pqc_services_absent_from_candidate_provider',
        ]
        with tempfile.TemporaryDirectory(prefix='fips-foundation-') as private:
            directory = Path(private)
            installation = directory / 'fipsmodule.cnf'
            installed = command(['openssl', 'fipsinstall', '-module', '/opt/fips/fips.so',
                                 '-out', str(installation)])
            if installed.returncode:
                raise RuntimeError('provider_installation_failed')
            config = configuration(directory, '/opt/fips/fips.so', installation)
            public = directory / 'public.der'
            signature = directory / 'signature.bin'
            arguments = [str(BASE / 'provider-probe'), str(config), str(public), str(signature)]
            positive = command(arguments)
            if positive.returncode:
                raise RuntimeError('provider_positive_probe_failed')
            evidence = json.loads(positive.stdout)
            if not evidence.get('ok') or not evidence.get('legacy_ecdsa_bypass_observed'):
                raise RuntimeError('legacy_bypass_evidence_missing')
            report['provider_probe'] = evidence
            report['checks'].append('pinned_provider_self_tests_and_primitive_workflows')

            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.exceptions import InvalidSignature
            key = serialization.load_der_public_key(public.read_bytes())
            pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
            key.verify(signature.read_bytes(), b'provider foundation', pss, hashes.SHA256())
            try:
                key.verify(signature.read_bytes(), b'modified foundation', pss, hashes.SHA256())
            except InvalidSignature:
                report['checks'].append('signature_verified_outside_candidate_provider_and_mutation_rejected')
            else:
                raise RuntimeError('external_verification_accepted_changed_message')

            def denied(label, changed_config, extra=None):
                result = command([str(BASE / 'provider-probe'), str(changed_config),
                                  str(public), str(signature)] + (extra or []))
                evidence = json.loads(result.stdout)
                if (result.returncode != 1 or evidence.get('ok') is not False or
                    evidence.get('stage') not in {'configuration', 'provider-load', 'self-tests'}):
                    raise RuntimeError(label + '_did_not_fail_before_primitive_tests')
                report['negative_results'][label] = {'exit_code': 1, 'stage': evidence['stage']}
                report['checks'].append(label)

            absent = directory / 'absent'; absent.mkdir()
            denied('missing_provider_denied', configuration(absent, '/nonexistent/fips.so', installation))
            corrupt = directory / 'corrupt-config'; corrupt.mkdir()
            damaged_installation = corrupt / 'fipsmodule.cnf'
            text = installation.read_text()
            match = re.search(r'(module-mac\s*=\s*)([0-9a-fA-F])', text)
            if not match:
                raise RuntimeError('installation_mac_missing')
            replacement = '0' if match.group(2) != '0' else '1'
            damaged_installation.write_text(text[:match.start(2)] + replacement + text[match.end(2):])
            denied('changed_module_mac_denied', configuration(corrupt, '/opt/fips/fips.so', damaged_installation))
            tamper = directory / 'tampered-provider'; tamper.mkdir()
            damaged_module = tamper / 'fips.so'
            module_bytes = bytearray(Path('/opt/fips/fips.so').read_bytes())
            damaged_module.write_bytes(module_bytes)
            copied_config = configuration(tamper, damaged_module, installation)
            copied = command([str(BASE / 'provider-probe'), str(copied_config),
                              str(public), str(signature)])
            if copied.returncode != 0 or json.loads(copied.stdout).get('ok') is not True:
                raise RuntimeError('pristine_provider_copy_control_failed')
            module_bytes.append(0)
            damaged_module.write_bytes(module_bytes)
            denied('changed_provider_binary_denied', copied_config)
            report['negative_results']['changed_provider_binary_denied']['pristine_copy_control'] = True
            denied('simulated_self_test_failure_denied', config, ['reject-self-test'])

            for profile, subcommand, expected_error in [
                ('fips140-3-l1', [], 'FIPS_PROFILE_NOT_QUALIFIED'),
                ('fips140-3-l1', ['worker'], 'FIPS_PROFILE_NOT_QUALIFIED'),
                ('fips140-3-l1', ['platform-backup'], 'FIPS_PROFILE_NOT_QUALIFIED'),
                ('fips140-3-l1', ['platform-restore'], 'FIPS_PROFILE_NOT_QUALIFIED'),
                ('fips140-3-l1', ['recover-management'], 'FIPS_PROFILE_NOT_QUALIFIED'),
                ('misspelled-profile', [], 'UNSUPPORTED_CRYPTO_PROFILE'),
            ]:
                data = directory / ('guard-' + str(len(report['checks'])))
                data.mkdir()
                environment = dict(os.environ, HSM_CRYPTO_PROFILE=profile, HSM_DATA=str(data))
                guarded = command([str(BASE / 'hsm-server')] + subcommand, environment)
                if guarded.returncode != 1 or expected_error not in guarded.stderr or list(data.iterdir()):
                    raise RuntimeError('unqualified_profile_admitted_or_modified_storage')
                report['checks'].append('early_admission_denial_' + (subcommand[0] if subcommand else profile))
            from run_native_ec import run
            report['native_ec'] = run(directory / 'candidate-ec', config, migrate=True)
            report['default_ec'] = run(directory / 'default-ec', '/dev/null')
            if report['native_ec'].get('ok') is not True or report['default_ec'].get('ok') is not True:
                raise RuntimeError('native_ec_workflows_failed')
            report['checks'].append('native_ec_provider_routes_and_failures')
        report['qualification_verdict'] = 'PASS'
    except Exception as error:
        # Only bounded failure classes/codes leave the synthetic worker.
        report['failure'] = str(error) if type(error) is RuntimeError else type(error).__name__
    print(json.dumps(report, sort_keys=True))
    return 0 if report['qualification_verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
