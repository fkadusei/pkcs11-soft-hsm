import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('qualify_fips', ROOT / 'scripts/qualify_fips.py')
foundation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(foundation)


class FipsEvidenceTests(unittest.TestCase):
    def evidence(self):
        report = {
            'qualification_verdict': 'PASS', 'validation_status': 'unvalidated',
            'level1_readiness': 'BLOCKED', 'operational_environment_eligibility': 'unassessed',
            'checks': sorted(foundation.CHECKS), 'blockers': sorted(foundation.BLOCKERS),
            'provider_probe': {'ok': True, 'provider': 'fips', 'provider_version': '3.1.2',
                'legacy_ecdsa_bypass_observed': True, 'checks': sorted(foundation.PROVIDER_CHECKS)},
            'engine_legacy_imports': ['ECDSA_do_sign', 'ECDSA_do_verify', 'ECDH_compute_key'],
            'binary_sha256': {name: 'a' * 64 for name in ['provider', 'probe', 'server', 'engine']},
            'negative_results': {name: {'exit_code': 1, 'stage': 'provider-load'}
                for name in ['missing_provider_denied', 'changed_module_mac_denied',
                             'changed_provider_binary_denied', 'simulated_self_test_failure_denied']},
            'candidate': dict(json.loads((ROOT / 'deploy/fips-provider.json').read_text()), profile=foundation.LEGACY_PROFILE),
        }
        report['negative_results']['changed_provider_binary_denied']['pristine_copy_control'] = True
        return report

    def test_foundation_success_retains_blocked_readiness(self):
        foundation.validate(self.evidence())
        for field, value in [('validation_status', 'validated'), ('level1_readiness', 'READY'),
                             ('operational_environment_eligibility', 'eligible')]:
            report = self.evidence()
            report[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                foundation.validate(report)

    def test_partial_and_failed_evidence_cannot_pass(self):
        for field in ['checks', 'blockers', 'engine_legacy_imports']:
            report = self.evidence()
            report[field].pop()
            with self.subTest(field=field), self.assertRaises(ValueError):
                foundation.validate(report)
        report = self.evidence()
        report['negative_results']['missing_provider_denied']['stage'] = 'signature'
        with self.assertRaises(ValueError):
            foundation.validate(report)
        report = self.evidence()
        report['qualification_verdict'] = 'FAIL'
        with self.assertRaises(ValueError):
            foundation.validate(report)

    def test_bypass_and_provider_provenance_are_required(self):
        for field, value in [('legacy_ecdsa_bypass_observed', False), ('provider', 'default'),
                             ('provider_version', '3.5.7')]:
            report = self.evidence()
            report['provider_probe'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                foundation.validate(report)
        report = self.evidence()
        report['binary_sha256']['provider'] = ''
        with self.assertRaises(ValueError):
            foundation.validate(report)

    def test_binary_tamper_requires_a_successful_pristine_copy_control(self):
        report = self.evidence()
        report['negative_results']['changed_provider_binary_denied'].pop('pristine_copy_control')
        with self.assertRaises(ValueError):
            foundation.validate(report)

    def test_candidate_source_is_pinned_in_build_and_manifest(self):
        report = self.evidence()
        dockerfile = (ROOT / 'Dockerfile.fips-readiness').read_text()
        self.assertIn(report['candidate']['source_sha256'], dockerfile)
        self.assertIn(report['candidate']['source_url'], dockerfile)
        report['candidate']['source_sha256'] = 'b' * 64
        with self.assertRaises(ValueError):
            foundation.validate(report)

    def test_source_inventory_is_complete(self):
        inventory = foundation.source_inventory()
        self.assertEqual(set(inventory), {'engine_build', 'management_crypto', 'archive_crypto', 'foundation'})
        for entries in inventory.values():
            self.assertTrue(entries)
            self.assertTrue(all(len(entry['sha256']) == 64 for entry in entries))

    def test_published_receipt_preserves_actual_readiness_boundaries(self):
        report = json.loads((ROOT / "docs/assets/fips-foundation.json").read_text())
        foundation.validate(report)
        self.assertTrue(report["namespace_cleaned"])
        self.assertTrue(report["image_id"])


class EcEvidenceTests(unittest.TestCase):
    def evidence(self):
        report = FipsEvidenceTests().evidence()
        report['candidate']['profile'] = foundation.EC_PROFILE
        report['profile'] = foundation.EC_PROFILE
        report['checks'].append(foundation.EC_CHECK)
        report['blockers'].remove('native_ecdsa_and_ecdh_provider_bypass')
        report['blockers'].append(foundation.EC_BLOCKER)
        report['engine_legacy_imports'] = []
        report['binary_sha256'].update(baseline_engine='b' * 64, ec_test_shim='c' * 64)
        def matrix(provider):
            curves = []
            for curve, size in [('P-256', 64), ('P-384', 96)]:
                entry = dict(curve=curve, signature_bytes=size,
                    hashed_mechanisms=['ECDSA-SHA256', 'ECDSA-SHA384'],
                    raw_hashes=['SHA256', 'SHA384', 'SHA512'],
                    provider_failures=dict(generate=5, import_=5, sign=5, verify=192, derive=5))
                entry['provider_failures']['import'] = entry['provider_failures'].pop('import_')
                entry.update({field: True for field in ['buffer_retries', 'multipart',
                    'changed_message_rejected', 'malformed_signature_rejected', 'ecdh_verified',
                    'ecdh_leading_zero_verified', 'invalid_peer_rejected', 'protected_keys',
                    'failure_recovery_verified']})
                curves.append(entry)
            trace = {operation + ':' + provider: 2 for operation in ['generate', 'import', 'sign', 'verify', 'derive']}
            trace.update({'denied-' + operation + ':missing': 2 for operation in ['generate', 'import', 'sign', 'verify', 'derive']})
            return dict(ok=True, route='p11-kit-client/gateway/engine/provider', curves=curves, provider_trace=trace)
        report['native_ec'] = matrix('fips')
        report['native_ec'].update(persisted_key_continuity=True,
            baseline_public_keys={'P-256': 'd' * 64, 'P-384': 'e' * 64})
        report['default_ec'] = matrix('default')
        return report

    def test_both_provider_matrices_and_continuity_required(self):
        foundation.validate(self.evidence())
        for field in ['native_ec', 'default_ec']:
            report = self.evidence()
            del report[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                foundation.validate(report)
        for field in ['persisted_key_continuity', 'baseline_public_keys']:
            report = self.evidence()
            del report['native_ec'][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                foundation.validate(report)

    def test_missing_failures_buffers_and_provider_fallback_rejected(self):
        for field in ['buffer_retries', 'multipart', 'ecdh_leading_zero_verified', 'failure_recovery_verified']:
            report = self.evidence()
            report['native_ec']['curves'][0][field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                foundation.validate(report)
        report = self.evidence()
        report['native_ec']['curves'][1]['provider_failures']['sign'] = 0
        with self.assertRaises(ValueError):
            foundation.validate(report)
        report = self.evidence()
        report['native_ec']['provider_trace']['sign:default'] = 1
        with self.assertRaises(ValueError):
            foundation.validate(report)
        report = self.evidence()
        del report['native_ec']['provider_trace']['denied-import:missing']
        with self.assertRaises(ValueError):
            foundation.validate(report)
        report = self.evidence()
        report['engine_legacy_imports'] = ['EC_KEY_generate_key']
        with self.assertRaises(ValueError):
            foundation.validate(report)

    def test_published_ec_receipt_has_current_evidence_and_cleanup(self):
        report = json.loads((ROOT / 'docs/assets/fips-ec-provider.json').read_text())
        foundation.validate(report, current=True)
        self.assertTrue(report['namespace_cleaned'])
        self.assertTrue(report['image_id'])

    def test_current_runs_cannot_accept_historical_profile(self):
        with self.assertRaises(ValueError):
            foundation.validate(FipsEvidenceTests().evidence(), current=True)
        foundation.validate(self.evidence(), current=True)

    def test_unknown_profiles_cannot_select_historical_rules(self):
        report = self.evidence()
        report['candidate']['profile'] = 'future-profile'
        with self.assertRaises(ValueError):
            foundation.validate(report)

    def test_patch_checks_all_sources_before_writing(self):
        import tempfile
        patch_spec = importlib.util.spec_from_file_location('ec_patch', ROOT / 'scripts/patch_softhsm_provider_ec.py')
        patcher = importlib.util.module_from_spec(patch_spec)
        patch_spec.loader.exec_module(patcher)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            crypto = source / 'src/lib/crypto'
            crypto.mkdir(parents=True)
            for name in patcher.EXPECTED:
                (crypto / name).write_text('unexpected upstream source')
            before = {p.name: p.read_bytes() for p in crypto.iterdir()}
            with self.assertRaisesRegex(ValueError, 'source mismatch'):
                patcher.patch(source)
            self.assertEqual(before, {p.name: p.read_bytes() for p in crypto.iterdir()})
