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
            'candidate': json.loads((ROOT / 'deploy/fips-provider.json').read_text()),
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
