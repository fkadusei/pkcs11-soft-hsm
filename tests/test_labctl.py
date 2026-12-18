"""Operator lifecycle safety and state classification; no real cluster mutations."""
import argparse
from contextlib import nullcontext
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import socket
import threading
import os
import time

spec = importlib.util.spec_from_file_location('lab', Path(__file__).resolve().parents[1] / 'scripts/lab.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

class LifecycleTests(unittest.TestCase):
    def test_planned_backup_marker_is_bounded_to_owner_and_pvc(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o700)
            marker = root / 'retained-backup-running.json'
            value = {'version':1,'pid':os.getpid(),'started_at':int(time.time()),'context':'kind-test','pvc_uid':'pvc-a'}
            marker.write_text(json.dumps(value))
            marker.chmod(0o600)
            with patch.object(lab, 'STATE', root), patch.object(lab, 'RETAINED_PROFILE', {'context':'kind-test','pvc_uid':'pvc-a'}):
                self.assertTrue(lab.planned_backup('kind-test'))
                value['started_at'] = int(time.time()) - 241
                marker.write_text(json.dumps(value))
                self.assertFalse(lab.planned_backup('kind-test'))
                value['started_at'] = int(time.time())
                value['pvc_uid'] = 'other'
                marker.write_text(json.dumps(value))
                self.assertFalse(lab.planned_backup('kind-test'))
    def test_pinned_unix_socket_reports_docker_readiness_without_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'docker.sock')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen(1)
                def reply():
                    connection, _ = listener.accept()
                    with connection:
                        connection.recv(128)
                        connection.sendall(b'HTTP/1.0 200 OK\r\n\r\nOK')
                worker = threading.Thread(target=reply, daemon=True)
                worker.start()
                with patch.dict(lab.os.environ, {'DOCKER_HOST': 'unix://' + path}), patch.object(lab, 'run', side_effect=AssertionError('CLI should not run')):
                    self.assertTrue(lab.docker_ready())
                worker.join(timeout=2)
            with patch.dict(lab.os.environ, {'DOCKER_HOST': 'unix://' + path}):
                self.assertFalse(lab.docker_ready())
    def args(self, **updates):
        return argparse.Namespace(context='kind-selected', port=None, website_only=False, **updates)

    def fake_runtime(self, replicas=1, available=1, storage='Bound'):
        def execute(command, timeout=15):
            if command[:2] == ['docker', 'info']:
                return 0, 'linux', ''
            if '--raw=/readyz' in command:
                return 0, 'ok', ''
            if 'deployment' in command:
                return 0, json.dumps({'spec': {'replicas': replicas}, 'status': {'availableReplicas': available}}), ''
            if 'pvc' in command:
                return 0, json.dumps({'metadata': {'uid': 'preserved-volume'}, 'spec': {'volumeName': 'original-volume'}, 'status': {'phase': storage}}), ''
            raise AssertionError(command)
        return execute

    def test_saved_context_wins_over_current_context(self):
        with tempfile.TemporaryDirectory() as d, patch.object(lab, 'STATE', Path(d)), patch.dict(lab.os.environ, {}, clear=True), patch.object(lab, 'run') as run:
            (Path(d) / 'kube-context').write_text('kind-original\n')
            self.assertEqual(lab.context(), 'kind-original')
            run.assert_not_called()

    def test_stale_pid_is_never_signaled(self):
        record = {'pid': 12345, 'owner': 'our-owner-marker'}
        with patch.object(lab, 'run', return_value=(0, 'unrelated important process', '')), patch.object(lab.os, 'kill') as kill:
            self.assertFalse(lab.stop_owned(record))
            kill.assert_not_called()

    def test_ownership_requires_exact_script_and_marker(self):
        record = {'pid': 12345, 'owner': 'unique-marker'}
        with patch.object(lab, 'run', return_value=(0, f'python3 {Path(lab.__file__).resolve()} _supervise --owner other-marker', '')):
            self.assertFalse(lab.owned(record))

    def test_missing_forward_is_distinct_from_workload_failure(self):
        with patch.object(lab, 'run', side_effect=self.fake_runtime()), patch.object(lab, 'health', return_value=False), patch.object(lab, 'read_json', return_value={}), patch.object(lab, 'owned', return_value=False):
            status = lab.snapshot('kind-selected', 8084, detail=False)
        self.assertEqual(status['state'], 'website-offline')
        self.assertTrue(status['deployment_ready'])
        self.assertEqual(status['storage_uid'], 'preserved-volume')

    def test_stopped_workload_classified_without_reset(self):
        with patch.object(lab, 'run', side_effect=self.fake_runtime(0, 0)), patch.object(lab, 'health', return_value=False), patch.object(lab, 'read_json', return_value={}), patch.object(lab, 'owned', return_value=False):
            self.assertEqual(lab.snapshot('kind-selected', 8084, detail=False)['state'], 'stopped')

    def test_active_failure_exercise_is_not_ready(self):
        with patch.object(lab, 'run', side_effect=self.fake_runtime()), patch.object(lab, 'health', return_value=True), patch.object(lab, 'read_json', return_value={}), patch.object(lab, 'owned', return_value=False), patch.object(lab, 'application', return_value=({'gateway_ready': True, 'faults': {'audit_unavailable': True}}, None)):
            self.assertEqual(lab.snapshot('kind-selected', 8084)['state'], 'degraded')

    def test_unbound_storage_is_not_ready(self):
        with patch.object(lab, 'run', side_effect=self.fake_runtime(storage='Lost')), patch.object(lab, 'health', return_value=True), patch.object(lab, 'read_json', return_value={}), patch.object(lab, 'owned', return_value=False):
            self.assertEqual(lab.snapshot('kind-selected', 8084, detail=False)['state'], 'degraded')

    def test_unavailable_docker_is_not_ready(self):
        original = self.fake_runtime()
        def execute(args, timeout=15):
            if args[:2] == ['docker', 'info']:
                return 1, '', 'engine unavailable'
            return original(args, timeout)
        with patch.object(lab, 'run', side_effect=execute), patch.object(lab, 'health', return_value=True), patch.object(lab, 'read_json', return_value={}), patch.object(lab, 'owned', return_value=False):
            self.assertEqual(lab.snapshot('kind-selected', 8084, detail=False)['state'], 'degraded')

    def test_start_does_not_recreate_missing_cluster(self):
        with patch.object(lab, 'run', side_effect=[(0, 'linux', ''), (0, '', '')]) as run:
            with self.assertRaisesRegex(lab.LabError, 'will not recreate'):
                lab.ensure_cluster('kind-missing')
        self.assertFalse(any('create' in call.args[0] or 'delete' in call.args[0] for call in run.call_args_list))

    def test_stop_only_scales_our_deployment_and_keeps_storage(self):
        with tempfile.TemporaryDirectory() as d, patch.object(lab, 'CONTROL', Path(d) / 'controller.json'), patch.object(lab, 'FORWARD', Path(d) / 'forward.json'), patch.object(lab, 'lock', return_value=nullcontext()), patch.object(lab, 'read_json', return_value={}), patch.object(lab, 'owned', return_value=False), patch.object(lab, 'context', return_value='kind-selected'), patch.object(lab, 'run', return_value=(0, '', '')) as run:
            lab.stop(self.args())
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(len(commands), 2)
        self.assertIn('--replicas=0', commands[0])
        self.assertTrue(all('kind-selected' in command and 'hsm-lab' in command for command in commands))
        self.assertFalse(any('delete' in command or 'pvc' in command or 'docker' in command for command in commands))

    def test_start_refuses_unmanaged_listener(self):
        with patch.object(lab, 'lock', return_value=nullcontext()), patch.object(lab, 'context', return_value='kind-selected'), patch.object(lab, 'read_json', return_value={}), patch.object(lab, 'owned', return_value=False), patch.object(lab, 'ensure_cluster'), patch.object(lab, 'run', return_value=(0, '', '')), patch.object(lab, 'port_busy', return_value=True), patch.object(lab.subprocess, 'Popen') as spawn:
            with self.assertRaisesRegex(lab.LabError, 'unmanaged'):
                lab.start(self.args())
        spawn.assert_not_called()

    def test_common_secret_markers_are_redacted(self):
        value = lab.redact('Authorization: Bearer abc-def\npin=12345678\nsecret="hidden"\nAGE-SECRET-KEY-ABC123')
        for secret in ('abc-def', '12345678', 'hidden', 'ABC123'):
            self.assertNotIn(secret, value)

    def test_corrupt_saved_port_falls_back_safely(self):
        self.assertEqual(lab.local_port({'port': 'bad'}, None), 8084)
        self.assertEqual(lab.local_port({'port': 1}, None), 8084)

if __name__ == '__main__':
    unittest.main()

class DependencyStartupSafetyTests(unittest.TestCase):
    def args(self):return argparse.Namespace(context='kind-selected',port=8084,profile=None,helper_image=[])
    def test_missing_image_preflight_cannot_scale_source(self):
        blocked={'ready_for_startup':False,'deployed_profile':'local','checks':[{'check':'source_storage','status':'pass'},{'check':'source_images','status':'blocked'}]}
        with patch.object(lab,'lock',return_value=nullcontext()),patch.object(lab,'context',return_value='kind-selected'),patch.object(lab,'read_json',return_value={}),patch.object(lab,'owned',return_value=False),patch.object(lab,'port_busy',return_value=False),patch.object(lab,'ensure_cluster'),patch.object(lab.operations,'selected_profile',return_value=(None,None,None)),patch.object(lab.operations,'preflight',return_value=blocked),patch.object(lab,'run') as execute:
            with self.assertRaisesRegex(lab.LabError,'preflight blocked'):lab.start(self.args())
        execute.assert_not_called()
    def test_dependency_profile_cannot_implicitly_enroll_local_source(self):
        report={'ready_for_startup':True,'deployed_profile':'local','checks':[{'check':'source_storage','status':'pass'},{'check':'source_images','status':'pass'}]}
        with patch.object(lab,'lock',return_value=nullcontext()),patch.object(lab,'context',return_value='kind-selected'),patch.object(lab,'read_json',return_value={}),patch.object(lab,'owned',return_value=False),patch.object(lab,'port_busy',return_value=False),patch.object(lab,'ensure_cluster'),patch.object(lab.operations,'selected_profile',return_value=({'witness':{}},'digest','/private/profile')),patch.object(lab.operations,'preflight',return_value=report),patch.object(lab.operations,'startup_witness') as witness,patch.object(lab,'run') as execute:
            with self.assertRaisesRegex(lab.LabError,'cannot enroll'):lab.start(self.args())
        witness.assert_not_called();execute.assert_not_called()
    def test_boot_wait_does_not_create_start_or_reset_when_docker_absent(self):
        with patch.object(lab,'run',return_value=(1,'','unavailable')),patch.object(lab.time,'monotonic',side_effect=[0,2]),patch.object(lab,'start') as start:
            self.assertEqual(lab.main(['boot','--context','kind-selected','--wait-seconds','1']),1)
        start.assert_not_called()
