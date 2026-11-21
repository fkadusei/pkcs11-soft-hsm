"""Login drafts require explicit private targets and never install or overwrite."""
import importlib.util,os,plistlib,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('prepare_startup',root/'scripts/prepare_startup.py');startup=importlib.util.module_from_spec(spec);spec.loader.exec_module(startup)
class StartupTests(unittest.TestCase):
 def test_draft_has_explicit_python_tool_path_oneshot_and_no_install(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d);state=path/'state';state.mkdir(mode=0o700);out=path/'startup.plist'
   with patch.object(startup.shutil,'which',side_effect=lambda name:'/opt/reviewed/bin/'+name):receipt=startup.prepare(out,'kind-selected',state)
   value=plistlib.loads(out.read_bytes());self.assertFalse(receipt['installed']);self.assertFalse(receipt['login_reboot_verified']);self.assertFalse(value['KeepAlive']);self.assertTrue(value['RunAtLoad']);self.assertTrue(Path(value['ProgramArguments'][0]).is_absolute());self.assertEqual(value['EnvironmentVariables']['HSM_LAB_STATE_DIR'],str(state));self.assertIn('/opt/reviewed/bin',value['EnvironmentVariables']['PATH']);self.assertEqual(out.stat().st_mode&0o777,0o600)
   with self.assertRaises(ValueError):startup.prepare(out,'kind-selected',state)
 def test_health_draft_only_observes_and_has_bounded_interval(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d);state=path/'state';state.mkdir(mode=0o700);out=path/'health.plist'
   with patch.object(startup.shutil,'which',return_value='/opt/reviewed/bin/tool'):receipt=startup.prepare(out,'kind-selected',state,label='org.hsm-lab.health',action='health')
   value=plistlib.loads(out.read_bytes());self.assertEqual(value['StartInterval'],60);self.assertIn('health',value['ProgramArguments']);self.assertNotIn('boot',value['ProgramArguments']);self.assertFalse(receipt['installed'])
   with self.assertRaises(ValueError):startup.prepare(path/'bad.plist','kind-selected',state,action='shell')
 def test_custom_fixture_port_is_explicit_in_both_draft_actions(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);state=root/'state';state.mkdir(mode=0o700)
   for action in ('boot','health'):
    directory=root/action;directory.mkdir(mode=0o700);out=directory/'draft.plist'
    with patch.object(startup.shutil,'which',return_value='/opt/reviewed/bin/tool'):startup.prepare(out,'kind-private',state,action=action,port=43123)
    arguments=plistlib.loads(out.read_bytes())['ProgramArguments'];self.assertEqual(arguments[arguments.index('--port')+1],'43123')
 def test_privileged_or_invalid_port_is_rejected_without_writing(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);state=root/'state';state.mkdir(mode=0o700)
   for port in (0,80,65536,True):
    with self.assertRaises(ValueError):startup.prepare(root/'bad.plist','kind-private',state,port=port)
   self.assertFalse((root/'bad.plist').exists())
 def test_writable_state_and_launchagents_destination_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d);state=path/'state';state.mkdir(mode=0o775);state.chmod(0o775)
   with self.assertRaises(ValueError):startup.prepare(path/'out.plist','kind-selected',state)
   state.chmod(0o700)
   with patch.object(startup.Path,'home',return_value=path):
    agents=path/'Library/LaunchAgents';agents.mkdir(parents=True,mode=0o700)
    with self.assertRaises(ValueError):startup.prepare(agents/'out.plist','kind-selected',state)
if __name__=='__main__':unittest.main()
