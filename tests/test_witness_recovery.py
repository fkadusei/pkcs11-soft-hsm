"""Fail-closed admission while Kubernetes network policy converges."""
import importlib.util,itertools,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('witness_recovery',Path(__file__).with_name('qualify_witness_recovery.py'));q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
class AdmissionTests(unittest.TestCase):
 def test_transient_allow_never_counts_toward_two_consecutive_denials(self):
  states=iter(('connected','blocked','connected','blocked','blocked'));ready=[]
  result=q.await_denial(lambda:next(states),lambda:ready.append(True) or True,clock=lambda:0,sleep=lambda _:None)
  self.assertEqual(result['attempts'],5);self.assertEqual(result['connections_before_admission'],2);self.assertEqual(ready,[True])
 def test_permanent_allow_times_out_without_admission(self):
  ticks=itertools.count()
  with self.assertRaises(q.QualificationError):q.await_denial(lambda:'connected',lambda:True,timeout=3,clock=lambda:next(ticks),sleep=lambda _:None)
 def test_dead_canary_cannot_look_like_enforced_isolation(self):
  with self.assertRaises(q.QualificationError):q.await_denial(lambda:'blocked',lambda:False,clock=lambda:0,sleep=lambda _:None)
 def test_unknown_probe_state_does_not_admit(self):
  with self.assertRaises(q.QualificationError):q.await_denial(lambda:'unknown',lambda:True,clock=lambda:0,sleep=lambda _:None)
if __name__=='__main__':unittest.main()
