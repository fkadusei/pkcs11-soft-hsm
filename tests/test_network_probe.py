"""Positive-control transport handles fragmented data and reports bounded errors."""
import importlib.util,io,json,socket,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('network_qualifier',Path(__file__).resolve().with_name('qualify_network.py'));network=importlib.util.module_from_spec(spec);spec.loader.exec_module(network)
class ProbeTests(unittest.TestCase):
 def execute(self,connection=None,resolve_error=None):
  class Connection:
   def __init__(self):self.parts=iter([b'HSM synthetic ',b'network fixture v1\n'])
   def settimeout(self,value):pass
   def recv(self,size):return next(self.parts,b'')
   def close(self):pass
  out=io.StringIO()
  with patch('sys.stdin',io.StringIO('{"host":"fixture.example.","port":8443}')),patch('sys.stdout',out),patch.object(socket,'getaddrinfo',side_effect=resolve_error,return_value=[(socket.AF_INET,socket.SOCK_STREAM,0,'',('127.0.0.1',8443))]),patch.object(socket,'create_connection',side_effect=connection,return_value=Connection()):exec(network.PROBE,{})
  return json.loads(out.getvalue())
 def test_fragmented_tcp_marker_is_a_valid_positive_control(self):self.assertEqual(self.execute(),{'connected':True,'marker':True})
 def test_connect_failure_does_not_claim_enforcement(self):
  result=self.execute(connection=TimeoutError());self.assertFalse(result['connected']);self.assertEqual(result['error_phase'],'connect')
 def test_dns_failure_diagnostics_omit_raw_exception_text(self):
  result=self.execute(resolve_error=socket.gaierror(socket.EAI_NONAME,'private details never forwarded'));self.assertFalse(result['connected']);self.assertEqual(result['error_phase'],'resolve');self.assertNotIn('private details',json.dumps(result))
if __name__=='__main__':unittest.main()
