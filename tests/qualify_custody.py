import argparse,hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
parser=argparse.ArgumentParser(description='Real age verification with synthetic keys only');parser.add_argument('--age',required=True,type=Path);parser.add_argument('--age-keygen',required=True,type=Path);parser.add_argument('--output',type=Path);args=parser.parse_args()
root=Path(__file__).resolve().parents[1];spec=importlib.util.spec_from_file_location('custody',root/'scripts/verify_custody.py');c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c);age=str(args.age);keygen=str(args.age_keygen);checks=[];assert args.age.is_absolute() and args.age_keygen.is_absolute()
assert subprocess.check_output([age,'--version'],text=True).strip()=='v1.3.2'
with tempfile.TemporaryDirectory(prefix='custody-synthetic-') as d:
 base=Path(d);base.chmod(0o700);payload=base/'payload';payload.mkdir(mode=0o700)
 for name in ('one','two'):subprocess.run([keygen,'--output',str(base/(name+'.key'))],check=True,capture_output=True)
 public=subprocess.check_output([keygen,'-y',str(base/'one.key')]);(base/'recipient.txt').write_bytes(public)
 with (payload/'test.age').open('xb') as out:subprocess.run([age,'--encrypt','-R',str(base/'recipient.txt')],input=b'nonsecret synthetic custody verification fixture',stdout=out,stderr=subprocess.PIPE,check=True)
 def inventory():
  data=payload/'test.age';v={'kind':'hsm-lab-offdevice-custody','version':1,'files':[{'path':'test.age','size':data.stat().st_size,'sha256':hashlib.sha256(data.read_bytes()).hexdigest(),'encrypted':True}]};raw=json.dumps(v).encode();(payload/'inventory.json').write_bytes(raw);return hashlib.sha256(raw).hexdigest()
 expected=inventory();assert c.verify(payload,expected,base/'one.key',Path(age))['decryption_authenticated'];checks.append('real age ciphertext authenticates with matching synthetic identity; plaintext discarded')
 try:c.verify(payload,expected,base/'two.key',Path(age))
 except c.CustodyError:checks.append('wrong synthetic identity rejects without exposing key/plaintext')
 else:raise AssertionError('wrong identity accepted')
 data=bytearray((payload/'test.age').read_bytes());data[-1]^=1;(payload/'test.age').write_bytes(data);new_digest=inventory()
 try:c.verify(payload,new_digest,base/'one.key',Path(age))
 except c.CustodyError:checks.append('corrupt ciphertext rejects at age authentication even when the fixture inventory digest is updated')
 else:raise AssertionError('corrupt ciphertext authenticated')
 try:c.verify(payload,expected)
 except c.CustodyError:checks.append('replaced companion inventory cannot substitute an independently retained digest')
 else:raise AssertionError('untrusted inventory replacement accepted')
output=args.output or root/'outputs/custody-verifier-qualification.json';output.parent.mkdir(parents=True,exist_ok=True)
r={'source_base':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),'working_tree_dirty':bool(subprocess.check_output(['git','status','--porcelain'],cwd=root)),'source_inventory':{str(path.relative_to(root)):hashlib.sha256(path.read_bytes()).hexdigest() for path in (root/'scripts/verify_custody.py',Path(__file__).resolve())},'version':1,'verdict':'PASS','checks':checks,'age_version':'v1.3.2','synthetic_keys_only':True,'working_lab_modified':False,'external_transfer_performed':False,'temporary_fixtures_cleaned':True};output.write_text(json.dumps(r,indent=2)+'\n');print('PASS four real age verification groups with synthetic keys; no working key/PIN or lab change')
