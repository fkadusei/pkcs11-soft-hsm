import { useEffect, useState } from 'react';
import { api } from './api';

type Credential={name:string;role:string;generation:number;status:string;bootstrap:boolean;expires_at:number|null};
type Setup={credential:Credential;setup:{completed_at:number;owner:string;bootstrap_retired:boolean}|null;steps:string[]};
const when=(n:number|null)=>n?new Date(n*1000).toLocaleString():'No expiry set';
const bootstrap=`make cli
mkdir -p "$HOME/.config/hsm-lab"
chmod 700 "$HOME/.config/hsm-lab"
HSM_CONTEXT=$(cat .lab/kube-context)
kubectl --context "$HSM_CONTEXT" -n hsm-lab exec deployment/hsm-lab -c hsm -- cat /data/bootstrap-admin.key |
  bin/hsmctl --url http://127.0.0.1:8084 --token-stdin credential save \\
    --output "$HOME/.config/hsm-lab/bootstrap.key"`;
function Command({children}:{children:string}){
 const [notice,setNotice]=useState('');
 return <div><pre><code>{children}</code></pre><button className="quiet" onClick={async()=>{try{await navigator.clipboard.writeText(children);setNotice('Commands copied')}catch{setNotice('Select and copy the commands above')}}}>Copy commands</button><span role="status"> {notice}</span></div>
}
export function Credentials({admin,refreshVersion}:{admin:boolean;refreshVersion:number}){
 const [data,setData]=useState<Setup|null>(null),[people,setPeople]=useState<Credential[]>([]),[error,setError]=useState('');
 useEffect(()=>{let active=true;Promise.all([api<Setup>('onboarding'),api<Credential[]>('identities')]).then(([setup,users])=>{if(active){setData(setup);setPeople(users);setError('')}}).catch(e=>{if(active)setError((e as Error).message)});return()=>{active=false}},[refreshVersion]);
 if(error)return <p role="alert" className="error">{error}</p>;
 if(!data)return <p role="status">Loading credential status…</p>;
 const expiring=data.credential.expires_at!==null&&data.credential.expires_at*1000-Date.now()<7*86400000;
 return <><section className="card"><span className="eyebrow">YOUR MANAGEMENT ACCESS</span><h2>{data.credential.name} · {data.credential.role}</h2><p><span className="badge">{data.credential.status}</span> Generation {data.credential.generation}. Expires: {when(data.credential.expires_at)}.</p>{expiring&&<p className="notice" role="status">This credential expires within seven days. Rotate while you still have access.</p>}<p>Management credentials grant API and console permissions. Token user/SO PINs have their own lifecycle.</p><a href="/docs/credentials.html">Credential lifecycle & verification guide →</a></section>
 {admin&&<section className="card"><span className="eyebrow">GUIDED ONBOARDING</span><h2>{data.setup?'Setup complete':'Establish individual access'}</h2>{data.setup?<div><p role="status">Completed by {data.setup.owner} on {when(data.setup.completed_at)}. Bootstrap access: {data.setup.bootstrap_retired?'retired':'still active'}.</p><p>Use your individual credential for administration. Review its expiry above and keep the recovery runbook available.</p><a href="/docs/credential-recovery.html">Review management recovery →</a></div>:<><ol>{data.steps.map(step=><li key={step}>{step}</li>)}</ol><details open={data.credential.bootstrap}><summary>1. Save bootstrap access privately</summary><p>Run these commands in a terminal from the checkout. The credential is piped directly into a verified file with owner-only permissions.</p><Command>{bootstrap}</Command></details><details><summary>2. Create and verify an individual administrator</summary><Command>{`bin/hsmctl --url http://127.0.0.1:8084 \\
  --token-file "$HOME/.config/hsm-lab/bootstrap.key" credential onboard \\
  --name lab-owner --role administrator --ttl 2160h \\
  --output "$HOME/.config/hsm-lab/lab-owner.key"
bin/hsmctl --url http://127.0.0.1:8084 \\
  --token-file "$HOME/.config/hsm-lab/lab-owner.key" credential status`}</Command><p>The CLI saves the new credential before activation, then verifies access. Rehearse recovery with another active administrator or a trusted cluster operator before retiring bootstrap access. <a href="/docs/onboarding.html">Continue the setup walkthrough →</a></p></details></>}</section>}
 <section className="card"><h2>Rotate your credential</h2><p>Choose a new output file. Activation replaces your current credential and ends existing console sessions. The CLI prints the file location and identity, never the credential.</p><Command>{`bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/current.key \\
  credential rotate --ttl 2160h --output /private/path/replacement.key
./scripts/labctl configure --credential-file /private/path/replacement.key`}</Command><p>If activation cannot be confirmed, keep the saved credential and its ticket. Resume with <code>credential activate --output /private/path/replacement.key</code>.</p></section>
 <section className="card"><h2>People & credential status</h2><div className="table" role="region" aria-label="Credential status table" tabIndex={0}><table><thead><tr><th>Identity</th><th>Role</th><th>Credential state</th><th>Expires</th></tr></thead><tbody>{people.map(p=><tr key={p.name}><td>{p.name}{p.bootstrap?' · bootstrap':''}</td><td>{p.role}</td><td>{p.status} · generation {p.generation}</td><td>{when(p.expires_at)}</td></tr>)}</tbody></table></div>{admin&&<p>Create people with <code>credential onboard</code>; replace lost or expired access with <code>credential recover --name NAME</code>. The <a href="/docs/credentials.html">operator runbook</a> includes revocation, recovery, expiry checks and cleanup.</p>}</section>
 <section className="card"><h2>Save and recover with confidence</h2><p>Credential files use mode 0600 and are never overwritten. They are plaintext files: use an encrypted disk and your organization’s secret storage. Browser downloads cannot guarantee private file permissions, so credential saving uses the CLI.</p><p>Another administrator can recover your identity. A trusted cluster operator can use the stopped-service recovery workflow if every administrator is locked out.</p><a href="/docs/credential-recovery.html">Open the management recovery runbook →</a></section></>;
}
