import { useState, type FormEvent, type ReactNode } from 'react';
export function Field({name,label,type='text',required=true,children}:{name:string;label:string;type?:string;required?:boolean;children?:ReactNode}){return <label>{label}{children??<input name={name} type={type} required={required} autoComplete={type==='password'?'off':undefined}/>}</label>}
export function Form({children,onSubmit,onReset,button='Save'}:{children?:ReactNode;onReset?:()=>void;onSubmit:(data:FormData)=>Promise<void>;button?:string}){
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[success,setSuccess]=useState(false);
 async function submit(e:FormEvent<HTMLFormElement>){e.preventDefault();const form=e.currentTarget;setBusy(true);setError('');setSuccess(false);try{await onSubmit(new FormData(form));form.reset();setSuccess(true)}catch(e){setError((e as Error).message)}finally{form.querySelectorAll<HTMLInputElement>('input[type="password"]').forEach(input=>input.value='');setBusy(false)}}
 return <form onSubmit={submit} onReset={onReset}>{children}<button disabled={busy}>{busy?'Working…':button}</button>{error&&<p className="error" role="alert">{error}</p>}{success&&<p className="success" role="status">Action completed.</p>}</form>
}
