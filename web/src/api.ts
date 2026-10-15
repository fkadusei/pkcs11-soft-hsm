export async function api<T>(path:string,method='GET',body?:unknown):Promise<T>{
 const res=await fetch('/api/v1/'+path,{method,headers:{'Content-Type':'application/json'},credentials:'same-origin',body:body===undefined?undefined:JSON.stringify(body)});
 const data=await res.json();if(res.status===401)window.dispatchEvent(new Event('hsm-session-expired'));if(!res.ok)throw new Error(data.error??`HTTP ${res.status}`);return data as T;
}
