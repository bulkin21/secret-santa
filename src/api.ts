import {createClient} from '@supabase/supabase-js';
const url=import.meta.env.VITE_SUPABASE_URL,key=import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;
export const db=url&&key?createClient(url,key,{auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}}):null;
let signing:Promise<void>|null=null;
export async function call<T>(action:string,payload:object={}):Promise<T>{if(!db)throw Error('Сначала подключите Supabase по инструкции README.');const {data:{session}}=await db.auth.getSession();if(!session){if(!signing)signing=db.auth.signInAnonymously().then(r=>{if(r.error)throw r.error}).finally(()=>{signing=null});await signing;}const {data,error}=await db.rpc('santa',{action,payload});if(error)throw Error(error.message);return data as T;}
export type Person={id:string,name:string,avatar:string};
export type Wish={name:string,avatar:string,wish:string,interests:string,avoid:string,link:string};
export type State={phase:string,registration:boolean,exchange:string|null,people:Person[],count:number,opened:number,ready:number,admin:boolean,me:(Wish&{id:string,ready:boolean})|null};
export type Message={id:number,body:string,side:string,created_at:string};
