import {createClient,type Session} from '@supabase/supabase-js';
import {authParameters} from './auth-callback';
const url=import.meta.env.VITE_SUPABASE_URL,key=import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;
export const db=url&&key?createClient(url,key,{auth:{flowType:'pkce',persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}}):null;
export const siteUrl=location.origin+location.pathname;
export let authNotice='';
export async function bootstrapAuth():Promise<Session|null>{
 if(!db)return null;
 const input=authParameters(location.href);let recovered=input.type==='recovery'||input.flow==='recovery';
 if(input.hasAuth){
  // Subscribe before exchange: Supabase can emit PASSWORD_RECOVERY during it.
  const {data:{subscription}}=db.auth.onAuthStateChange(event=>{if(event==='PASSWORD_RECOVERY')recovered=true;});
  try{
   if(input.error)throw Error('Ссылка недействительна или срок её действия истёк. Запросите новое письмо.');
   let error;
   if(input.tokenHash){if(input.type!=='recovery'&&input.type!=='email')throw Error('Неизвестный тип почтовой ссылки');({error}=await db.auth.verifyOtp({token_hash:input.tokenHash,type:input.type}));}
   else if(input.code)({error}=await db.auth.exchangeCodeForSession(input.code));
   else if(input.accessToken&&input.refreshToken)({error}=await db.auth.setSession({access_token:input.accessToken,refresh_token:input.refreshToken}));
   else throw Error('Неполная ссылка. Запросите новое письмо.');
   if(error)throw error;
   if(recovered)sessionStorage.setItem('santa:recovery','1');
   authNotice=recovered?'Установите новый пароль.':'Почта подтверждена. Добро пожаловать!';
   history.replaceState(null,'',input.base+(recovered?'#/password':'#/waiting'));
  }catch{authNotice='Почтовая ссылка недействительна или истекла. Запросите новое письмо.';history.replaceState(null,'',input.base+'#/login');}
  finally{subscription.unsubscribe();}
 }
 const {data:{session}}=await db.auth.getSession();
 if(session?.user.is_anonymous){await db.auth.signOut({scope:'local'});return null;}
 return session;
}
export function friendly(error:{message:string,code?:string}){if(error.message.includes('Auth session missing'))return 'Откройте свежую ссылку из письма или войдите в аккаунт.';if(error.code==='23505')return 'Этот участник уже подтверждён под другим аккаунтом.';if(error.code==='over_email_send_rate_limit'||error.code==='over_request_rate_limit')return 'Превышен лимит запросов. Подождите и попробуйте позже.';if(error.code==='email_address_not_authorized'||error.message.includes('Email address not authorized'))return 'Не удалось отправить письмо. Обратитесь к организатору для проверки почтового сервиса.';if(error.message.includes('Invalid login credentials'))return 'Проверьте почту и пароль.';if(error.message.includes('Email not confirmed'))return 'Сначала подтвердите электронную почту по ссылке из письма.';return error.message;}
export async function call<T>(action:string,payload:object={}):Promise<T>{if(!db)throw Error('Подключение к игре ещё не настроено.');const {data,error}=await db.rpc('santa',{action,payload});if(error)throw Error(friendly(error));if(data?.error==='SESSION_EXPIRED'){await db.auth.signOut({scope:'local'});throw Error('Сеанс завершён. Войдите заново.');}if(data?.error)throw Error(data.error);return data as T;}
export type Person={id:string,name:string,avatar:string,membership:'pending'|'approved'|'rejected',filled:boolean,user_id?:string,email?:string,confirmed?:boolean};
export type Wish={name:string,avatar:string,wish:string,interests:string,avoid:string,link:string};
export type State={phase:string,registration:boolean,exchange:string|null,round:number,expected_count:number,expected_names:string[],count:number,registered:number,filled:number,opened:number,ready:number,admin:boolean,auto_draw:boolean,people:Person[],me:(Wish&{id:string,ready:boolean,membership:Person['membership']})|null};
export type Message={id:number,body:string,side:string,created_at:string};
