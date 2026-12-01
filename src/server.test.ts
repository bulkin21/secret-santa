import {describe,it,expect} from 'vitest';
import {PGlite} from '@electric-sql/pglite';
import {pgcrypto} from '@electric-sql/pglite/contrib/pgcrypto';
import {readFileSync} from 'node:fs';
const sql=readFileSync(new URL('../supabase/setup.sql',import.meta.url),'utf8');
describe('real PostgreSQL RPC (PGlite, mocked Supabase Auth)',()=>{
it('draw 3–100, privacy, recovery, messages, one-time draw',async()=>{
const pg=new PGlite({extensions:{pgcrypto}});
await pg.exec(`create schema auth;create schema extensions;create role anon;create role authenticated;create table auth.users(id uuid primary key);create function auth.uid() returns uuid language sql as $$select nullif(current_setting('request.jwt.claim.sub',true),'')::uuid$$;`);
await pg.exec(sql);
const uuid=(i:number)=>`00000000-0000-4000-8000-${String(i).padStart(12,'0')}`;
async function as(i:number){await pg.query("select set_config('request.jwt.claim.sub',$1,false)",[uuid(i)]);}
async function rpc(action:string,payload:object={}){return (await pg.query<{v:Record<string,unknown>}>('select santa($1,$2::jsonb) v',[action,JSON.stringify(payload)])).rows[0].v}
for(let n=3;n<=100;n++){
await pg.exec('truncate profiles cascade;truncate auth.users cascade;truncate santa_private.rate_limits;update games set phase=\'waiting\',registration=true;');
for(let i=1;i<=n+1;i++)await pg.query('insert into auth.users values($1)',[uuid(i)]);
await pg.query('insert into admin_roles values($1)',[uuid(1)]);
const codes:string[]=[];
for(let i=1;i<=n;i++){await as(i);const r=await rpc('join',{name:'Участник '+i,wish:'Книга',avatar:'🎄'});codes.push(String(r.code));}
await as(2);await expect(rpc('draw')).rejects.toThrow('Только');
await as(1);await rpc('draw');await expect(rpc('draw')).rejects.toThrow('уже');
const rows=(await pg.query<{giver:string,receiver:string}>('select * from assignments')).rows;
expect(rows).toHaveLength(n);expect(new Set(rows.map(r=>r.receiver)).size).toBe(n);expect(rows.every(r=>r.giver!==r.receiver)).toBe(true);
const visited=new Set<string>();let cursor=rows[0].giver;while(!visited.has(cursor)){visited.add(cursor);cursor=rows.find(r=>r.giver===cursor)!.receiver;}expect(visited.size).toBe(n);
await as(2);const recipient=await rpc('recipient');expect(recipient.wish).toBe('Книга');expect(recipient).not.toHaveProperty('code_hash');await rpc('send',{channel:'outgoing',body:'Какой цвет?'});
expect((await rpc('messages',{channel:'outgoing'})) as unknown).toHaveLength(1);
await as(n+1);expect(await rpc('recover',{code:'0'.repeat(64)})).toHaveProperty('error');await rpc('recover',{code:codes[1]});expect((await rpc('state')).me).toBeTruthy();expect((await rpc('recipient')).name).toBe(recipient.name);
await rpc('ready');expect((await rpc('state')).ready).toBe(1);
await as(2);expect((await rpc('state')).me).toBeNull();
const restoredId=(await pg.query<{id:string}>('select id from profiles where auth_user=$1',[uuid(n+1)])).rows[0].id;const target=rows.find(r=>r.giver===restoredId)!.receiver;
const targetUser=(await pg.query<{auth_user:string}>('select auth_user from profiles where id=$1',[target])).rows[0].auth_user;
await pg.query("select set_config('request.jwt.claim.sub',$1,false)",[targetUser]);
expect((await rpc('messages',{channel:'incoming'})) as unknown).toHaveLength(1);
await rpc('send',{channel:'incoming',body:'Зелёный'});
await as(n+1);expect((await rpc('messages',{channel:'outgoing'})) as unknown).toHaveLength(2);
await expect(rpc('edit',{name:'Иван Иванов',wish:'Другое',avatar:'🎄'})).rejects.toThrow('закрыта');

await pg.exec('set role authenticated');await expect(pg.query('select * from assignments')).rejects.toThrow('permission');await pg.exec('reset role');
}
await pg.close();
},120000);
});
