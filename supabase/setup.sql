-- Execute ONCE as postgres in Supabase SQL Editor. No service key in frontend.
begin;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists santa_private;
revoke all on schema santa_private from public, anon, authenticated;
create table public.games(id int primary key check(id=1), phase text not null default 'waiting' check(phase in ('waiting','drawn','finished')), registration boolean not null default true, exchange timestamptz);
insert into public.games(id) values(1);
create table public.profiles(id uuid primary key default gen_random_uuid(), auth_user uuid unique not null references auth.users(id), code_hash bytea not null);
create table public.participants(id uuid primary key references public.profiles(id) on delete cascade,game_id int not null default 1 references public.games(id),name text not null,avatar text not null,created_at timestamptz not null default now());
create table public.wishlists(id uuid primary key references public.participants(id) on delete cascade,wish text not null, interests text not null default '',avoid text not null default '',link text not null default '');
create table public.assignments(giver uuid primary key references public.participants(id),receiver uuid unique not null references public.participants(id),opened boolean not null default false,check(giver<>receiver));
create table public.gift_statuses(id uuid primary key references public.participants(id) on delete cascade,ready boolean not null default false);
create table public.anonymous_messages(id bigint generated always as identity primary key,giver uuid not null references public.assignments(giver),side text not null check(side in ('santa','recipient')),body text not null check(length(body) between 1 and 1000),created_at timestamptz not null default now());
create index on public.anonymous_messages(giver,created_at);
create table public.admin_roles(user_id uuid primary key references auth.users(id));
create table santa_private.rate_limits(uid uuid primary key,bucket timestamptz not null,hits int not null);
do $$ declare t text;begin foreach t in array array['games','profiles','participants','wishlists','assignments','gift_statuses','anonymous_messages','admin_roles'] loop execute format('alter table public.%I enable row level security',t);execute format('revoke all on public.%I from anon,authenticated',t);end loop;end $$;
-- Everything is exposed through a narrow RPC. No table SELECT, including administrators.
create function public.santa(action text,payload jsonb default '{}') returns jsonb language plpgsql security definer set search_path=pg_catalog,public,extensions as $$
declare uid uuid:=auth.uid(); me uuid; adm boolean; g public.games; recovered_id uuid; code text; a uuid[]; i int;j int;tmp uuid;n int;v jsonb; v_receiver uuid; v_giver uuid; v_side text; nm text; av text; wi text; li text; hits int; bytes bytea;x bigint; lim bigint;
begin
 if uid is null then raise exception 'Нужна авторизация';end if;
 -- Rate limit every authenticated call, including failed recovery attempts. See note below.
 insert into santa_private.rate_limits values(uid,clock_timestamp(),1) on conflict on constraint rate_limits_pkey do update set hits=case when santa_private.rate_limits.bucket<clock_timestamp()-interval '1 minute' then 1 else santa_private.rate_limits.hits+1 end,bucket=case when santa_private.rate_limits.bucket<clock_timestamp()-interval '1 minute' then clock_timestamp() else santa_private.rate_limits.bucket end returning rate_limits.hits into hits;
 if hits>60 then return jsonb_build_object('error','Слишком много запросов. Подождите минуту.');end if;
 select id into me from public.profiles where auth_user=uid;
 select exists(select 1 from public.admin_roles where user_id=uid) into adm;
 -- Lock singleton game for all operations: serialization of registration/draw/delete.
 select * into g from public.games where id=1 for update;
 if action='state' then
 return jsonb_build_object('phase',g.phase,'registration',g.registration,'exchange',g.exchange,'admin',adm,'count',(select count(*) from participants),'opened',(select count(*) from assignments where opened),'ready',(select count(*) from gift_statuses where ready),'people',coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name,'avatar',avatar) order by created_at) from participants),'[]'::jsonb),'me',(select to_jsonb(p)||to_jsonb(w)||jsonb_build_object('ready',s.ready) from participants p join wishlists w using(id) join gift_statuses s using(id) where p.id=me));
 elsif action in ('join','edit') then
 if g.phase<>'waiting' or (action='join' and not g.registration) then raise exception 'Регистрация закрыта';end if;
 nm:=btrim(payload->>'name');av:=payload->>'avatar';wi:=btrim(payload->>'wish');li:=coalesce(payload->>'link','');
 if nm is null or length(nm) not between 3 and 100 or nm !~ '[^[:space:]]+[[:space:]]+[^[:space:]]+' or wi is null or length(wi) not between 3 and 2000 or av is null or av not in ('🎄','🦌','⛄','🎅','🐻‍❄️','🎁') or length(coalesce(payload->>'interests',''))>1000 or length(coalesce(payload->>'avoid',''))>1000 or length(li)>500 or (li<>'' and li !~ '^https?://') then raise exception 'Проверьте поля письма';end if;
 if action='join' then
 if me is not null then raise exception 'Вы уже участвуете';end if;
 if (select count(*) from participants)>=200 then raise exception 'Достигнут лимит участников';end if;
 code:=encode(extensions.gen_random_bytes(32),'hex');
 insert into profiles(auth_user,code_hash) values(uid,extensions.digest(code,'sha256')) returning id into me;
 insert into participants(id,name,avatar) values(me,nm,av);insert into wishlists(id,wish,interests,avoid,link) values(me,wi,coalesce(payload->>'interests',''),coalesce(payload->>'avoid',''),li);insert into gift_statuses(id) values(me);
 return jsonb_build_object('code',code,'id',me);
 else
 if me is null then raise exception 'Сначала вступите в игру';end if;
 update participants set name=nm,avatar=av where id=me;update wishlists set wish=wi,interests=coalesce(payload->>'interests',''),avoid=coalesce(payload->>'avoid',''),link=li where id=me;
 end if;
 elsif action='recover' then
 -- 256-bit bearer secret. Response stays generic, code is never logged or returned again.
 if me is not null then return jsonb_build_object('error','Эта сессия уже связана с участником');end if;
 code:=lower(btrim(coalesce(payload->>'code','')));
 if length(code)<>64 or code !~ '^[0-9a-f]{64}$' then return jsonb_build_object('error','Неверный секретный код');end if;
 select id into recovered_id from profiles where code_hash=extensions.digest(code,'sha256') for update;
 if recovered_id is null then return jsonb_build_object('error','Неверный секретный код');end if;
 update profiles set auth_user=uid where id=recovered_id;
 elsif action='recipient' then
 if g.phase='waiting' or me is null then raise exception 'Секрет ещё не готов';end if;
 update assignments set opened=true where assignments.giver=me returning assignments.receiver into v_receiver;
 return (select jsonb_build_object('name',p.name,'avatar',p.avatar,'wish',w.wish,'interests',w.interests,'avoid',w.avoid,'link',w.link) from participants p join wishlists w using(id) where p.id=v_receiver);
 elsif action='ready' then
 if g.phase<>'drawn' or me is null then raise exception 'Действие недоступно';end if;
 update gift_statuses set ready=true where id=me;
 elsif action in ('messages','send') then
 if g.phase='waiting' or me is null then raise exception 'Переписка откроется после жеребьёвки';end if;
 v_side:=payload->>'channel';
 if v_side='outgoing' then v_giver:=me;else if v_side<>'incoming' then raise exception 'Неверный канал';end if;select a.giver into v_giver from assignments a where a.receiver=me;end if;
 if action='send' then
 if g.phase<>'drawn' then raise exception 'Игра завершена';end if;
 if (select count(*) from anonymous_messages m where m.giver=v_giver and m.side=case when v_side='outgoing' then 'santa' else 'recipient' end and m.created_at>now()-interval '1 minute')>=5 then return jsonb_build_object('error','Не больше 5 сообщений в минуту');end if;
 insert into anonymous_messages(giver,side,body) values(v_giver,case when v_side='outgoing' then 'santa' else 'recipient' end,btrim(payload->>'body'));
 end if;
 return coalesce((select jsonb_agg(jsonb_build_object('id',m.id,'side',m.side,'body',m.body,'created_at',m.created_at) order by m.id) from anonymous_messages m where m.giver=v_giver),'[]'::jsonb);
 elsif action in ('registration','date','remove','draw','finish') then
 if not adm then raise exception 'Только для организатора';end if;
 if action='finish' then
 if g.phase<>'drawn' then raise exception 'Сначала проведите жеребьёвку';end if;
 update games set phase='finished',registration=false where id=1;
 else
 if g.phase<>'waiting' then raise exception 'Жеребьёвка уже состоялась';end if;
 if action='registration' then update games set registration=(payload->>'open')::boolean where id=1;
 elsif action='date' then update games set exchange=nullif(payload->>'date','')::timestamptz where id=1;
 elsif action='remove' then delete from profiles where id=(payload->>'id')::uuid;
 elsif action='draw' then
 select array_agg(id order by id) into a from participants;n:=coalesce(array_length(a,1),0);
 if n<3 then raise exception 'Нужно минимум 3 участника';end if;
 -- Fisher-Yates with rejection sampling: unbiased CSPRNG, one random cycle.
 for i in reverse n..2 loop
 lim:=4294967296-(4294967296%i);
 loop bytes:=extensions.gen_random_bytes(4);x:=get_byte(bytes,0)::bigint*16777216+get_byte(bytes,1)::bigint*65536+get_byte(bytes,2)::bigint*256+get_byte(bytes,3);exit when x<lim;end loop;
 j:=(x%i)::int+1;tmp:=a[i];a[i]:=a[j];a[j]:=tmp;
 end loop;
 for i in 1..n loop insert into assignments(giver,receiver) values(a[i],a[(i%n)+1]);end loop;
 update games set phase='drawn',registration=false where id=1;
 end if;end if;
 else raise exception 'Неизвестное действие';end if;
 return '{}'::jsonb;
end $$;
revoke all on function public.santa(text,jsonb) from public,anon;
grant execute on function public.santa(text,jsonb) to authenticated;
commit;
