begin;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists santa_private;
revoke all on schema santa_private from public,anon,authenticated;
create table if not exists public.games(id int primary key check(id=1),phase text not null default 'waiting' check(phase in ('waiting','drawn','finished')),registration boolean not null default true,exchange timestamptz);
insert into public.games(id) values(1) on conflict do nothing;
create table if not exists public.profiles(id uuid primary key default gen_random_uuid(),auth_user uuid unique references auth.users(id));
create table if not exists public.participants(id uuid primary key references public.profiles(id) on delete cascade,game_id int not null default 1 references public.games(id),name text not null,avatar text not null default '🎄',created_at timestamptz not null default now());
create table if not exists public.wishlists(id uuid primary key references public.participants(id) on delete cascade,wish text not null default '',interests text not null default '',avoid text not null default '',link text not null default '');
create table if not exists public.assignments(giver uuid primary key references public.participants(id),receiver uuid unique not null references public.participants(id),opened boolean not null default false,check(giver<>receiver));
create table if not exists public.gift_statuses(id uuid primary key references public.participants(id) on delete cascade,ready boolean not null default false);
create table if not exists public.anonymous_messages(id bigint generated always as identity primary key,giver uuid not null references public.assignments(giver),side text not null check(side in ('santa','recipient')),body text not null check(length(body) between 1 and 1000),created_at timestamptz not null default now());
create index if not exists messages_giver_created on public.anonymous_messages(giver,created_at);
create table if not exists public.admin_roles(user_id uuid primary key references auth.users(id));
create table if not exists santa_private.rate_limits(uid uuid primary key,bucket timestamptz not null,hits int not null);
-- Non-destructive migration of accounts, wishes and assignments. No Auth users are created.
-- Keep obsolete legacy columns inaccessible rather than destroy old records.
do $$ begin if exists(select 1 from information_schema.columns where table_schema='public' and table_name='profiles' and column_name='code_hash') then alter table public.profiles alter column code_hash drop not null;end if;end $$;
alter table public.profiles add column if not exists password_epoch timestamptz not null default '-infinity';
alter table public.profiles add column if not exists blocked boolean not null default false;
alter table public.games add column if not exists auto_draw boolean not null default false;
alter table public.games add column if not exists round int not null default 1;
alter table public.games add column if not exists expected_count int not null default 4 check(expected_count between 3 and 100);
alter table public.games add column if not exists expected_names text[] not null default array['Булат','Азиза','Алсу','Ильназ'];
alter table public.participants add column if not exists membership text not null default 'pending' check(membership in ('pending','approved','rejected'));
update public.participants set membership='approved' where id in(select giver from public.assignments) and membership='pending';
create unique index if not exists one_approved_name on public.participants(lower(split_part(btrim(name),' ',1))) where membership='approved';
alter table public.admin_roles add column if not exists singleton boolean not null default true check(singleton);
-- Old anonymous organizer identities cannot administer the email/password application.
delete from public.admin_roles a using auth.users u where a.user_id=u.id and (coalesce(u.is_anonymous,false) or u.email_confirmed_at is null);
create unique index if not exists one_administrator on public.admin_roles(singleton);
-- Legacy private code tables, if present, remain inaccessible and unused.
create table if not exists santa_private.reset_requests(uid uuid primary key,session_id uuid not null,token_hash bytea not null,expires_at timestamptz not null,round int not null);
do $$ declare t text;begin foreach t in array array['games','profiles','participants','wishlists','assignments','gift_statuses','anonymous_messages','admin_roles'] loop execute format('alter table public.%I enable row level security',t);execute format('revoke all on public.%I from public,anon,authenticated',t);end loop;end $$;
revoke all on santa_private.rate_limits,santa_private.reset_requests from public,anon,authenticated;

create or replace function santa_private.session_ok() returns boolean language sql stable security definer set search_path=pg_catalog,public as $$
 select exists(select 1 from auth.users u join auth.sessions s on s.user_id=u.id left join public.profiles p on p.auth_user=u.id where u.id=auth.uid() and u.email_confirmed_at is not null and not coalesce(u.is_anonymous,false) and s.id=nullif(auth.jwt()->>'session_id','')::uuid and s.created_at>=coalesce(p.password_epoch,'-infinity'::timestamptz));
$$;
create or replace function santa_private.on_signup() returns trigger language plpgsql security definer set search_path=pg_catalog,public as $$
declare g public.games; nm text; pid uuid;
begin
 if coalesce(new.is_anonymous,false) or new.email is null then return new;end if;
 select * into g from public.games where id=1 for update;
 if g.phase<>'waiting' or not g.registration then raise exception 'Регистрация закрыта';end if;
 nm:=btrim(coalesce(new.raw_user_meta_data->>'display_name',''));
 if length(nm) not between 2 and 80 then raise exception 'Укажите имя от 2 до 80 символов';end if;
 if (select count(*) from public.participants)>=100 then raise exception 'Лимит заявок. Обратитесь к организатору';end if;
 insert into profiles(auth_user) values(new.id) returning id into pid;
 insert into participants(id,name,avatar) values(pid,nm,'🎄');insert into wishlists(id,wish) values(pid,'');insert into gift_statuses(id) values(pid);
 return new;
end $$;
drop trigger if exists santa_signup on auth.users;
create trigger santa_signup after insert on auth.users for each row execute function santa_private.on_signup();
create or replace function santa_private.on_password_change() returns trigger language plpgsql security definer set search_path=pg_catalog,public as $$
begin
 if old.encrypted_password is distinct from new.encrypted_password then update public.profiles set password_epoch=clock_timestamp() where auth_user=new.id;end if;
 return new;
end $$;
drop trigger if exists santa_password_change on auth.users;
create trigger santa_password_change after update of encrypted_password on auth.users for each row execute function santa_private.on_password_change();
create or replace function santa_private.admin_guard() returns trigger language plpgsql security definer set search_path=pg_catalog,public as $$
begin
 if not exists(select 1 from auth.users where id=new.user_id and email_confirmed_at is not null and not coalesce(is_anonymous,false)) then raise exception 'Администратором может быть только подтверждённый аккаунт. Укажите UUID Булата после его регистрации';end if;
 return new;
end $$;
drop trigger if exists santa_admin_guard on public.admin_roles;
create trigger santa_admin_guard before insert or update on public.admin_roles for each row execute function santa_private.admin_guard();
-- Shared, server-only cyclic draw. Lock prevents concurrent/manual/automatic duplication.
create or replace function santa_private.draw_cycle() returns void language plpgsql security definer set search_path=pg_catalog,public,extensions as $$
declare a uuid[]; i int;j int;n int;tmp uuid;bytes bytea;x bigint;lim bigint;g public.games;
begin
 select * into g from games where id=1 for update;
 if g.phase<>'waiting' then raise exception 'Жеребьёвка уже состоялась';end if;
 select array_agg(p.id order by p.id) into a from participants p where p.membership='approved';n:=coalesce(array_length(a,1),0);
 if n<3 then raise exception 'Нужно минимум 3 подтверждённых участника';end if;
 if exists(select 1 from participants p join wishlists w using(id) where p.membership='approved' and length(btrim(w.wish))<3) then raise exception 'Все подтверждённые участники должны заполнить пожелания';end if;
 for i in reverse n..2 loop
 lim:=4294967296-(4294967296%i);
 loop bytes:=extensions.gen_random_bytes(4);x:=get_byte(bytes,0)::bigint*16777216+get_byte(bytes,1)::bigint*65536+get_byte(bytes,2)::bigint*256+get_byte(bytes,3);exit when x<lim;end loop;
 j:=(x%i)::int+1;tmp:=a[i];a[i]:=a[j];a[j]:=tmp;
 end loop;
 for i in 1..n loop insert into assignments(giver,receiver) values(a[i],a[(i%n)+1]);end loop;
 update games set phase='drawn',registration=false where id=1;
end $$;
create or replace function santa_private.maybe_draw() returns void language plpgsql security definer set search_path=pg_catalog,public as $$
declare g public.games;
begin
 select * into g from games where id=1 for update;
 if g.phase='waiting' and g.auto_draw and (select count(*) from participants where membership='approved')=g.expected_count and (select count(*) from participants p join wishlists w using(id) where p.membership='approved' and length(btrim(w.wish))>=3)=g.expected_count then perform santa_private.draw_cycle();end if;
end $$;
create or replace function public.santa(action text,payload jsonb default '{}') returns jsonb language plpgsql security definer set search_path=pg_catalog,public,extensions as $$
declare uid uuid:=auth.uid(); me uuid;adm boolean:=false;g public.games;hits int;v_receiver uuid;v_giver uuid;v_side text;av text;wi text;li text;pid uuid;nm text;nonce text;new_count int;new_names text[];
begin
 select * into g from games where id=1 for update;
 if uid is null then
 if action<>'state' then raise exception 'Войдите в аккаунт';end if;
 return jsonb_build_object('phase',g.phase,'registration',g.registration,'exchange',g.exchange,'round',g.round,'expected_count',g.expected_count,'expected_names',to_jsonb(g.expected_names),'count',(select count(*) from participants where membership='approved'),'registered',0,'filled',0,'opened',0,'ready',0,'admin',false,'auto_draw',false,'people','[]'::jsonb,'me',null);
 end if;
 if not santa_private.session_ok() then return jsonb_build_object('error','SESSION_EXPIRED');end if;
 select id into me from profiles where auth_user=uid;
 select exists(select 1 from admin_roles where user_id=uid) into adm;
 insert into santa_private.rate_limits values(uid,clock_timestamp(),1) on conflict on constraint rate_limits_pkey do update set hits=case when santa_private.rate_limits.bucket<clock_timestamp()-interval '1 minute' then 1 else santa_private.rate_limits.hits+1 end,bucket=case when santa_private.rate_limits.bucket<clock_timestamp()-interval '1 minute' then clock_timestamp() else santa_private.rate_limits.bucket end returning rate_limits.hits into hits;
 if hits>60 then return jsonb_build_object('error','Слишком много запросов. Подождите минуту.');end if;
 if action='state' then
 return jsonb_build_object('phase',g.phase,'registration',g.registration,'exchange',g.exchange,'round',g.round,'expected_count',g.expected_count,'expected_names',to_jsonb(g.expected_names),'auto_draw',case when adm then g.auto_draw else false end,'admin',adm,'count',(select count(*) from participants where membership='approved'),'registered',case when adm then (select count(*) from participants) else 0 end,'filled',(select count(*) from participants p join wishlists w using(id) where p.membership='approved' and length(btrim(w.wish))>=3),'opened',(select count(*) from assignments where opened),'ready',(select count(*) from gift_statuses where ready),'people',coalesce((select jsonb_agg(jsonb_build_object('id',p.id,'name',p.name,'avatar',p.avatar,'membership',p.membership,'filled',length(btrim(w.wish))>=3)||case when adm then jsonb_build_object('user_id',pr.auth_user,'email',u.email,'confirmed',u.email_confirmed_at is not null) else '{}'::jsonb end order by p.created_at) from participants p join profiles pr using(id) join auth.users u on u.id=pr.auth_user join wishlists w on w.id=p.id where adm or p.membership='approved'),'[]'::jsonb),'me',(select to_jsonb(p)||to_jsonb(w)||jsonb_build_object('ready',s.ready) from participants p join wishlists w using(id) join gift_statuses s using(id) where p.id=me));
 elsif action='edit' then
 if g.phase<>'waiting' or me is null then raise exception 'Редактирование недоступно';end if;
 if not exists(select 1 from participants where id=me and membership in('pending','approved')) then raise exception 'Участие отклонено организатором';end if;
 av:=payload->>'avatar';wi:=btrim(payload->>'wish');li:=coalesce(payload->>'link','');
 if wi is null or length(wi) not between 3 and 2000 or av is null or av not in ('🎄','🦌','⛄','🎅','🐻‍❄️','🎁') or length(coalesce(payload->>'interests',''))>1000 or length(coalesce(payload->>'avoid',''))>1000 or length(li)>500 or (li<>'' and li !~ '^https?://') then raise exception 'Проверьте поля письма';end if;
 update participants set avatar=av where id=me;update wishlists set wish=wi,interests=coalesce(payload->>'interests',''),avoid=coalesce(payload->>'avoid',''),link=li where id=me;
 perform santa_private.maybe_draw();
 elsif action='recipient' then
 if g.phase='waiting' or not exists(select 1 from participants where id=me and membership='approved') then raise exception 'Получатель пока недоступен';end if;
 update assignments set opened=true where giver=me returning receiver into v_receiver;
 return (select jsonb_build_object('name',p.name,'avatar',p.avatar,'wish',w.wish,'interests',w.interests,'avoid',w.avoid,'link',w.link) from participants p join wishlists w using(id) where p.id=v_receiver);
 elsif action='ready' then
 if g.phase<>'drawn' or not exists(select 1 from assignments where giver=me) then raise exception 'Действие недоступно';end if;
 update gift_statuses set ready=true where id=me;
 elsif action in ('messages','send') then
 if g.phase='waiting' or not exists(select 1 from assignments where giver=me) then raise exception 'Переписка откроется после жеребьёвки';end if;
 v_side:=payload->>'channel';
 if v_side='outgoing' then v_giver:=me;elsif v_side='incoming' then select giver into v_giver from assignments where receiver=me;else raise exception 'Неверный канал';end if;
 if action='send' then
 if g.phase<>'drawn' then raise exception 'Игра завершена';end if;
 if (select count(*) from anonymous_messages m where m.giver=v_giver and m.side=case when v_side='outgoing' then 'santa' else 'recipient' end and m.created_at>now()-interval '1 minute')>=5 then return jsonb_build_object('error','Не больше 5 сообщений в минуту');end if;
 if payload->>'body' is null or length(btrim(payload->>'body')) not between 1 and 1000 then raise exception 'Сообщение должно содержать от 1 до 1000 символов';end if;
 insert into anonymous_messages(giver,side,body) values(v_giver,case when v_side='outgoing' then 'santa' else 'recipient' end,btrim(payload->>'body'));
 end if;
 return coalesce((select jsonb_agg(jsonb_build_object('id',m.id,'side',m.side,'body',m.body,'created_at',m.created_at) order by m.id) from anonymous_messages m where m.giver=v_giver),'[]'::jsonb);
 elsif action in ('registration','date','remove','approve','reject','draw','auto_draw','roster','finish','prepare_reset','reset') then
 if not adm then raise exception 'Только для администратора';end if;
 if action='prepare_reset' then
 nonce:=encode(extensions.gen_random_bytes(32),'hex');
 insert into santa_private.reset_requests values(uid,(auth.jwt()->>'session_id')::uuid,extensions.digest(nonce,'sha256'),clock_timestamp()+interval '2 minutes',g.round) on conflict on constraint reset_requests_pkey do update set session_id=excluded.session_id,token_hash=excluded.token_hash,expires_at=excluded.expires_at,round=excluded.round;
 return jsonb_build_object('token',nonce);
 elsif action='reset' then
 if payload->>'phrase' is distinct from 'СБРОСИТЬ' or not exists(select 1 from santa_private.reset_requests rr where rr.uid=auth.uid() and rr.session_id=(auth.jwt()->>'session_id')::uuid and rr.round=g.round and rr.expires_at>clock_timestamp() and rr.token_hash=extensions.digest(coalesce(payload->>'token',''),'sha256')) then raise exception 'Нужно повторно подтвердить сброс игры';end if;
 delete from anonymous_messages;delete from assignments;update gift_statuses set ready=false;update games set phase='waiting',registration=true,auto_draw=false,exchange=null,round=round+1 where id=1;delete from santa_private.reset_requests where reset_requests.uid=auth.uid();
 elsif action='finish' then
 if g.phase<>'drawn' then raise exception 'Сначала проведите жеребьёвку';end if;
 update games set phase='finished',registration=false where id=1;
 else
 if g.phase<>'waiting' then raise exception 'Состав участников заблокирован после жеребьёвки';end if;
 if action='registration' then update games set registration=(payload->>'open')::boolean where id=1;
 elsif action='roster' then
 new_count:=(payload->>'count')::int;
 if jsonb_typeof(payload->'names') is distinct from 'array' then raise exception 'Укажите список имён';end if;
 select array_agg(btrim(value)) into new_names from jsonb_array_elements_text(payload->'names');
 if new_count is null or new_count not between 3 and 100 or coalesce(cardinality(new_names),0)<>new_count or exists(select 1 from unnest(new_names) x where length(x) not between 2 and 80 or x ~ '[[:space:]]') or (select count(distinct lower(x)) from unnest(new_names) x)<>new_count then raise exception 'Укажите от 3 до 100 разных имён без пробелов; количество должно совпадать';end if;
 if exists(select 1 from participants p where p.membership='approved' and not exists(select 1 from unnest(new_names) x where lower(x)=lower(split_part(btrim(p.name),' ',1)))) then raise exception 'Сначала отклоните участие исключаемого человека';end if;
 update games set expected_count=new_count,expected_names=new_names,auto_draw=false where id=1;
 elsif action='date' then update games set exchange=nullif(payload->>'date','')::timestamptz where id=1;
 elsif action in ('approve','reject','remove') then
 pid:=(payload->>'id')::uuid;
 select name into nm from participants where id=pid for update;if not found then raise exception 'Участник не найден';end if;
 if action='approve' then
 if not exists(select 1 from participants p join profiles pr using(id) join auth.users u on u.id=pr.auth_user where p.id=pid and u.email_confirmed_at is not null and not coalesce(u.is_anonymous,false)) then raise exception 'Сначала участник должен подтвердить почту';end if;
 if not exists(select 1 from unnest(g.expected_names) x where lower(x)=lower(split_part(btrim(nm),' ',1))) then raise exception 'Имя не входит в ожидаемый список участников';end if;
 if (select count(*) from participants where membership='approved' and id<>pid)>=g.expected_count then raise exception 'Достигнуто ожидаемое количество участников';end if;
 update participants set membership='approved' where id=pid;
 elsif action='reject' then update participants set membership='rejected' where id=pid;
 else update profiles set blocked=true where id=pid;delete from participants where id=pid;
 end if;
 elsif action='draw' then perform santa_private.draw_cycle();
 elsif action='auto_draw' then update games set auto_draw=(payload->>'enabled')::boolean where id=1;
 end if;
 perform santa_private.maybe_draw();end if;
 else raise exception 'Неизвестное действие';end if;
 return '{}'::jsonb;
end $$;
revoke all on all functions in schema santa_private from public,anon,authenticated;
revoke all on function public.santa(text,jsonb) from public;
grant execute on function public.santa(text,jsonb) to anon,authenticated;

commit;
