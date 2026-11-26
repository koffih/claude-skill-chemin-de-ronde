-- A deliberately broken "Supabase-like" database: every hole the database tower must see.
create role anon nologin; create role authenticated nologin; create role service_role nologin;
create schema auth; create table auth.users(id uuid primary key);
-- 1. a table anyone with the anon key can read, no RLS
create table public.clients(id int primary key, email text, password_hash text);
insert into public.clients select g, 'x'||g||'@ex.com', 'h' from generate_series(1,50) g;
grant select on public.clients to anon, authenticated;
-- 2. RLS on, but a policy that is always true, with write grants
create table public.orders(id int primary key, total numeric);
alter table public.orders enable row level security;
create policy tout on public.orders for all using (true) with check (true);
grant select, insert, update, delete on public.orders to anon;
-- 3. a correctly protected table (must NOT be reported)
create table public.safe(id int primary key, owner uuid);
alter table public.safe enable row level security;
create policy mine on public.safe for select to authenticated using (owner = '00000000-0000-0000-0000-000000000000'::uuid);
grant select on public.safe to authenticated;
-- 4. the leaked service_role key case: a service_role JWT written inside a function (fake signature)
create function public.trigger_extraction() returns text language plpgsql security definer as $f$
begin
  return 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UifQ.c2lnbmF0dXJlX2ZhdXNzZV9wb3VyX2xlX3Rlc3Q';
end $f$;
grant execute on function public.trigger_extraction() to anon;
-- 5. a Stripe live key in a column default
create table public.config(id int, k text default 'sk_live_FAKEFAKEFAKEFAKE1234567890');
-- 6. realtime broadcasting a table without RLS
create publication supabase_realtime for table public.clients;
-- 7. an md5 password and an extra superuser
set password_encryption = 'md5';
create role vieux login password 'motdepasse';
create role admin2 login superuser password 'x';
grant pg_execute_server_program to vieux;
-- 8. a trivial password (offline check) and a role that bypasses RLS
set password_encryption = 'scram-sha-256';
create role trivial login password 'changeme';
create role contourne login bypassrls password 'Zx9-long-unique-passphrase';
