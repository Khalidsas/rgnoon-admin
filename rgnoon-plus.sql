-- RGNOON+ : شغّله مرة في Supabase > SQL Editor. يضيف فقط ولا يعدل جداولك.
-- مهم: استبدل OWNER_EMAIL_HERE ببريد المالك قبل التشغيل.
create or replace function public.rg_is_owner() returns boolean language sql stable as
$$ select lower(coalesce(auth.jwt()->>'email','')) = lower('OWNER_EMAIL_HERE') $$;

create table if not exists public.ad_media(
  ad_id text primary key, path text not null, created_at timestamptz not null default now());

create table if not exists public.user_devices(
  user_id uuid not null references auth.users(id) on delete cascade,
  device_id text not null, user_label text, device_name text, device_type text, os text, browser text,
  first_seen timestamptz not null default now(), last_seen timestamptz not null default now(),
  primary key(user_id, device_id));

create table if not exists public.app_errors(
  id bigint generated always as identity primary key,
  user_id uuid references auth.users(id) on delete cascade,
  message text not null, stack text, page text, device_name text,
  status text not null default 'open' check (status in ('open','resolved')),
  created_at timestamptz not null default now());

alter table public.ad_media enable row level security;
alter table public.user_devices enable row level security;
alter table public.app_errors enable row level security;

drop policy if exists rg_media_read on public.ad_media;
create policy rg_media_read on public.ad_media for select to authenticated using (true);
drop policy if exists rg_media_owner on public.ad_media;
create policy rg_media_owner on public.ad_media for all to authenticated using (public.rg_is_owner()) with check (public.rg_is_owner());
drop policy if exists rg_devices_owner on public.user_devices;
create policy rg_devices_owner on public.user_devices for select to authenticated using (public.rg_is_owner());
drop policy if exists rg_errors_owner on public.app_errors;
create policy rg_errors_owner on public.app_errors for all to authenticated using (public.rg_is_owner()) with check (public.rg_is_owner());

revoke all on public.ad_media, public.user_devices, public.app_errors from anon;
grant select, insert, update, delete on public.ad_media, public.app_errors to authenticated;
grant select on public.user_devices to authenticated;

create or replace function public.rg_register_device(p_device_id text, p_name text, p_type text, p_os text, p_browser text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'auth required'; end if;
  if not exists(select 1 from public.user_devices where user_id=auth.uid() and device_id=left(p_device_id,64))
     and (select count(*) from public.user_devices where user_id=auth.uid()) >= 20 then return; end if;
  insert into public.user_devices(user_id,device_id,user_label,device_name,device_type,os,browser)
  values(auth.uid(), left(p_device_id,64), left(auth.jwt()->>'email',120), left(p_name,80), left(p_type,30), left(p_os,40), left(p_browser,40))
  on conflict(user_id,device_id) do update set device_name=excluded.device_name, device_type=excluded.device_type,
    os=excluded.os, browser=excluded.browser, last_seen=now();
end $$;

create or replace function public.rg_report_error(p_message text, p_stack text, p_page text, p_device text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'auth required'; end if;
  if (select count(*) from public.app_errors where user_id=auth.uid() and created_at > now() - interval '1 hour') >= 30 then return; end if;
  insert into public.app_errors(user_id,message,stack,page,device_name)
  values(auth.uid(), left(coalesce(p_message,'?'),500), left(p_stack,3000), left(p_page,200), left(p_device,80));
end $$;

revoke all on function public.rg_register_device(text,text,text,text,text), public.rg_report_error(text,text,text,text) from public, anon;
grant execute on function public.rg_register_device(text,text,text,text,text), public.rg_report_error(text,text,text,text) to authenticated;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('ad-images','ad-images',true,2097152,array['image/jpeg','image/png','image/webp'])
on conflict(id) do nothing;
drop policy if exists rg_img_owner on storage.objects;
create policy rg_img_owner on storage.objects for all to authenticated
  using (bucket_id='ad-images' and public.rg_is_owner()) with check (bucket_id='ad-images' and public.rg_is_owner());
