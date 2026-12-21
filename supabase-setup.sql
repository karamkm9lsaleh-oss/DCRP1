-- ============================================================
-- DARK CITY RP — Supabase setup (شغّله مرة واحدة في SQL Editor)
-- ============================================================

-- 1) الجداول
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'player',          -- 'player' أو 'admin'
  display_name text
);

create table if not exists public.docs (
  collection text not null,
  id text not null,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (collection, id)
);
create index if not exists docs_collection_idx on public.docs (collection);
alter table public.docs replica identity full;

-- 2) تفعيل التحديث اللحظي
do $$ begin
  alter publication supabase_realtime add table public.docs;
exception when duplicate_object then null; end $$;

-- 3) إنشاء ملف تعريف تلقائياً لكل مستخدم جديد
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, split_part(coalesce(new.email,'user'), '@', 1))
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- 4) دوال مساعدة
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin')
$$;

-- مجموعات إعدادات لا يعدّلها إلا الأدمن
create or replace function public.admin_only(c text) returns boolean
language sql immutable as $$
  select c = any (array['bizcfg','recfg','rbcfg','dmcfg','wcfg','cjobs','cjreview','wres','wweap'])
$$;

-- مجموعات سجلات: إضافة فقط للاعبين، والأدمن فقط يعدّل أو يحذف
create or replace function public.append_only(c text) returns boolean
language sql immutable as $$
  select c = any (array['logs','wglog','wclog','rblog','bizlog','relog','bizpay','retax','rerent','cjhist'])
$$;

-- مجموعات كل مستند فيها يخص صاحب الحساب فقط (المعرّف = id المستخدم)
create or replace function public.own_doc_only(c text) returns boolean
language sql immutable as $$
  select c = any (array['cjproofs','chars'])
$$;

-- دمج جزئي ذري (يستخدمه update)
create or replace function public.doc_merge(p_col text, p_id text, p_patch jsonb) returns void
language sql security invoker as $$
  update public.docs set data = data || p_patch, updated_at = now()
  where collection = p_col and id = p_id
$$;

-- 5) سياسات الأمان RLS
alter table public.profiles enable row level security;
alter table public.docs enable row level security;

drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_admin());

drop policy if exists docs_select on public.docs;
create policy docs_select on public.docs for select to authenticated
  using (collection <> 'cjproofs' or id = auth.uid()::text or public.is_admin());

drop policy if exists docs_insert on public.docs;
create policy docs_insert on public.docs for insert to authenticated
  with check (
    public.is_admin()
    or (not public.admin_only(collection)
        and (not public.own_doc_only(collection) or id = auth.uid()::text))
  );

drop policy if exists docs_update on public.docs;
create policy docs_update on public.docs for update to authenticated
  using (
    public.is_admin()
    or (not public.admin_only(collection) and not public.append_only(collection)
        and (not public.own_doc_only(collection) or id = auth.uid()::text))
  )
  with check (
    public.is_admin()
    or (not public.admin_only(collection) and not public.append_only(collection)
        and (not public.own_doc_only(collection) or id = auth.uid()::text))
  );

drop policy if exists docs_delete on public.docs;
create policy docs_delete on public.docs for delete to authenticated
  using (
    public.is_admin()
    or (not public.admin_only(collection) and not public.append_only(collection)
        and (not public.own_doc_only(collection) or id = auth.uid()::text))
  );

grant usage on schema public to authenticated;
grant select, insert, update, delete on public.docs to authenticated;
grant select on public.profiles to authenticated;
grant execute on function public.doc_merge(text, text, jsonb) to authenticated;
grant execute on function public.is_admin() to authenticated;

-- 6) اجعل نفسك أدمن (بعد أن تسجّل حساباً من الموقع): غيّر الإيميل ثم شغّل
-- update public.profiles set role = 'admin'
--   where id = (select id from auth.users where email = 'YOUR_EMAIL@example.com');
