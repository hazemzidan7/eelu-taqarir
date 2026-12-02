-- =====================================================================
-- تقارير — منصة نماذج الصيانة
-- Supabase schema, access rules (RLS) and server-side business rules.
-- Run once in Supabase → SQL Editor → New query → paste → Run.
-- Safe to re-run: everything is created "if not exists" / "or replace".
-- =====================================================================

-- ---------- Tables ----------
create table if not exists public.centers (
  id   text primary key,
  name text not null,
  sort int  not null default 100
);

create table if not exists public.settings (
  id      int primary key default 1 check (id = 1),
  dept    text not null default 'IT Department',
  form_no text not null default 'EELUPTTSF080801',
  issue   text not null default 'إصدار(01) ، تاريخ الاصدار: 2023/12/17',
  logo    text
);

create table if not exists public.profiles (
  id        uuid primary key references auth.users(id) on delete cascade,
  name      text not null default '',
  email     text not null default '',
  role      text not null default 'engineer' check (role in ('admin','supervisor','engineer')),
  center_id text references public.centers(id) on delete set null,
  sig       text,
  active    boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.days (
  center_id  text not null references public.centers(id) on delete cascade,
  date       date not null,
  engineers  uuid[] not null default '{}',
  first_at   timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (center_id, date)
);

create table if not exists public.items (
  center_id text not null,
  date      date not null,
  n         int  not null check (n between 1 and 14),
  result    text not null default '',
  fault     text not null default '',
  action    text not null default '',
  resolved  boolean not null default true,
  by_user   uuid references public.profiles(id) on delete set null,
  at        timestamptz not null default now(),
  primary key (center_id, date, n),
  foreign key (center_id, date) references public.days(center_id, date) on delete cascade
);

create table if not exists public.weeks (
  center_id    text not null references public.centers(id) on delete cascade,
  week_start   date not null,
  status       text not null default 'draft' check (status in ('draft','submitted','sup_approved','approved','returned')),
  submitted_at timestamptz,
  submitted_by uuid references public.profiles(id) on delete set null,
  sup_by       uuid references public.profiles(id) on delete set null,
  sup_at       timestamptz,
  admin_by     uuid references public.profiles(id) on delete set null,
  admin_at     timestamptz,
  note         text not null default '',
  returns      int  not null default 0,
  primary key (center_id, week_start)
);

create table if not exists public.week_history (
  id         bigint generated always as identity primary key,
  center_id  text not null,
  week_start date not null,
  action     text not null,
  by_user    uuid references public.profiles(id) on delete set null,
  at         timestamptz not null default now(),
  note       text not null default ''
);
create index if not exists week_history_week on public.week_history(center_id, week_start);
create index if not exists items_date on public.items(date);
create index if not exists days_date on public.days(date);

-- ---------- Seed: study branches + settings ----------
insert into public.centers(id, name, sort) values
 ('hq','المقر الرئيسي',1),('ainshams','عين شمس',2),('assiut','أسيوط',3),('alex','الإسكندرية',4),
 ('menofia','المنوفية',5),('sohag','سوهاج',6),('benisuef','بني سويف',7),('minya','المنيا',8),
 ('qena','قنا',9),('hurghada','الغردقة',10),('aswan','أسوان',11),('ismailia','الإسماعيلية',12),
 ('sadat','السادات',13),('fayoum','الفيوم',14),('tanta','طنطا',15)
on conflict (id) do nothing;
insert into public.settings(id) values (1) on conflict (id) do nothing;

-- ---------- Helpers (who is calling) ----------
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid() and active
$$;
create or replace function public.my_center() returns text
language sql stable security definer set search_path = public as $$
  select center_id from public.profiles where id = auth.uid() and active
$$;
create or replace function public.is_staff() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.my_role() in ('admin','supervisor'), false)
$$;

-- Saturday that starts the week containing d
create or replace function public.week_of(d date) returns date
language sql immutable as $$ select d - ((extract(dow from d)::int + 1) % 7) $$;

-- Thursday 23:59:59 Cairo time
create or replace function public.week_deadline(ws date) returns timestamptz
language sql immutable as $$ select ((ws + 5)::timestamp + interval '23:59:59') at time zone 'Africa/Cairo' $$;

-- an engineer may change a week only while it is a draft or was returned
create or replace function public.week_editable(c text, d date) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select status in ('draft','returned') from public.weeks
                   where center_id = c and week_start = public.week_of(d)), true)
$$;

create or replace function public.can_edit_center_day(c text, d date) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.my_role() = 'engineer' and public.my_center() = c and public.week_editable(c, d), false)
$$;

-- ---------- New auth users get a profile (first one ever becomes admin) ----------
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  -- Never trust role/center sent by the client: the first user ever becomes the
  -- admin; everyone else starts as an INACTIVE engineer until the platform's
  -- user screen (server side) sets their role, center and activates them.
  insert into public.profiles(id, email, name, role, active)
  values (
    new.id, coalesce(new.email,''),
    split_part(coalesce(new.email,''),'@',1),
    case when not exists (select 1 from public.profiles where role = 'admin') then 'admin' else 'engineer' end,
    not exists (select 1 from public.profiles where role = 'admin')
  )
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Users may edit their own name/signature only; role, center, active and email
-- change only by an admin (or a supervisor, for engineers).
create or replace function public.guard_profile() returns trigger
language plpgsql security definer set search_path = public as $$
declare r text := public.my_role();
begin
  if auth.uid() is null then return new; end if;            -- service role / SQL editor
  if r = 'admin' then
    if new.id = auth.uid() and (new.role <> 'admin' or not new.active) then
      raise exception 'لا يمكنك إيقاف حسابك أو تغيير دوره';
    end if;
    return new;
  end if;
  if r = 'supervisor' and old.role = 'engineer' and new.role = 'engineer' then return new; end if;
  if new.id = auth.uid() and new.role = old.role and new.center_id is not distinct from old.center_id
     and new.active = old.active and new.email = old.email then return new; end if;
  raise exception 'ليس لديك صلاحية لتعديل هذه البيانات';
end $$;
drop trigger if exists guard_profile on public.profiles;
create trigger guard_profile before update on public.profiles
  for each row execute function public.guard_profile();

-- ---------- Row level security ----------
alter table public.centers      enable row level security;
alter table public.settings     enable row level security;
alter table public.profiles     enable row level security;
alter table public.days         enable row level security;
alter table public.items        enable row level security;
alter table public.weeks        enable row level security;
alter table public.week_history enable row level security;

drop policy if exists centers_read  on public.centers;
drop policy if exists centers_admin on public.centers;
create policy centers_read  on public.centers for select to authenticated using (true);
create policy centers_admin on public.centers for all    to authenticated using (public.my_role() = 'admin') with check (public.my_role() = 'admin');

-- the login page shows the logo, so settings are readable before sign-in
drop policy if exists settings_read  on public.settings;
drop policy if exists settings_admin on public.settings;
create policy settings_read  on public.settings for select to anon, authenticated using (true);
create policy settings_admin on public.settings for all    to authenticated using (public.my_role() = 'admin') with check (public.my_role() = 'admin');

drop policy if exists profiles_read   on public.profiles;
drop policy if exists profiles_update on public.profiles;
create policy profiles_read   on public.profiles for select to authenticated using (public.my_role() is not null);
create policy profiles_update on public.profiles for update to authenticated
  using (id = auth.uid() or public.my_role() = 'admin' or (public.my_role() = 'supervisor' and role = 'engineer'));

drop policy if exists days_read  on public.days;
drop policy if exists days_write on public.days;
create policy days_read  on public.days for select to authenticated using (public.is_staff() or center_id = public.my_center());
create policy days_write on public.days for all    to authenticated
  using (public.can_edit_center_day(center_id, date)) with check (public.can_edit_center_day(center_id, date));

drop policy if exists items_read  on public.items;
drop policy if exists items_write on public.items;
create policy items_read  on public.items for select to authenticated using (public.is_staff() or center_id = public.my_center());
create policy items_write on public.items for all    to authenticated
  using (public.can_edit_center_day(center_id, date)) with check (public.can_edit_center_day(center_id, date) and by_user = auth.uid());

-- weeks and history change only through the functions below
drop policy if exists weeks_read on public.weeks;
create policy weeks_read on public.weeks for select to authenticated using (public.is_staff() or center_id = public.my_center());
drop policy if exists history_read on public.week_history;
create policy history_read on public.week_history for select to authenticated using (public.is_staff() or center_id = public.my_center());

-- ---------- Business actions ----------
-- record that the caller worked on a day (creates the day on first use)
create or replace function public.touch_day(c text, d date) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.can_edit_center_day(c, d) then raise exception 'لا يمكن التعديل على هذا اليوم'; end if;
  insert into public.days(center_id, date, engineers) values (c, d, array[auth.uid()])
  on conflict (center_id, date) do update
    set updated_at = now(),
        engineers = case when auth.uid() = any(days.engineers) then days.engineers else days.engineers || auth.uid() end;
end $$;

create or replace function public.submit_week(c text, ws date) returns void
language plpgsql security definer set search_path = public as $$
declare st text;
begin
  if coalesce(public.my_role(),'') <> 'engineer' or coalesce(public.my_center(),'') <> c then raise exception 'ليس لديك صلاحية لتسليم هذا التقرير'; end if;
  select status into st from public.weeks where center_id = c and week_start = ws;
  if st is not null and st not in ('draft','returned') then raise exception 'تم تسليم التقرير بالفعل'; end if;
  insert into public.weeks(center_id, week_start, status, submitted_at, submitted_by, note)
  values (c, ws, 'submitted', now(), auth.uid(), '')
  on conflict (center_id, week_start) do update
    set status = 'submitted', submitted_at = now(), submitted_by = auth.uid(), note = '';
  insert into public.week_history(center_id, week_start, action, by_user) values (c, ws, 'تسليم', auth.uid());
end $$;

create or replace function public.unsubmit_week(c text, ws date) returns void
language plpgsql security definer set search_path = public as $$
declare st text;
begin
  if coalesce(public.my_role(),'') <> 'engineer' or coalesce(public.my_center(),'') <> c then raise exception 'ليس لديك صلاحية'; end if;
  select status into st from public.weeks where center_id = c and week_start = ws;
  if st is distinct from 'submitted' then raise exception 'بدأ المشرف مراجعة التقرير، ولا يمكن سحبه الآن'; end if;
  if now() > public.week_deadline(ws) then raise exception 'انتهى موعد التسليم، ولا يمكن سحب التقرير'; end if;
  update public.weeks set status = 'draft', submitted_at = null, submitted_by = null
   where center_id = c and week_start = ws;
  insert into public.week_history(center_id, week_start, action, by_user) values (c, ws, 'سحب التسليم', auth.uid());
end $$;

-- decision: 'approve' or 'return'
drop function if exists public.review_week(text, date, text, text);
create or replace function public.review_week(c text, ws date, decision text, p_note text default '') returns void
language plpgsql security definer set search_path = public as $$
declare st text; r text := coalesce(public.my_role(),'');
begin
  select status into st from public.weeks where center_id = c and week_start = ws;
  if r not in ('admin','supervisor') then raise exception 'ليس لديك صلاحية'; end if;
  if decision = 'return' then
    if coalesce(trim(p_note),'') = '' then raise exception 'يرجى كتابة سبب الإعادة'; end if;
    if not (st = 'submitted' or (st = 'sup_approved' and r = 'admin')) then raise exception 'لا يمكن إعادة التقرير في حالته الحالية'; end if;
    update public.weeks set status = 'returned', note = p_note, returns = returns + 1 where center_id = c and week_start = ws;
    insert into public.week_history(center_id, week_start, action, by_user, note) values (c, ws, 'إعادة للتعديل', auth.uid(), p_note);
  elsif decision = 'approve' then
    if st = 'submitted' then
      update public.weeks set status = 'sup_approved', sup_by = auth.uid(), sup_at = now(), note = coalesce(p_note,'') where center_id = c and week_start = ws;
      insert into public.week_history(center_id, week_start, action, by_user, note) values (c, ws, 'اعتماد المشرف', auth.uid(), coalesce(p_note,''));
    elsif st = 'sup_approved' and r = 'admin' then
      update public.weeks set status = 'approved', admin_by = auth.uid(), admin_at = now(), note = coalesce(p_note,'') where center_id = c and week_start = ws;
      insert into public.week_history(center_id, week_start, action, by_user, note) values (c, ws, 'اعتماد نهائي', auth.uid(), coalesce(p_note,''));
    else
      raise exception 'لا يمكن اعتماد التقرير في حالته الحالية';
    end if;
  else
    raise exception 'إجراء غير معروف';
  end if;
end $$;

grant execute on function public.touch_day(text, date), public.submit_week(text, date),
  public.unsubmit_week(text, date), public.review_week(text, date, text, text) to authenticated;
revoke execute on function public.touch_day(text, date), public.submit_week(text, date),
  public.unsubmit_week(text, date), public.review_week(text, date, text, text) from anon;

-- table privileges (row level security above decides which rows)
grant usage on schema public to anon, authenticated;
grant select on public.settings to anon;
grant select, insert, update, delete on public.centers, public.settings, public.profiles,
  public.days, public.items to authenticated;
grant select on public.weeks, public.week_history to authenticated;
