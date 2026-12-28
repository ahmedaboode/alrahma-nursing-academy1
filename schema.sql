-- Al-Rahma Nursing Academy database schema
-- Run this entire script in Supabase SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  email text,
  role text not null default 'student' check (role in ('student','admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.enrollments (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.profiles(id) on delete cascade,
  course_id text not null,
  status text not null default 'active' check (status in ('active','completed','withdrawn')),
  progress_percent integer not null default 0 check (progress_percent between 0 and 100),
  created_at timestamptz not null default now(),
  unique(student_id, course_id)
);

create table if not exists public.quiz_results (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.profiles(id) on delete cascade,
  course_id text not null,
  score numeric(5,2) not null check (score between 0 and 100),
  created_at timestamptz not null default now()
);

create table if not exists public.certificates (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.profiles(id) on delete cascade,
  course_id text not null,
  certificate_code text not null unique default upper(substr(encode(gen_random_bytes(8),'hex'),1,12)),
  issued_at timestamptz not null default now()
);

-- Create a profile automatically for every new auth account.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, full_name, email)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name',''), new.email)
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

alter table public.profiles enable row level security;
alter table public.enrollments enable row level security;
alter table public.quiz_results enable row level security;
alter table public.certificates enable row level security;

-- Helper avoids recursive profile policies.
create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;

create policy "Students read own profile; admins read all"
on public.profiles for select to authenticated
using (id = auth.uid() or public.is_admin());

create policy "Students update own basic profile"
on public.profiles for update to authenticated
using (id = auth.uid() and role = 'student')
with check (id = auth.uid() and role = 'student');

create policy "Students read own enrollments; admins read all"
on public.enrollments for select to authenticated
using (student_id = auth.uid() or public.is_admin());

create policy "Students enroll themselves"
on public.enrollments for insert to authenticated
with check (student_id = auth.uid());

create policy "Students update own enrollment progress"
on public.enrollments for update to authenticated
using (student_id = auth.uid() or public.is_admin())
with check (student_id = auth.uid() or public.is_admin());

create policy "Students read own quiz results; admins read all"
on public.quiz_results for select to authenticated
using (student_id = auth.uid() or public.is_admin());

create policy "Students insert own quiz results"
on public.quiz_results for insert to authenticated
with check (student_id = auth.uid());

create policy "Students read own certificates; admins read all"
on public.certificates for select to authenticated
using (student_id = auth.uid() or public.is_admin());

-- IMPORTANT: After registering your own account, promote it to admin using:
-- update public.profiles set role = 'admin' where email = 'YOUR_ADMIN_EMAIL';
-- Run that statement manually in SQL Editor, then sign out and back in.
