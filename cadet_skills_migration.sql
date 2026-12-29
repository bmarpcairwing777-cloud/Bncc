-- ============================================================
-- BMARPC BNCC Air Wing — Cadet Skills & Readiness
-- One row per cadet_no. Run ONCE in Supabase:
--   Database → SQL Editor → New query → paste & run
-- (or https://app.supabase.com/dashboard/project/<your-project>/sql)
-- ============================================================

create table if not exists public.cadet_skills (
  cadet_no             text not null unique references public.cadets(cadet_no) on delete cascade,
  drill_bearing        integer not null default 0 check (drill_bearing between 0 and 100),
  aviation_knowledge   integer not null default 0 check (aviation_knowledge between 0 and 100),
  physical_fitness     integer not null default 0 check (physical_fitness between 0 and 100),
  marksmanship         integer not null default 0 check (marksmanship between 0 and 100),
  fieldcraft_navigation integer not null default 0 check (fieldcraft_navigation between 0 and 100),
  leadership_command   integer not null default 0 check (leadership_command between 0 and 100),
  discipline_conduct   integer not null default 0 check (discipline_conduct between 0 and 100),
  first_aid_service    integer not null default 0 check (first_aid_service between 0 and 100),
  notes                text default '',
  created_at           timestamptz default now(),
  updated_at           timestamptz default now(),
  updated_by           text
);

alter table public.cadet_skills enable row level security;

-- All reads/writes go through the backend service-role key (admin endpoints),
-- so only service_role needs a policy here. No direct client access.
create policy "service role full access on cadet_skills"
  on public.cadet_skills for all
  to service_role
  using (true) with check (true);

create index if not exists idx_cadet_skills_cadet_no on public.cadet_skills(cadet_no);
