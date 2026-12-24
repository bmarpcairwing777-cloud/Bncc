-- Migration: add Date of Birth (birth certificate) + Birth Registration Number
-- to the existing public.cadets and public.cadet_registration_requests tables.
-- Does NOT rename or alter any existing columns. Both columns are nullable so
-- older rows stay valid. Safe to run more than once
-- (add column if not exists = no-op if the column already exists).
--
-- Run in Supabase SQL Editor, then restart the Render backend so the
-- Supabase client reloads its schema cache.

alter table public.cadets add column if not exists date_of_birth date;
alter table public.cadets add column if not exists birth_registration_number text;

alter table public.cadet_registration_requests add column if not exists date_of_birth date;
alter table public.cadet_registration_requests add column if not exists birth_registration_number text;
