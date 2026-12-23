-- Selbst registrieren über den Link einer Nutzergruppe, PIN zurücksetzen (23.12.2026)
-- Die Registrierung legt noch kein Konto an. Das macht erst die Freigabe durch den Admin (Edge Function «zugang»).

-- 1. Ein Link pro Nutzergruppe; neuer Token = alter Link gilt nicht mehr. Nur der Admin liest und ändert.
create table if not exists public.reg_links(
  gid text primary key,
  token text not null unique check (token ~ '^[0-9a-f]{32}$'),
  created_at timestamptz not null default now()
);
alter table public.reg_links enable row level security;
revoke all on public.reg_links from anon, authenticated;
grant select, insert, update, delete on public.reg_links to authenticated;
create policy "Links (Admin)" on public.reg_links for all to authenticated using (public.ist_admin()) with check (public.ist_admin());

-- 2. Offene Registrierungen. Schreiben nur die Edge Function; der Admin liest ohne PIN-Hash und Geheimnis.
create table if not exists public.registrierungen(
  id uuid primary key default gen_random_uuid(),
  gid text not null,
  name text not null,
  kuerzel text not null,
  email text not null,
  pin_hash text,
  geheim_hash text not null unique,
  status text not null default 'offen' check (status in ('offen','frei','nein')),
  user_id uuid references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.registrierungen enable row level security;
revoke all on public.registrierungen from anon, authenticated;
grant select (id,gid,name,kuerzel,email,status,created_at) on public.registrierungen to authenticated;
create policy "Registrierungen lesen (Admin)" on public.registrierungen for select to authenticated using (public.ist_admin());

-- 3. E-Mail und selbst eingetippter Name der Registrierten: nur für den Admin lesbar, darum nicht in «profiles»
create table if not exists public.kontakte(
  user_id uuid primary key references auth.users(id) on delete cascade,
  name text not null,
  email text not null unique
);
alter table public.kontakte enable row level security;
revoke all on public.kontakte from anon, authenticated;
grant select on public.kontakte to authenticated;
create policy "Kontakte lesen (Admin)" on public.kontakte for select to authenticated using (public.ist_admin());

-- 4. PIN zurückgesetzt: Bis ein eigener PIN gewählt ist, gibt es keinen Zugriff auf Daten
alter table public.profiles add column if not exists pin_neu boolean not null default false;
alter table public.pins add column if not exists start_bis timestamptz;
create or replace function public.ist_mitglied() returns boolean
language sql stable security definer set search_path='' as $$
  select exists(select 1 from public.profiles where id=auth.uid() and rolle in ('admin','mag') and not gesperrt and not pin_neu)
$$;
create or replace function public.ist_admin() returns boolean
language sql stable security definer set search_path='' as $$
  select exists(select 1 from public.profiles where id=auth.uid() and rolle='admin' and not gesperrt and not pin_neu)
$$;
create or replace function public.hw_ich() returns text
language plpgsql stable security definer set search_path='' as $$
declare n text;
begin
  select p.hw into n from public.profiles p where p.id=auth.uid() and p.rolle in ('hw','admin') and not p.gesperrt and not p.pin_neu;
  if n is null then raise exception 'kein Zugriff'; end if;
  return n;
end $$;
