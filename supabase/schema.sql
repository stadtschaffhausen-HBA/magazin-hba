-- Magazin HBA: Grundschema
-- Benutzerprofile mit Rolle (admin / mag)
create table public.profiles(
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null,
  rolle text not null default 'mag' check (rolle in ('admin','mag')),
  geraete text default '–',
  gesperrt boolean not null default false,
  aktiv timestamptz,
  created_at timestamptz not null default now()
);

-- Hilfsfunktionen für die Rechte
create or replace function public.ist_mitglied() returns boolean
language sql stable security definer set search_path='' as $$
  select exists(select 1 from public.profiles where id=auth.uid() and not gesperrt)
$$;
create or replace function public.ist_admin() returns boolean
language sql stable security definer set search_path='' as $$
  select exists(select 1 from public.profiles where id=auth.uid() and rolle='admin' and not gesperrt)
$$;

-- Alle Daten der App als Dokumente (Aufträge, Nachschub, Ausgaben, Meldungen, Artikel, Stammdaten, Einstellungen)
create table public.docs(
  kind text not null,
  id text not null,
  doc jsonb not null,
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid(),
  primary key(kind,id)
);
create index docs_kind_idx on public.docs(kind);

-- Einmal-Zugänge per Link / QR-Code (nur über Edge Function lesbar)
create table public.zugaenge(
  token_hash text primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  gueltig_bis timestamptz not null,
  benutzt timestamptz,
  created_at timestamptz not null default now()
);

-- Nummernkreise
create table public.zaehler(kind text primary key, wert int not null default 0);
insert into public.zaehler values ('nb',0),('aus',0),('artneu',0),('adm',0);
create or replace function public.naechste_nr(k text) returns int
language plpgsql security definer set search_path='' as $$
declare n int;
begin
  if not public.ist_mitglied() then raise exception 'kein Zugriff'; end if;
  update public.zaehler set wert=wert+1 where kind=k returning wert into n;
  return n;
end $$;

-- Rechte (Row Level Security)
alter table public.profiles enable row level security;
alter table public.docs enable row level security;
alter table public.zugaenge enable row level security;
alter table public.zaehler enable row level security;

create policy "Profile lesen" on public.profiles for select to authenticated using (public.ist_mitglied() or id=auth.uid());
create policy "Profile ändern (Admin)" on public.profiles for update to authenticated using (public.ist_admin()) with check (public.ist_admin());
create policy "Eigenes Profil aktiv" on public.profiles for update to authenticated using (id=auth.uid()) with check (id=auth.uid() and rolle=(select p.rolle from public.profiles p where p.id=auth.uid()) and gesperrt=false);

create policy "Docs lesen" on public.docs for select to authenticated using (public.ist_mitglied());
create policy "Docs schreiben" on public.docs for insert to authenticated with check (public.ist_mitglied());
create policy "Docs ändern" on public.docs for update to authenticated using (public.ist_mitglied()) with check (public.ist_mitglied());
create policy "Docs löschen (Admin)" on public.docs for delete to authenticated using (public.ist_admin());
create policy "Zähler lesen" on public.zaehler for select to authenticated using (public.ist_mitglied());
-- zugaenge: keine Policy = nur Server (Edge Function) hat Zugriff

revoke execute on function public.naechste_nr(text) from anon, public;
grant execute on function public.naechste_nr(text) to authenticated;

-- Live-Aktualisierung für alle Geräte
alter publication supabase_realtime add table public.docs;
alter publication supabase_realtime add table public.profiles;

-- Dateien (Fotos Lagerplatz, Bestellbestätigungen, PDFs)
insert into storage.buckets(id,name,public) values ('dateien','dateien',false) on conflict do nothing;
create policy "Dateien lesen" on storage.objects for select to authenticated using (bucket_id='dateien' and public.ist_mitglied());
create policy "Dateien hochladen" on storage.objects for insert to authenticated with check (bucket_id='dateien' and public.ist_mitglied());
create policy "Dateien ersetzen" on storage.objects for update to authenticated using (bucket_id='dateien' and public.ist_mitglied());

-- Neues Konto: das allererste wird Admin. Danach nur noch Konten, die der Admin über die App anlegt.
create or replace function public.neues_konto() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if not exists(select 1 from public.profiles where rolle='admin') then
    insert into public.profiles(id,name,rolle) values (new.id, coalesce(new.raw_user_meta_data->>'name','Admin'),'admin');
  elsif coalesce(new.raw_app_meta_data->>'erstellt_von','')='app' then
    insert into public.profiles(id,name,rolle) values (new.id, coalesce(new.raw_app_meta_data->>'name','Benutzer'), coalesce(new.raw_app_meta_data->>'rolle','mag'));
  else
    raise exception 'Registrierung geschlossen';
  end if;
  return new;
end $$;
create trigger nach_neuem_konto after insert on auth.users for each row execute function public.neues_konto();

-- Erste Admin-Registrierung sofort bestätigen (kein Mail-Link nötig)
create or replace function public.erstes_konto_bestaetigen() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if not exists(select 1 from public.profiles where rolle='admin') then
    new.email_confirmed_at := coalesce(new.email_confirmed_at, now());
  end if;
  return new;
end $$;
create trigger vor_neuem_konto before insert on auth.users for each row execute function public.erstes_konto_bestaetigen();

-- Gibt es schon einen Admin? (für die Anmeldeseite, ohne Daten preiszugeben)
create or replace function public.admin_vorhanden() returns boolean
language sql stable security definer set search_path='' as $$ select exists(select 1 from public.profiles where rolle='admin') $$;
grant execute on function public.admin_vorhanden() to anon, authenticated;
revoke execute on function public.ist_mitglied() from anon;
revoke execute on function public.ist_admin() from anon;

-- 17.12.2026: Neue Konten aus der App werden vorher in «anlagen» vorgemerkt.
-- Grund: beim Anlegen kennt der Trigger die app_metadata noch nicht → «Registrierung geschlossen».
create table if not exists public.anlagen(
  email text primary key,
  name text not null,
  rolle text not null default 'mag' check (rolle in ('admin','mag')),
  created_at timestamptz not null default now()
);
alter table public.anlagen enable row level security;
create or replace function public.neues_konto() returns trigger
language plpgsql security definer set search_path='' as $$
declare a record;
begin
  if not exists(select 1 from public.profiles where rolle='admin') then
    insert into public.profiles(id,name,rolle) values (new.id, coalesce(new.raw_user_meta_data->>'name','Admin'),'admin');
    return new;
  end if;
  select * into a from public.anlagen where email=lower(new.email) and created_at > now() - interval '10 minutes';
  if found then
    insert into public.profiles(id,name,rolle) values (new.id, a.name, a.rolle);
    delete from public.anlagen where email=a.email;
    return new;
  end if;
  raise exception 'Registrierung geschlossen';
end $$;
