-- Push-Nachrichten (Web-Push) für Magazin HBA
-- Schlüssel (vapid_public, vapid_private, push_geheim) liegen im Supabase-Tresor (Vault), nicht hier.
create extension if not exists pg_net;

-- Ein Eintrag pro Gerät/Browser, auf dem Push eingeschaltet ist
create table if not exists public.push_abos(
  endpoint text primary key,
  user_id uuid not null references auth.users on delete cascade,
  p256dh text not null,
  auth text not null,
  geraet text,
  created_at timestamptz default now()
);
alter table public.push_abos enable row level security;
-- Lesen: eigene Geräte; Admin sieht alle (Geräteliste). Schreiben nur über die Funktionen unten.
create policy push_lesen on public.push_abos for select to authenticated
  using (user_id = auth.uid() or exists(select 1 from public.profiles p where p.id = auth.uid() and p.rolle = 'admin'));

-- Gerät anmelden (ersetzt ein altes Abo desselben Browsers, auch von einem anderen Benutzer)
create or replace function public.push_anmelden(p_endpoint text, p_p256dh text, p_auth text, p_geraet text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'nicht angemeldet'; end if;
  delete from push_abos where endpoint = p_endpoint;
  insert into push_abos(endpoint, user_id, p256dh, auth, geraet) values (p_endpoint, auth.uid(), p_p256dh, p_auth, left(p_geraet, 40));
end $$;
-- Gerät abmelden (nur eigenes)
create or replace function public.push_abmelden(p_endpoint text)
returns void language sql security definer set search_path = public as $$
  delete from push_abos where endpoint = p_endpoint and user_id = auth.uid();
$$;
revoke all on function public.push_anmelden(text,text,text,text) from public, anon;
revoke all on function public.push_abmelden(text) from public, anon;
grant execute on function public.push_anmelden(text,text,text,text) to authenticated;
grant execute on function public.push_abmelden(text) to authenticated;

-- Schlüssel für die Edge Function (nur service_role)
create or replace function public.push_cfg()
returns json language sql security definer set search_path = public as $$
  select json_build_object(
    'pub', (select decrypted_secret from vault.decrypted_secrets where name = 'vapid_public'),
    'priv', (select decrypted_secret from vault.decrypted_secrets where name = 'vapid_private'),
    'geheim', (select decrypted_secret from vault.decrypted_secrets where name = 'push_geheim'));
$$;
revoke all on function public.push_cfg() from public, anon, authenticated;
grant execute on function public.push_cfg() to service_role;

-- Bei jeder neuen Meldung (docs, kind = 'msg') die Edge Function «push» aufrufen
create or replace function public.push_bei_meldung()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.kind = 'msg' then
    perform net.http_post(
      url := 'https://nothprdbadeqjdwvscvz.supabase.co/functions/v1/push',
      headers := jsonb_build_object('Content-Type', 'application/json',
        'x-push-geheim', (select decrypted_secret from vault.decrypted_secrets where name = 'push_geheim')),
      body := jsonb_build_object('aktion', 'meldung', 'msg', new.doc));
  end if;
  return new;
end $$;
drop trigger if exists push_nach_meldung on public.docs;
create trigger push_nach_meldung after insert on public.docs for each row execute function public.push_bei_meldung();
