-- Hauswart-Logins mit eigenem Webshop (22.12.2026)
-- Grundsatz: Ein Hauswart hat KEINEN direkten Zugriff auf Tabellen oder Dateien der App.
-- Er liest und bestellt nur über die Funktionen hw_… unten. Besteller, Objekt und Kostenstelle
-- setzt immer der Server aus den Stammdaten, nie das Gerät des Hauswarts.

-- 1. Neue Rolle «hw» und Verknüpfung mit dem Hauswart aus «Bezüger & Objekte» (docs, kind = 'hw')
alter table public.profiles drop constraint if exists profiles_rolle_check;
alter table public.profiles add constraint profiles_rolle_check check (rolle in ('admin','mag','hw'));
alter table public.profiles add column if not exists hw text;
create unique index if not exists profiles_hw_idx on public.profiles(hw) where hw is not null;
alter table public.anlagen drop constraint if exists anlagen_rolle_check;
alter table public.anlagen add constraint anlagen_rolle_check check (rolle in ('admin','mag','hw'));
alter table public.anlagen add column if not exists hw text;

-- 2. Datensperre: «Mitglied» (= darf Daten der App lesen und schreiben) sind nur noch Admin und Magazin
create or replace function public.ist_mitglied() returns boolean
language sql stable security definer set search_path='' as $$
  select exists(select 1 from public.profiles where id=auth.uid() and rolle in ('admin','mag') and not gesperrt)
$$;
-- Noch nicht weitergeleitete oder abgelehnte Bestellungen sieht nur der Admin
drop policy if exists "Docs lesen" on public.docs;
create policy "Docs lesen" on public.docs for select to authenticated using (
  public.ist_mitglied() and (kind<>'order' or coalesce(doc->>'status','') not in ('hwneu','abgelehnt') or public.ist_admin()));

-- 3. Neues Konto: Verknüpfung zum Hauswart übernehmen
create or replace function public.neues_konto() returns trigger
language plpgsql security definer set search_path='' as $$
declare a record;
begin
  if not exists(select 1 from public.profiles where rolle='admin') then
    insert into public.profiles(id,name,rolle) values (new.id, coalesce(new.raw_user_meta_data->>'name','Admin'),'admin');
    return new;
  end if;
  -- Vom Admin vorgemerktes Konto? (Mail-Adresse steht in «anlagen», max. 10 Minuten alt)
  select * into a from public.anlagen where email=lower(new.email) and created_at > now() - interval '10 minutes';
  if found then
    insert into public.profiles(id,name,rolle,hw) values (new.id, a.name, a.rolle, a.hw);
    delete from public.anlagen where email=a.email;
    return new;
  end if;
  raise exception 'Registrierung geschlossen';
end $$;

-- 4. Eigene Favoriten pro Hauswart (Zugriff nur über die Funktionen)
create table if not exists public.hw_favs(
  user_id uuid not null references auth.users(id) on delete cascade,
  artnr text not null,
  primary key(user_id,artnr)
);
alter table public.hw_favs enable row level security;
revoke all on public.hw_favs from anon, authenticated;

insert into public.zaehler values ('hw',0) on conflict do nothing;
create index if not exists docs_hwuid_idx on public.docs((doc->>'hwUid')) where kind='order';

-- 5. Hilfsfunktionen (nur intern)
-- Name des Hauswarts zum angemeldeten Login; bricht ab, wenn es kein aktives Hauswart-Login ist.
-- Auch ein Admin kann ein eigenes Besteller-Profil haben (profiles.hw gesetzt).
create or replace function public.hw_ich() returns text
language plpgsql stable security definer set search_path='' as $$
declare n text;
begin
  select p.hw into n from public.profiles p where p.id=auth.uid() and p.rolle in ('hw','admin') and not p.gesperrt;
  if n is null then raise exception 'kein Zugriff'; end if;
  return n;
end $$;
-- Objekte eines aktiven Hauswarts mit Kostenstelle (Standard-Objekt zuerst, inaktive Objekte weg)
create or replace function public.hw_objekte(p_hw text) returns table(name text, ks text)
language sql stable security definer set search_path='' as $$
  select o.id, coalesce(o.doc->>'ks','') from public.docs h
  cross join lateral jsonb_array_elements_text(case when jsonb_typeof(h.doc->'objekte')='array' and jsonb_array_length(h.doc->'objekte')>0
    then h.doc->'objekte' else jsonb_build_array(h.doc->>'objekt') end) with ordinality x(n,i)
  join public.docs o on o.kind='obj' and o.id=x.n and coalesce(o.doc->>'inaktiv','')<>'true'
  where h.kind='hw' and h.id=p_hw and coalesce(h.doc->>'inaktiv','')<>'true'
  order by (o.id=h.doc->>'objekt') desc, x.i
$$;
-- In welchen Einheiten darf ein Artikel bestellt werden? Vom Admin festgelegt (hwEinh), sonst die Standard-Einheit
create or replace function public.hw_einheiten(d jsonb) returns jsonb
language sql immutable set search_path='' as $$
  select case when jsonb_typeof(d->'hwEinh')='array' and jsonb_array_length(d->'hwEinh')>0 then d->'hwEinh'
    when d->>'einheit' in ('Stk.','VPE','Palette') then jsonb_build_array(d->>'einheit') else '["Stk."]'::jsonb end
$$;
create or replace function public.hw_bestellbar(d jsonb) returns boolean
language sql immutable set search_path='' as $$
  select coalesce(d->>'shop','')='true' and coalesce(d->>'aktiv','true')<>'false'
$$;

-- Bestellrechte pro Nutzergruppe (23.12.2026). Welche Einheiten darf Hauswart n beim Artikel d bestellen? Leer = gar nicht.
-- docs cfg/gruppen = [{id,name,einh}], Hauswart grp = Gruppe, Artikel gr = {Gruppe: true (wie Gruppe) | ["VPE"] (Ausnahme)}.
-- Ohne Nutzergruppe gilt wie bisher hwEinh. Gleiche Regel in der App: einhFuer und hwDarf in index.html.
create or replace function public.hw_einheiten_fuer(d jsonb, n text) returns jsonb
language sql stable security definer set search_path='' as $$
  select case when not public.hw_bestellbar(d) then '[]'::jsonb
    when coalesce(h.g,'')='' then public.hw_einheiten(d)
    else coalesce((select jsonb_agg(e.v) from jsonb_array_elements_text(
        case when jsonb_typeof(d->'gr'->h.g)='array' then d->'gr'->h.g
          when d->'gr'->h.g='true'::jsonb then coalesce((select x->'einh' from public.docs c cross join lateral jsonb_array_elements(c.doc) x where c.kind='cfg' and c.id='gruppen' and x->>'id'=h.g limit 1),'[]')
          else '[]'::jsonb end) e(v)
      where exists(select 1 from public.docs c cross join lateral jsonb_array_elements(c.doc) x where c.kind='cfg' and c.id='gruppen' and x->>'id'=h.g)
        and (e.v in ('Stk.','VPE') or (e.v='Palette' and (coalesce(d->>'palVpe','') ~ '[1-9]' or btrim(coalesce(d->>'palText',''))<>'')))),'[]') end
  from (select (select doc->>'grp' from public.docs where kind='hw' and id=n) g) h
$$;

-- 6. Alles, was der Hauswart sieht (ohne Preis, Lieferant und Lagerort)
create or replace function public.hw_laden(p_artikel boolean default true) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare n text := public.hw_ich(); u uuid := auth.uid();
begin
  return jsonb_build_object(
    'name', n,
    'objekte', (select coalesce(jsonb_agg(jsonb_build_object('name',o.name,'ks',o.ks)),'[]') from public.hw_objekte(n) o),
    'favs', (select coalesce(jsonb_agg(f.artnr),'[]') from public.hw_favs f where f.user_id=u),
    'neu', (select coalesce(jsonb_agg(m.doc->'ref'->>1),'[]') from public.docs m where m.kind='msg' and m.doc->>'to'='hw' and m.doc->>'an'=u::text and m.doc->>'read'='false'),
    'orders', (select coalesce(jsonb_agg(x.j order by x.t desc),'[]') from (
      select (d.doc->'log'->0->>'t')::numeric t, jsonb_build_object('id',d.id,'nr',d.doc->'nr','objekt',d.doc->'objekt','ks',d.doc->'ks','bezug',d.doc->'bezug',
        'termin',d.doc->'termin','bem',d.doc->'bem','status',d.doc->'status','restOffen',d.doc->'restOffen','absage',d.doc->'absage','t',d.doc->'log'->0->'t',
        'pos',(select jsonb_agg(jsonb_build_object('artnr',p->'artnr','name',p->'name','menge',p->'menge','einheit',p->'einheit','best',p->'best','ger',p->'ger')) from jsonb_array_elements((d.doc->'pos')||coalesce(d.doc->'gestrichen','[]')) p)) j
      from public.docs d where d.kind='order' and d.doc->>'hwUid'=u::text order by 1 desc limit 100) x),
    'artikel', case when p_artikel then (select coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('nr',a.doc->'nr','name',a.doc->'name','gruppe',a.doc->'gruppe',
        'bild',a.doc->'bild','bildEigen',a.doc->'bildEigen','emo',a.doc->'emo','info',a.doc->'info','einheit',a.doc->'einheit','vpe',a.doc->'vpe',
        'stkText',a.doc->'stkText','vpeText',a.doc->'vpeText','palText',a.doc->'palText','palVpe',a.doc->'palVpe','einh',a.e))),'[]')
      from (select x.doc, public.hw_einheiten_fuer(x.doc,n) e from public.docs x where x.kind='art' and public.hw_bestellbar(x.doc) offset 0) a where jsonb_array_length(a.e)>0) end);
end $$;

-- 7. Favorit merken oder entfernen (nur eigene)
create or replace function public.hw_fav(p_artnr text, p_an boolean) returns void
language plpgsql security definer set search_path='' as $$
declare n text := public.hw_ich();
begin
  if p_an then
    if not exists(select 1 from public.docs where kind='art' and id=p_artnr and jsonb_array_length(public.hw_einheiten_fuer(doc,n))>0) then raise exception 'Artikel nicht im Sortiment'; end if;
    insert into public.hw_favs values (auth.uid(),p_artnr) on conflict do nothing;
  else delete from public.hw_favs where user_id=auth.uid() and artnr=p_artnr; end if;
end $$;

-- 8. Bestellen. p = {schluessel, objekt, bezug, termin, bem, pos:[{artnr,menge,einheit}]}
--    schluessel: vom Gerät erzeugt, damit ein zweites Senden (schlechtes Netz) keine doppelte Bestellung gibt
create or replace function public.hw_bestellen(p jsonb) returns text
language plpgsql security definer set search_path='' as $$
declare n text := public.hw_ich(); u uuid := auth.uid(); v_id text; v_nr text; v_kz text; o record; z record; a jsonb; v_pos jsonb := '[]'; m int; t date; v_t bigint := (extract(epoch from clock_timestamp())*1000)::bigint;
begin
  if coalesce(p->>'schluessel','') !~ '^[0-9a-z]{16,40}$' then raise exception 'ungültige Bestellung'; end if;
  v_id := 'hw'||(p->>'schluessel');
  perform pg_advisory_xact_lock(hashtext(v_id));
  select doc->>'nr' into v_nr from public.docs where kind='order' and id=v_id and doc->>'hwUid'=u::text;
  if found then return v_nr; end if;
  -- Nur eigene Objekte; die Kostenstelle kommt immer aus den Stammdaten
  select * into o from public.hw_objekte(n) x where x.name=p->>'objekt';
  if not found then raise exception 'Dieses Objekt ist dir nicht zugeteilt. Bitte beim Admin melden.'; end if;
  if coalesce(p->>'bezug','') not in ('Lieferung','Abholen') then raise exception 'Bitte Lieferung oder Abholen wählen'; end if;
  if coalesce(p->>'termin','') !~ '^\d{4}-\d{2}-\d{2}$' then raise exception 'Bitte einen Termin wählen'; end if;
  begin t := (p->>'termin')::date; exception when others then raise exception 'Bitte einen gültigen Termin wählen'; end;
  if t < (now() at time zone 'Europe/Zurich')::date or t > current_date+366 then raise exception 'Bitte einen Termin ab heute wählen'; end if;
  if jsonb_typeof(p->'pos') is distinct from 'array' or jsonb_array_length(p->'pos') not between 1 and 100 then raise exception 'Der Warenkorb ist leer oder zu gross'; end if;
  for z in select x from jsonb_array_elements(p->'pos') x loop
    select doc into a from public.docs where kind='art' and id=z.x->>'artnr' and jsonb_array_length(public.hw_einheiten_fuer(doc,n))>0;
    if not found then raise exception 'Artikel % ist nicht mehr im Sortiment', left(coalesce(z.x->>'artnr','?'),20); end if;
    if not coalesce(public.hw_einheiten_fuer(a,n) ? (z.x->>'einheit'),false) then raise exception '% kann nicht in dieser Einheit bestellt werden', a->>'name'; end if;
    if coalesce(z.x->>'menge','') !~ '^\d{1,3}$' or (z.x->>'menge')::int < 1 then raise exception 'Menge bei % ungültig', a->>'name'; end if;
    m := (z.x->>'menge')::int;
    v_pos := v_pos || jsonb_build_object('artnr',a->'nr','name',a->'name','menge',m,'einheit',z.x->>'einheit','bem','','ger',null,'grund','');
  end loop;
  -- Bestell-Nr. = Kürzel des Hauswarts, fortlaufende Nummer (über alle Hauswarte), Jahr: temus-00001-2026.
  -- Gibt es die Nummer schon (z. B. aus einem alten Bestell-PDF), wird die nächste genommen.
  select coalesce(substring(doc->>'kuerzel' from '^[a-z]{2,8}$'),'hw') into v_kz from public.docs where kind='hw' and id=n;
  loop
    update public.zaehler set wert=wert+1 where kind='hw' returning v_kz||'-'||lpad(wert::text,5,'0')||'-'||to_char(now() at time zone 'Europe/Zurich','YYYY') into v_nr;
    if v_nr is null then raise exception 'Zähler «hw» fehlt'; end if;
    exit when not exists(select 1 from public.docs where kind='order' and lower(doc->>'nr')=v_nr);
  end loop;
  insert into public.docs(kind,id,doc) values ('order',v_id,jsonb_build_object('id',v_id,'nr',v_nr,'objekt',o.name,'besteller',n,'ks',o.ks,'bezug',p->>'bezug','termin',p->>'termin',
    'adresse','','bem',left(btrim(coalesce(p->>'bem','')),300),'status','hwneu','inAccess',false,'erfasst','hw','von',n,'hwUid',u,'pos',v_pos,
    'log',jsonb_build_array(jsonb_build_object('t',v_t,'w',n,'x','im Shop bestellt'))));
  insert into public.docs(kind,id,doc) select 'msg',i,jsonb_build_object('id',i,'to','admin','titel','Neue Bestellung vom Hauswart','text',v_nr||' · '||o.name||' · '||jsonb_array_length(v_pos)||' Artikel',
    'ref',jsonb_build_array('order',v_id),'t',v_t,'read',false,'von',n,'anh',false) from (select 'm'||replace(gen_random_uuid()::text,'-','') i) q;
  return v_nr;
end $$;

-- 9. Meldungen an den Hauswart als gelesen markieren
create or replace function public.hw_gelesen() returns void
language plpgsql security definer set search_path='' as $$
begin
  perform public.hw_ich();
  update public.docs set doc=jsonb_set(doc,'{read}','true') where kind='msg' and doc->>'to'='hw' and doc->>'an'=auth.uid()::text and doc->>'read'='false';
end $$;

-- 10. Der Hauswart bekommt automatisch eine Meldung (und Push), wenn sich der Stand seiner Bestellung ändert
create or replace function public.hw_stand_melden() returns trigger
language plpgsql security definer set search_path='' as $$
declare s text := new.doc->>'status'; ti text; i text := 'm'||replace(gen_random_uuid()::text,'-','');
begin
  if s is not distinct from old.doc->>'status' then return new; end if;
  ti := case when s='neu' and old.doc->>'status'='hwneu' then 'Deine Bestellung ist im Magazin' when s='ausliefern' then 'Deine Bestellung wird geliefert'
    when s='abholung' then 'Deine Bestellung ist abholbereit' when s='ausgeliefert' then 'Deine Bestellung ist erledigt' when s='abgelehnt' then 'Deine Bestellung wurde abgelehnt' end;
  if ti is null then return new; end if;
  insert into public.docs(kind,id,doc) values ('msg',i,jsonb_build_object('id',i,'to','hw','an',new.doc->>'hwUid','titel',ti,
    'text',(new.doc->>'nr')||' · '||(new.doc->>'objekt')||case when s='abgelehnt' then ' · '||coalesce(new.doc->>'absage','') else '' end,
    'ref',jsonb_build_array('order',new.id),'t',(extract(epoch from clock_timestamp())*1000)::bigint,'read',false,'von','Magazin','anh',false));
  return new;
end $$;
drop trigger if exists hw_nach_stand on public.docs;
create trigger hw_nach_stand after update on public.docs for each row
  when (new.kind='order' and new.doc->>'hwUid' is not null) execute function public.hw_stand_melden();

-- 11. Ausführen: nur angemeldete Logins; interne Hilfen gar nicht direkt
revoke all on function public.hw_ich(), public.hw_objekte(text), public.hw_einheiten(jsonb), public.hw_einheiten_fuer(jsonb,text), public.hw_bestellbar(jsonb), public.hw_stand_melden() from public, anon, authenticated;
revoke all on function public.hw_laden(boolean), public.hw_fav(text,boolean), public.hw_bestellen(jsonb), public.hw_gelesen() from public, anon;
grant execute on function public.hw_laden(boolean), public.hw_fav(text,boolean), public.hw_bestellen(jsonb), public.hw_gelesen() to authenticated;
