// Edge Function «push»: schickt Push-Nachrichten an Handys und PCs (Web-Push).
// aktion "meldung": nur von der Datenbank (Trigger bei neuer Meldung), mit Geheimnis im Kopf x-push-geheim.
//                   Hat die Meldung ein Feld «an» (Benutzer-ID), geht der Push nur an diesen Benutzer.
//                   Empfänger = alle Geräte der Benutzer mit der Rolle der Meldung (admin oder mag).
// aktion "test":    angemeldeter Benutzer schickt sich selbst eine Test-Nachricht auf alle eigenen Geräte.
// Die Schlüssel liegen verschlüsselt im Supabase-Tresor (Vault), gelesen über die Funktion push_cfg().
import { createClient } from "npm:@supabase/supabase-js@2";
import webpush from "npm:web-push@3.6.7";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const antwort = (d: unknown, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });

let cfg: { pub: string; priv: string; geheim: string } | null = null;
async function schluessel() {
  if (cfg) return cfg;
  const { data, error } = await admin.rpc("push_cfg");
  if (error || !data) throw new Error("Push-Schlüssel fehlen");
  cfg = data;
  webpush.setVapidDetails("https://stadtschaffhausen-hba.github.io/magazin-hba/", cfg!.pub, cfg!.priv);
  return cfg!;
}

// Emoji vorne im Titel je nach Art der Meldung (iPhone zeigt immer das App-Icon)
const EMOJI: [RegExp, string][] = [
  [/^Deine Bestellung wurde abgelehnt/, "❌"], [/^Deine Bestellung wird geliefert/, "🚚"], [/^Deine Bestellung/, "📦"],
  [/^Neue Bestellung/, "📋"], [/^Gerichtet · vollständig/, "✅"], [/es fehlt|Rest offen/, "⚠️"],
  [/^Nachlieferung/, "🔁"], [/^Bitte liefern/, "🚚"], [/^Hauswart holt ab/, "🙋"],
  [/^(Ausgeliefert|Abgeholt)/, "✔️"], [/^Warten/, "⏳"], [/^Materialausgabe/, "🧰"],
  [/^Nachschub bestellt/, "📅"], [/erhalten/, "📦"], [/^Nachschub/, "🛒"],
];
// Meldungsart (Nummer der Push-Icons 01–12), gleiche Regeln wie PUSH_ARTEN in der App
const ARTEN: [RegExp, string][] = [
  [/^Neue Bestellung/, "01"], [/^Gerichtet · vollständig/, "02"], [/es fehlt|Rest offen/, "03"], [/^Nachlieferung/, "04"],
  [/^Bitte liefern/, "05"], [/^Hauswart holt ab/, "06"], [/^(Ausgeliefert|Abgeholt)/, "07"], [/^Warten/, "08"],
  [/^Materialausgabe/, "09"], [/^Nachschub bestellt/, "11"], [/erhalten/, "12"], [/^Nachschub/, "10"],
];
const SEITE = "https://stadtschaffhausen-hba.github.io/magazin-hba/";
// Bilder für die Nachricht: Push-Icon der Art (vom Admin gewählt) und App-Icon
async function bilder(titel: string) {
  const { data } = await admin.from("docs").select("doc").eq("kind", "cfg").eq("id", "einst").maybeSingle();
  const e = (data?.doc || {}) as { icon?: string; pushIcons?: Record<string, string> };
  const app = /^(werk-(gez|hyp)\/0[1-4]|(einfach|realistisch|hyper|flach)\/(0[1-9]|10))$/.test(e.icon || "") ? SEITE + "icons/" + e.icon + ".png" : SEITE + "icon-192.png";
  const nr = ARTEN.find(([r]) => r.test(titel))?.[1];
  const wahl = nr ? (e.pushIcons?.[nr] || "gez/" + nr + "-1") : "aus";
  const icon = /^(gez|hyp)\/(0[1-9]|1[0-2])-[1-4]$/.test(wahl) ? SEITE + "icons/push/" + wahl + ".png" : app;
  return { icon, app };
}

const mitEmoji = (t: string) => { const e = EMOJI.find(([r]) => r.test(t)); return e ? e[1] + " " + t : "🔔 " + t; };

type Abo = { endpoint: string; p256dh: string; auth: string };
// An alle Abos senden; abgelaufene Abos (404/410) werden gelöscht
async function senden(abos: Abo[], inhalt: Record<string, unknown>) {
  let ok = 0;
  await Promise.all(abos.map(async (a) => {
    try {
      await webpush.sendNotification({ endpoint: a.endpoint, keys: { p256dh: a.p256dh, auth: a.auth } }, JSON.stringify(inhalt), { TTL: 86400, urgency: "high" });
      ok++;
    } catch (e) {
      const s = (e as { statusCode?: number }).statusCode;
      if (s === 404 || s === 410) await admin.from("push_abos").delete().eq("endpoint", a.endpoint);
      else console.error("Push-Fehler", s, (e as Error).message);
    }
  }));
  return ok;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const k = await schluessel();
    const body = await req.json().catch(() => ({}));

    if (body.aktion === "meldung") {
      if (req.headers.get("x-push-geheim") !== k.geheim) return antwort({ fehler: "nicht erlaubt" }, 403);
      const m = body.msg || {};
      // Hauswart: immer nur an die eine Person, nie an alle
      if (!["admin", "mag", "hw"].includes(m.to) || (m.to === "hw" && !m.an)) return antwort({ gesendet: 0 });
      // an = bestimmter Magaziner (vom Admin gewählt), sonst alle der Rolle
      let q = admin.from("profiles").select("id").eq("rolle", m.to).not("gesperrt", "is", true);
      if (m.an) q = q.eq("id", m.an);
      const { data: leute } = await q;
      const ids = (leute || []).map((p) => p.id);
      if (!ids.length) return antwort({ gesendet: 0 });
      const { data: abos } = await admin.from("push_abos").select("endpoint,p256dh,auth").in("user_id", ids);
      const bi = await bilder(m.titel || "");
      const n = await senden(abos || [], { titel: mitEmoji(m.titel || "Neue Meldung"), text: m.text || "", msg: m.id || "", icon: bi.icon, badge: bi.app });
      return antwort({ gesendet: n });
    }

    if (body.aktion === "test") {
      const jwt = (req.headers.get("authorization") || "").replace(/^Bearer /i, "");
      const { data: u } = await admin.auth.getUser(jwt);
      if (!u?.user) return antwort({ fehler: "Bitte anmelden" }, 401);
      const { data: abos } = await admin.from("push_abos").select("endpoint,p256dh,auth").eq("user_id", u.user.id);
      if (!abos?.length) return antwort({ fehler: "Auf keinem Gerät ist Push eingeschaltet" }, 400);
      const n = await senden(abos, { titel: "🔔 Test Magazin HBA", text: "Push funktioniert ✓", msg: "" });
      return antwort({ gesendet: n, geraete: abos.length });
    }
    return antwort({ fehler: "unbekannte Aktion" }, 400);
  } catch (e) {
    console.error(e);
    return antwort({ fehler: (e as Error).message }, 500);
  }
});
