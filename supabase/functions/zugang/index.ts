// Edge Function «zugang»: Einmal-Zugänge per Link / QR-Code
// aktion "erstellen": nur Admin. Legt bei Bedarf ein Konto an und gibt einen Einmal-Token zurück (48 Std. gültig).
// aktion "einloesen": ohne Anmeldung. Tauscht den Token gegen einen Anmelde-Code (token_hash) für verifyOtp.
// aktion "sperren": nur Admin. Meldet alle Geräte eines Benutzers ab und sperrt ihn.
// aktion "pin_setzen": Admin für alle, sonst nur für sich selbst. 6 Ziffern, gespeichert nur als Hash.
// aktion "pin_login": ohne Anmeldung. Name + PIN → Anmelde-Code (token_hash) für verifyOtp. Sperre nach Fehlversuchen.
// aktion "pin_pruefen": angemeldet. Prüft den eigenen PIN (Entsperren der App statt Face ID).
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const antwort = (d: unknown, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

async function sha256(t: string) {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t));
  return Array.from(new Uint8Array(b)).map((x) => x.toString(16).padStart(2, "0")).join("");
}
// PIN-Hash: PBKDF2 mit SHA-256, 150 000 Runden, zufälliges Salz
async function pinHash(pin: string, salzHex?: string) {
  const salz = salzHex ? Uint8Array.from(salzHex.match(/../g)!.map((h) => parseInt(h, 16))) : crypto.getRandomValues(new Uint8Array(16));
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: salz, iterations: 150000 }, k, 256);
  const hex = (b: Uint8Array) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
  return hex(salz) + ":" + hex(new Uint8Array(bits));
}
const pinOk = (p: unknown) => typeof p === "string" && /^\d{6}$/.test(p);
const pinEinfach = (p: string) => /^(\d)\1{5}$/.test(p) || ["123456", "654321", "012345", "123123", "000000"].includes(p);
const warte = (ms: number) => new Promise((r) => setTimeout(r, ms));
const zufall = (n = 24) => Array.from(crypto.getRandomValues(new Uint8Array(n))).map((x) => x.toString(16).padStart(2, "0")).join("");

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return antwort("ok");
  const url = Deno.env.get("SUPABASE_URL")!;
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
  let body: any = {};
  try { body = await req.json(); } catch { return antwort({ fehler: "ungültige Anfrage" }, 400); }

  // Angemeldeter Aufrufer (oder null)
  async function aufrufer() {
    const jwt = (req.headers.get("Authorization") || "").replace("Bearer ", "");
    if (!jwt) return null;
    const { data } = await admin.auth.getUser(jwt);
    return data?.user || null;
  }
  // PIN prüfen mit Sperre: 5 Fehler → 15 Min. Pause, 10 Fehler → gesperrt bis der Admin einen neuen PIN setzt
  async function pinPruefen(userId: string, pin: string): Promise<string | null> {
    const { data: z } = await admin.from("pins").select("*").eq("user_id", userId).single();
    if (!z) return "Für diesen Benutzer ist noch kein PIN gesetzt. Bitte beim Admin melden.";
    if (z.gesperrt_bis && new Date(z.gesperrt_bis) > new Date()) {
      const bis = new Date(z.gesperrt_bis);
      if (bis.getFullYear() > 2100) return "PIN gesperrt (zu viele Fehlversuche). Der Admin muss einen neuen PIN setzen.";
      return "Zu viele Fehlversuche. Bitte warten bis " + bis.toLocaleTimeString("de-CH", { timeZone: "Europe/Zurich", hour: "2-digit", minute: "2-digit" }) + " Uhr.";
    }
    const [salz] = String(z.pin_hash).split(":");
    if ((await pinHash(pin, salz)) === z.pin_hash) {
      await admin.from("pins").update({ fehl: 0, gesperrt_bis: null }).eq("user_id", userId);
      return null;
    }
    const fehl = (z.fehl || 0) + 1;
    let gesperrt_bis: string | null = null;
    if (fehl >= 10) gesperrt_bis = "2999-12-31T00:00:00Z";
    else if (fehl % 5 === 0) gesperrt_bis = new Date(Date.now() + 15 * 60e3).toISOString();
    await admin.from("pins").update({ fehl, gesperrt_bis }).eq("user_id", userId);
    if (fehl >= 10) await admin.from("profiles").update({ pin_gesperrt: true }).eq("id", userId);
    await warte(800);
    return fehl >= 10 ? "PIN gesperrt (zu viele Fehlversuche). Der Admin muss einen neuen PIN setzen."
      : gesperrt_bis ? "PIN falsch. Zu viele Fehlversuche: 15 Minuten Pause." : "Name oder PIN falsch. Noch " + (5 - (fehl % 5)) + " Versuche bis zur Pause.";
  }

  // Prüfen, ob der Aufrufer Admin ist
  async function istAdmin() {
    const jwt = (req.headers.get("Authorization") || "").replace("Bearer ", "");
    if (!jwt) return null;
    const { data } = await admin.auth.getUser(jwt);
    if (!data?.user) return null;
    const { data: p } = await admin.from("profiles").select("rolle,gesperrt").eq("id", data.user.id).single();
    return p && p.rolle === "admin" && !p.gesperrt ? data.user : null;
  }

  if (body.aktion === "erstellen") {
    if (!(await istAdmin())) return antwort({ fehler: "nur Admin" }, 403);
    let userId: string = body.user_id;
    if (!userId) {
      // Neues Konto ohne Passwort (Anmeldung nur über Einmal-Zugang)
      const rolle = body.rolle === "admin" ? "admin" : body.rolle === "hw" ? "hw" : "mag";
      // Hauswart: Name kommt aus den Stammdaten («Bezüger & Objekte»), pro Hauswart ein Login
      const hw = rolle === "hw" ? String(body.hw || "") : null;
      if (hw !== null) {
        const { data: h } = await admin.from("docs").select("doc").eq("kind", "hw").eq("id", hw).maybeSingle();
        if (!h) return antwort({ fehler: "Diesen Hauswart gibt es unter «Bezüger & Objekte» nicht." }, 400);
        const { data: da } = await admin.from("profiles").select("id").eq("hw", hw);
        if (da && da.length) return antwort({ fehler: "Dieser Hauswart hat schon ein Login." }, 400);
      }
      const name = hw !== null ? hw : String(body.name || "").trim().slice(0, 60);
      if (!name) return antwort({ fehler: "Name fehlt" }, 400);
      const { data: gleich } = await admin.from("profiles").select("id").ilike("name", name.replace(/[%_\\]/g, "\\$&"));
      if (gleich && gleich.length) return antwort({ fehler: "Diesen Namen gibt es schon. Bitte einen anderen wählen (z. B. mit Nachname)." }, 400);
      if (body.pin && !pinOk(body.pin)) return antwort({ fehler: "Der PIN muss genau 6 Ziffern haben." }, 400);
      if (body.pin && pinEinfach(body.pin)) return antwort({ fehler: "Dieser PIN ist zu einfach. Bitte einen anderen wählen." }, 400);
      const email = `b-${zufall(6)}@magazin-hba.example.com`;
      // Konto vormerken: die Datenbank lässt nur vorgemerkte Konten zu (Name und Rolle kommen von hier)
      const { error: ve } = await admin.from("anlagen").insert({ email, name, rolle, ...(hw !== null ? { hw } : {}) });
      if (ve) return antwort({ fehler: "Vormerken fehlgeschlagen: " + ve.message }, 400);
      const { data, error } = await admin.auth.admin.createUser({
        email, email_confirm: true,
        app_metadata: { erstellt_von: "app", name, rolle },
      });
      if (error) return antwort({ fehler: error.message }, 400);
      userId = data.user.id;
      if (body.pin) {
        await admin.from("pins").upsert({ user_id: userId, pin_hash: await pinHash(body.pin), fehl: 0, gesperrt_bis: null, geaendert: new Date().toISOString() });
        await admin.from("profiles").update({ pin: true, pin_gesperrt: false }).eq("id", userId);
      }
    } else {
      await admin.from("profiles").update({ gesperrt: false }).eq("id", userId);
      await admin.auth.admin.updateUserById(userId, { ban_duration: "none" });
    }
    const token = zufall(24);
    const bis = new Date(Date.now() + 48 * 3600e3).toISOString();
    await admin.from("zugaenge").insert({ token_hash: await sha256(token), user_id: userId, gueltig_bis: bis });
    return antwort({ token, user_id: userId, gueltig_bis: bis });
  }

  if (body.aktion === "einloesen") {
    const h = await sha256(String(body.token || ""));
    const { data: z } = await admin.from("zugaenge").select("*").eq("token_hash", h).single();
    if (!z || z.benutzt || new Date(z.gueltig_bis) < new Date()) return antwort({ fehler: "Link ungültig oder abgelaufen. Bitte beim Admin einen neuen verlangen." }, 400);
    await admin.from("zugaenge").update({ benutzt: new Date().toISOString() }).eq("token_hash", h);
    const { data: u } = await admin.auth.admin.getUserById(z.user_id);
    if (!u?.user?.email) return antwort({ fehler: "Benutzer fehlt" }, 400);
    const { data: l, error } = await admin.auth.admin.generateLink({ type: "magiclink", email: u.user.email });
    if (error) return antwort({ fehler: error.message }, 400);
    const geraet = String(body.geraet || "Gerät").slice(0, 40);
    const { data: p } = await admin.from("profiles").select("geraete").eq("id", z.user_id).single();
    const alt = (p?.geraete && p.geraete !== "–" && p.geraete !== "gesperrt") ? p.geraete + ", " : "";
    await admin.from("profiles").update({ geraete: (alt + geraet).slice(0, 120), gesperrt: false }).eq("id", z.user_id);
    return antwort({ token_hash: l.properties.hashed_token });
  }

  if (body.aktion === "sperren") {
    if (!(await istAdmin())) return antwort({ fehler: "nur Admin" }, 403);
    await admin.from("profiles").update({ gesperrt: true, geraete: "gesperrt" }).eq("id", body.user_id);
    // Sperre: Anmeldung und Erneuern der Sitzung schlagen ab jetzt fehl
    await admin.auth.admin.updateUserById(body.user_id as string, { ban_duration: "876000h" });
    return antwort({ ok: true });
  }
  if (body.aktion === "pin_setzen") {
    const ich = await aufrufer();
    if (!ich) return antwort({ fehler: "nicht angemeldet" }, 401);
    const ziel = String(body.user_id || ich.id);
    if (ziel !== ich.id && !(await istAdmin())) return antwort({ fehler: "nur Admin" }, 403);
    if (!pinOk(body.pin)) return antwort({ fehler: "Der PIN muss genau 6 Ziffern haben." }, 400);
    if (pinEinfach(body.pin)) return antwort({ fehler: "Dieser PIN ist zu einfach. Bitte einen anderen wählen." }, 400);
    await admin.from("pins").upsert({ user_id: ziel, pin_hash: await pinHash(body.pin), fehl: 0, gesperrt_bis: null, geaendert: new Date().toISOString() });
    await admin.from("profiles").update({ pin: true, pin_gesperrt: false }).eq("id", ziel);
    return antwort({ ok: true });
  }

  if (body.aktion === "pin_login") {
    const name = String(body.name || "").trim();
    const pin = String(body.pin || "");
    if (!name || !pinOk(pin)) return antwort({ fehler: "Bitte Name und 6-stelligen PIN eingeben." }, 400);
    const { data: treffer } = await admin.from("profiles").select("id,gesperrt").ilike("name", name.replace(/[%_\\]/g, "\\$&"));
    if (!treffer || treffer.length !== 1) { await warte(800); return antwort({ fehler: "Name oder PIN falsch." }, 400); }
    const p = treffer[0];
    if (p.gesperrt) return antwort({ fehler: "Dieser Zugang ist gesperrt. Bitte beim Admin melden." }, 400);
    const f = await pinPruefen(p.id, pin);
    if (f) return antwort({ fehler: f }, 400);
    const { data: u } = await admin.auth.admin.getUserById(p.id);
    if (!u?.user?.email) return antwort({ fehler: "Benutzer fehlt" }, 400);
    const { data: l, error } = await admin.auth.admin.generateLink({ type: "magiclink", email: u.user.email });
    if (error) return antwort({ fehler: error.message }, 400);
    const geraet = String(body.geraet || "Gerät").slice(0, 40);
    const { data: pg } = await admin.from("profiles").select("geraete").eq("id", p.id).single();
    const liste = (pg?.geraete && pg.geraete !== "–" && pg.geraete !== "gesperrt") ? pg.geraete.split(", ") : [];
    if (!liste.includes(geraet)) liste.push(geraet);
    await admin.from("profiles").update({ geraete: liste.join(", ").slice(0, 120) }).eq("id", p.id);
    return antwort({ token_hash: l.properties.hashed_token });
  }

  if (body.aktion === "pin_pruefen") {
    const ich = await aufrufer();
    if (!ich) return antwort({ fehler: "nicht angemeldet" }, 401);
    if (!pinOk(body.pin)) return antwort({ fehler: "Bitte 6 Ziffern eingeben." }, 400);
    const f = await pinPruefen(ich.id, String(body.pin));
    return f ? antwort({ fehler: f }, 400) : antwort({ ok: true });
  }
  return antwort({ fehler: "unbekannte Aktion" }, 400);
});
