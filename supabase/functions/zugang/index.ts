// Edge Function «zugang»: Einmal-Zugänge per Link / QR-Code
// aktion "erstellen": nur Admin. Legt bei Bedarf ein Konto an und gibt einen Einmal-Token zurück (48 Std. gültig).
// aktion "einloesen": ohne Anmeldung. Tauscht den Token gegen einen Anmelde-Code (token_hash) für verifyOtp.
// aktion "sperren": nur Admin. Meldet alle Geräte eines Benutzers ab und sperrt ihn.
// aktion "pin_setzen": Admin für alle, sonst nur für sich selbst. 6 Ziffern, gespeichert nur als Hash.
// aktion "pin_login": ohne Anmeldung. Name + PIN → Anmelde-Code (token_hash) für verifyOtp. Sperre nach Fehlversuchen.
// aktion "pin_pruefen": angemeldet. Prüft den eigenen PIN (Entsperren der App statt Face ID).
// aktion "pin_reset": nur Admin. Setzt den PIN auf 123456 oder einen vom Admin gewählten (24 Std. gültig); danach muss die Person einen eigenen wählen.
// aktion "entsperren" / "loeschen": nur Admin, nie das eigene Konto.
// aktion "reg_info" / "registrieren" / "reg_status": ohne Anmeldung, über den Link einer Nutzergruppe.
// aktion "reg_freigeben" / "reg_ablehnen": nur Admin. Erst die Freigabe legt ein Konto an.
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
const START_PIN = "123456"; // Standard beim Zurücksetzen durch den Admin
const text = (x: unknown, n: number) => String(x ?? "").replace(/\s+/g, " ").trim().slice(0, n);
const muster = (x: string) => x.replace(/[%_*\\]/g, "\\$&"); // für ilike: Sonderzeichen wörtlich nehmen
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
      if (z.start_bis && new Date(z.start_bis) < new Date()) return "Der zurückgesetzte PIN ist abgelaufen. Bitte beim Admin melden.";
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
    const { data: p } = await admin.from("profiles").select("rolle,gesperrt,pin_neu").eq("id", data.user.id).single();
    return p && p.rolle === "admin" && !p.gesperrt && !p.pin_neu ? data.user : null;
  }

  // Konto ohne Passwort anlegen. Zuerst vormerken: die Datenbank lässt nur vorgemerkte Konten zu (Name und Rolle kommen von hier)
  async function kontoAnlegen(name: string, rolle: string, hw: string | null): Promise<{ id: string } | { fehler: string }> {
    const email = `b-${zufall(6)}@magazin-hba.example.com`;
    const { error: ve } = await admin.from("anlagen").insert({ email, name, rolle, ...(hw !== null ? { hw } : {}) });
    if (ve) return { fehler: "Vormerken fehlgeschlagen: " + ve.message };
    const { data, error } = await admin.auth.admin.createUser({
      email, email_confirm: true,
      app_metadata: { erstellt_von: "app", name, rolle },
    });
    if (error) return { fehler: error.message };
    return { id: data.user.id };
  }
  // Anmelde-Code für ein Konto erstellen und das Gerät beim Profil eintragen
  async function anmeldeCode(userId: string, geraetRoh: unknown) {
    const { data: u } = await admin.auth.admin.getUserById(userId);
    if (!u?.user?.email) return antwort({ fehler: "Benutzer fehlt" }, 400);
    const { data: l, error } = await admin.auth.admin.generateLink({ type: "magiclink", email: u.user.email });
    if (error) return antwort({ fehler: error.message }, 400);
    const geraet = String(geraetRoh || "Gerät").slice(0, 40);
    const { data: pg } = await admin.from("profiles").select("geraete").eq("id", userId).single();
    const liste = (pg?.geraete && pg.geraete !== "–" && pg.geraete !== "gesperrt") ? pg.geraete.split(", ") : [];
    if (!liste.includes(geraet)) liste.push(geraet);
    await admin.from("profiles").update({ geraete: liste.join(", ").slice(0, 120) }).eq("id", userId);
    return antwort({ token_hash: l.properties.hashed_token });
  }
  // Nutzergruppe zu einem Registrierungs-Link (null = Link ersetzt oder Gruppe gelöscht)
  async function gruppeZuLink(token: unknown): Promise<{ id: string; name: string } | null> {
    if (typeof token !== "string" || !/^[0-9a-f]{32}$/.test(token)) return null;
    const { data: l } = await admin.from("reg_links").select("gid").eq("token", token).maybeSingle();
    if (!l) return null;
    const { data: c } = await admin.from("docs").select("doc").eq("kind", "cfg").eq("id", "gruppen").maybeSingle();
    return (Array.isArray(c?.doc) ? c.doc : []).find((g: any) => g.id === l.gid) || null;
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
      const { data: gleich } = await admin.from("profiles").select("id").ilike("name", muster(name));
      if (gleich && gleich.length) return antwort({ fehler: "Diesen Namen gibt es schon. Bitte einen anderen wählen (z. B. mit Nachname)." }, 400);
      if (body.pin && !pinOk(body.pin)) return antwort({ fehler: "Der PIN muss genau 6 Ziffern haben." }, 400);
      if (body.pin && pinEinfach(body.pin)) return antwort({ fehler: "Dieser PIN ist zu einfach. Bitte einen anderen wählen." }, 400);
      const k = await kontoAnlegen(name, rolle, hw);
      if ("fehler" in k) return antwort({ fehler: k.fehler }, 400);
      userId = k.id;
      if (body.pin) {
        await admin.from("pins").upsert({ user_id: userId, pin_hash: await pinHash(body.pin), fehl: 0, gesperrt_bis: null, geaendert: new Date().toISOString() });
        await admin.from("profiles").update({ pin: true, pin_gesperrt: false }).eq("id", userId);
      }
    } else {
      await admin.from("profiles").update({ gesperrt: false, geraete: "–" }).eq("id", userId).eq("gesperrt", true);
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
    await admin.from("profiles").update({ geraete: (alt + geraet).slice(0, 120) }).eq("id", z.user_id);
    return antwort({ token_hash: l.properties.hashed_token });
  }

  if (body.aktion === "sperren") {
    const ich = await istAdmin();
    if (!ich) return antwort({ fehler: "nur Admin" }, 403);
    if (body.user_id === ich.id) return antwort({ fehler: "Das eigene Konto kannst du nicht sperren." }, 400);
    await admin.from("profiles").update({ gesperrt: true, geraete: "gesperrt" }).eq("id", body.user_id);
    await admin.from("zugaenge").delete().eq("user_id", body.user_id); // offene Einmal-Links gelten nicht mehr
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
    await admin.from("pins").upsert({ user_id: ziel, pin_hash: await pinHash(body.pin), fehl: 0, gesperrt_bis: null, start_bis: null, geaendert: new Date().toISOString() });
    await admin.from("profiles").update({ pin: true, pin_gesperrt: false, pin_neu: false }).eq("id", ziel);
    return antwort({ ok: true });
  }

  if (body.aktion === "pin_login") {
    const name = String(body.name || "").trim();
    const pin = String(body.pin || "");
    if (!name || !pinOk(pin)) return antwort({ fehler: "Bitte Name und 6-stelligen PIN eingeben." }, 400);
    // Name des Kontos, bei selbst Registrierten auch E-Mail oder der selbst eingetippte Name
    const ids = new Set<string>();
    const { data: n1 } = await admin.from("profiles").select("id").ilike("name", muster(name));
    const { data: n2 } = await admin.from("kontakte").select("user_id").ilike(name.includes("@") ? "email" : "name", muster(name));
    (n1 || []).forEach((x: any) => ids.add(x.id));
    (n2 || []).forEach((x: any) => ids.add(x.user_id));
    if (ids.size !== 1) { await warte(800); return antwort({ fehler: "Name oder PIN falsch." }, 400); }
    const { data: p } = await admin.from("profiles").select("id,gesperrt").eq("id", [...ids][0]).single();
    if (!p) return antwort({ fehler: "Name oder PIN falsch." }, 400);
    if (p.gesperrt) return antwort({ fehler: "Dieser Zugang ist gesperrt. Bitte beim Admin melden." }, 400);
    const f = await pinPruefen(p.id, pin);
    if (f) return antwort({ fehler: f }, 400);
    return await anmeldeCode(p.id, body.geraet);
  }

  if (body.aktion === "pin_pruefen") {
    const ich = await aufrufer();
    if (!ich) return antwort({ fehler: "nicht angemeldet" }, 401);
    if (!pinOk(body.pin)) return antwort({ fehler: "Bitte 6 Ziffern eingeben." }, 400);
    const f = await pinPruefen(ich.id, String(body.pin));
    return f ? antwort({ fehler: f }, 400) : antwort({ ok: true });
  }

  if (["pin_reset", "entsperren", "loeschen"].includes(body.aktion)) {
    const ich = await istAdmin();
    if (!ich) return antwort({ fehler: "nur Admin" }, 403);
    const ziel = String(body.user_id || "");
    if (ziel === ich.id) return antwort({ fehler: "Das geht nicht mit dem eigenen Konto." }, 400);
    const { data: p } = await admin.from("profiles").select("id").eq("id", ziel).maybeSingle();
    if (!p) return antwort({ fehler: "Dieses Login gibt es nicht mehr." }, 400);
    if (body.aktion === "pin_reset") {
      const neu = body.pin === undefined ? START_PIN : body.pin;
      if (!pinOk(neu)) return antwort({ fehler: "Der PIN muss genau 6 Ziffern haben." }, 400);
      // Zuerst die Pflicht für einen neuen PIN setzen, erst dann den bekannten PIN erlauben
      const { error } = await admin.from("profiles").update({ pin: true, pin_gesperrt: false, pin_neu: true }).eq("id", ziel);
      if (error) return antwort({ fehler: error.message }, 400);
      const bis = new Date(Date.now() + 24 * 3600e3).toISOString();
      const { error: e2 } = await admin.from("pins").upsert({ user_id: ziel, pin_hash: await pinHash(neu), fehl: 0, gesperrt_bis: null, start_bis: bis, geaendert: new Date().toISOString() });
      if (e2) return antwort({ fehler: e2.message }, 400);
      return antwort({ ok: true, gueltig_bis: bis });
    }
    if (body.aktion === "entsperren") {
      const { error } = await admin.auth.admin.updateUserById(ziel, { ban_duration: "none" });
      if (error) return antwort({ fehler: error.message }, 400);
      await admin.from("profiles").update({ gesperrt: false, geraete: "–" }).eq("id", ziel);
      return antwort({ ok: true });
    }
    // Löschen: Profil, PIN, Kontakt, Favoriten und Push-Geräte gehen mit; Bestellungen und Stammdaten bleiben
    const { error } = await admin.auth.admin.deleteUser(ziel);
    return error ? antwort({ fehler: error.message }, 400) : antwort({ ok: true });
  }

  if (body.aktion === "reg_info") {
    const g = await gruppeZuLink(body.token);
    if (!g) { await warte(500); return antwort({ fehler: "Dieser Link gilt nicht mehr. Bitte beim Admin einen neuen verlangen." }, 400); }
    return antwort({ gruppe: g.name });
  }

  if (body.aktion === "registrieren") {
    const g = await gruppeZuLink(body.token);
    if (!g) { await warte(500); return antwort({ fehler: "Dieser Link gilt nicht mehr. Bitte beim Admin einen neuen verlangen." }, 400); }
    const vorname = text(body.vorname, 30), nachname = text(body.nachname, 30), name = vorname + " " + nachname;
    const kuerzel = text(body.kuerzel, 8).toLowerCase(), email = text(body.email, 120).toLowerCase();
    if (!vorname || !nachname) return antwort({ fehler: "Bitte Vorname und Name eingeben." }, 400);
    if (!/^[\p{L} .'’-]+$/u.test(name)) return antwort({ fehler: "Im Namen sind nur Buchstaben erlaubt." }, 400);
    if (!/^[a-z]{2,8}$/.test(kuerzel)) return antwort({ fehler: "Kürzel: 2 bis 8 Kleinbuchstaben, ohne Umlaute." }, 400);
    if (!/^[^\s@<>"]+@[^\s@<>"]+\.[a-z]{2,}$/.test(email)) return antwort({ fehler: "Bitte eine gültige E-Mail eingeben." }, 400);
    if (!pinOk(body.pin)) return antwort({ fehler: "Der PIN muss genau 6 Ziffern haben." }, 400);
    if (pinEinfach(body.pin)) return antwort({ fehler: "Dieser PIN ist zu einfach. Bitte einen anderen wählen." }, 400);
    // Alte erledigte Einträge aufräumen; Schutz vor Massen-Registrierungen über einen weitergeleiteten Link
    await admin.from("registrierungen").delete().neq("status", "offen").lt("created_at", new Date(Date.now() - 30 * 864e5).toISOString());
    const { data: neu } = await admin.from("registrierungen").select("id").gt("created_at", new Date(Date.now() - 3600e3).toISOString());
    const { data: offen } = await admin.from("registrierungen").select("name,email,kuerzel").eq("status", "offen");
    if ((neu || []).length >= 40 || (offen || []).length >= 150) return antwort({ fehler: "Im Moment sind zu viele Registrierungen offen. Bitte später nochmals versuchen." }, 429);
    if ((offen || []).some((x: any) => x.email === email || x.name.toLowerCase() === name.toLowerCase())) return antwort({ fehler: "Du bist schon registriert. Der Admin muss dich noch freigeben." }, 400);
    const { data: k1 } = await admin.from("profiles").select("id").ilike("name", muster(name));
    const { data: k2 } = await admin.from("kontakte").select("user_id").ilike("email", muster(email));
    if (k1?.length || k2?.length) return antwort({ fehler: "Für diesen Namen oder diese E-Mail gibt es schon ein Login. Bitte unten auf «Anmelden» tippen." }, 400);
    const { data: kz } = await admin.from("docs").select("id").eq("kind", "hw").eq("doc->>kuerzel", kuerzel);
    const teile = (x: string) => x.toLowerCase().split(/[\s,]+/).filter(Boolean).sort().join(" ");
    if ((kz || []).some((x: any) => teile(x.id) !== teile(name)) || (offen || []).some((x: any) => x.kuerzel === kuerzel)) return antwort({ fehler: "Dieses Kürzel ist schon vergeben. Bitte ein anderes wählen." }, 400);
    const geheim = zufall(24);
    const { data: z, error } = await admin.from("registrierungen").insert({ gid: g.id, name, kuerzel, email, pin_hash: await pinHash(body.pin), geheim_hash: await sha256(geheim) }).select("id").single();
    if (error) return antwort({ fehler: "Registrieren fehlgeschlagen. Bitte nochmals versuchen." }, 400);
    const id = "m" + crypto.randomUUID().replaceAll("-", "");
    await admin.from("docs").insert({ kind: "msg", id, doc: { id, to: "admin", titel: "Neue Registrierung", text: name + " · " + g.name, ref: ["reg", z.id], t: Date.now(), read: false, von: name, anh: false } });
    return antwort({ geheim });
  }

  // Wartendes Gerät fragt nach: offen, abgelehnt oder (einmalig) der Anmelde-Code
  if (body.aktion === "reg_status") {
    const { data: z } = await admin.from("registrierungen").select("id,status,user_id").eq("geheim_hash", await sha256(String(body.geheim || ""))).maybeSingle();
    if (!z) return antwort({ status: "weg" });
    if (z.status !== "frei") return antwort({ status: z.status });
    // Nur der erste Aufruf bekommt den Code: Zeile löschen und prüfen, ob sie noch da war
    const { data: weg } = await admin.from("registrierungen").delete().eq("id", z.id).select("id");
    if (!weg?.length || !z.user_id) return antwort({ status: "weg" });
    const { data: p } = await admin.from("profiles").select("gesperrt").eq("id", z.user_id).maybeSingle();
    if (!p || p.gesperrt) return antwort({ status: "weg" });
    return await anmeldeCode(z.user_id, body.geraet);
  }

  if (body.aktion === "reg_ablehnen") {
    if (!(await istAdmin())) return antwort({ fehler: "nur Admin" }, 403);
    // Personendaten sofort entfernen, nur der Status bleibt für das wartende Gerät
    const { error } = await admin.from("registrierungen").update({ status: "nein", name: "", email: "", kuerzel: "", pin_hash: null }).eq("id", String(body.id || "")).eq("status", "offen");
    return error ? antwort({ fehler: error.message }, 400) : antwort({ ok: true });
  }

  if (body.aktion === "reg_freigeben") {
    if (!(await istAdmin())) return antwort({ fehler: "nur Admin" }, 403);
    const { data: z } = await admin.from("registrierungen").select("*").eq("id", String(body.id || "")).eq("status", "offen").maybeSingle();
    if (!z) return antwort({ fehler: "Diese Registrierung ist schon erledigt." }, 400);
    // Bestehende Person aus den Stammdaten (body.hw) oder neue Person mit dem registrierten Namen
    const hwName = body.hw ? String(body.hw) : z.name;
    const { data: h } = await admin.from("docs").select("doc").eq("kind", "hw").eq("id", hwName).maybeSingle();
    if (body.hw && !h) return antwort({ fehler: "Diese Person gibt es unter «Bezüger & Objekte» nicht mehr." }, 400);
    if (!body.hw && h) return antwort({ fehler: "Diese Person gibt es schon. Bitte unter «Person» auswählen." }, 400);
    const { data: l1 } = await admin.from("profiles").select("id").eq("hw", hwName);
    const { data: l2 } = await admin.from("profiles").select("id").ilike("name", muster(hwName));
    if (l1?.length || l2?.length) return antwort({ fehler: "Für " + hwName + " gibt es schon ein Login." }, 400);
    const { data: kz } = await admin.from("docs").select("id").eq("kind", "hw").eq("doc->>kuerzel", z.kuerzel);
    if ((kz || []).some((x: any) => x.id !== hwName)) return antwort({ fehler: "Das Kürzel «" + z.kuerzel + "» gehört schon " + kz![0].id + "." }, 400);
    let objekte: string[] = h ? (h.doc.objekte?.length ? h.doc.objekte : [h.doc.objekt].filter(Boolean)) : [];
    let objekt: string = h?.doc.objekt || objekte[0] || "";
    if (body.objekt) {
      const { data: o } = await admin.from("docs").select("id").eq("kind", "obj").eq("id", String(body.objekt)).maybeSingle();
      if (!o) return antwort({ fehler: "Dieses Objekt gibt es nicht mehr." }, 400);
      objekte = [o.id]; objekt = o.id;
    }
    if (!objekte.length) return antwort({ fehler: "Bitte ein Objekt wählen." }, 400);
    const k = await kontoAnlegen(hwName, "hw", hwName);
    if ("fehler" in k) return antwort({ fehler: k.fehler }, 400);
    const doc = { ...(h?.doc || { neu: true, name: hwName, funktion: "" }), objekt, objekte, grp: z.gid, kuerzel: z.kuerzel, inaktiv: false, ...(h && !h.doc.neu ? { geaendert: true } : {}) };
    const schritte = [
      await admin.from("docs").upsert({ kind: "hw", id: hwName, doc }),
      await admin.from("pins").upsert({ user_id: k.id, pin_hash: z.pin_hash, fehl: 0, gesperrt_bis: null, geaendert: new Date().toISOString() }),
      await admin.from("kontakte").insert({ user_id: k.id, name: z.name, email: z.email }),
      await admin.from("profiles").update({ pin: true }).eq("id", k.id),
      await admin.from("registrierungen").update({ status: "frei", user_id: k.id, name: "", email: "", kuerzel: "", pin_hash: null }).eq("id", z.id),
    ];
    const f = schritte.find((x) => x.error);
    if (f) { // Halb angelegtes Login wieder entfernen, die Registrierung bleibt offen
      await admin.auth.admin.deleteUser(k.id);
      if (h) await admin.from("docs").update({ doc: h.doc }).eq("kind", "hw").eq("id", hwName);
      else await admin.from("docs").delete().eq("kind", "hw").eq("id", hwName);
      return antwort({ fehler: "Freigeben fehlgeschlagen: " + f.error!.message }, 400);
    }
    return antwort({ ok: true, user_id: k.id, hw: hwName, doc });
  }
  return antwort({ fehler: "unbekannte Aktion" }, 400);
});
