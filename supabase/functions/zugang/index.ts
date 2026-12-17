// Edge Function «zugang»: Einmal-Zugänge per Link / QR-Code
// aktion "erstellen": nur Admin. Legt bei Bedarf ein Konto an und gibt einen Einmal-Token zurück (48 Std. gültig).
// aktion "einloesen": ohne Anmeldung. Tauscht den Token gegen einen Anmelde-Code (token_hash) für verifyOtp.
// aktion "sperren": nur Admin. Meldet alle Geräte eines Benutzers ab und sperrt ihn.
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
const zufall = (n = 24) => Array.from(crypto.getRandomValues(new Uint8Array(n))).map((x) => x.toString(16).padStart(2, "0")).join("");

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return antwort("ok");
  const url = Deno.env.get("SUPABASE_URL")!;
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
  let body: any = {};
  try { body = await req.json(); } catch { return antwort({ fehler: "ungültige Anfrage" }, 400); }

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
      const name = String(body.name || "").trim().slice(0, 60);
      const rolle = body.rolle === "admin" ? "admin" : "mag";
      if (!name) return antwort({ fehler: "Name fehlt" }, 400);
      const email = `b-${zufall(6)}@magazin-hba.example.com`;
      // Konto vormerken: die Datenbank lässt nur vorgemerkte Konten zu (Name und Rolle kommen von hier)
      const { error: ve } = await admin.from("anlagen").insert({ email, name, rolle });
      if (ve) return antwort({ fehler: "Vormerken fehlgeschlagen: " + ve.message }, 400);
      const { data, error } = await admin.auth.admin.createUser({
        email, email_confirm: true,
        app_metadata: { erstellt_von: "app", name, rolle },
      });
      if (error) return antwort({ fehler: error.message }, 400);
      userId = data.user.id;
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
  return antwort({ fehler: "unbekannte Aktion" }, 400);
});
