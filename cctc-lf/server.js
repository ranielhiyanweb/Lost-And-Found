const express = require("express"), { Pool } = require("pg"), crypto = require("crypto"), path = require("path");
const { OAuth2Client } = require("google-auth-library"), QRCode = require("qrcode");
const scrypt = require("util").promisify(crypto.scrypt);
const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "400kb" }));
process.on("unhandledRejection", e => console.error("unhandledRejection:", e));
for (const m of ["get", "post", "patch", "delete"]) {   // i-wrap ang async handlers para hindi mag-crash ang server
  const orig = app[m].bind(app);
  app[m] = (p, ...hs) => orig(p, ...hs.map(h => h && h.constructor && h.constructor.name === "AsyncFunction"
    ? (req, res, next) => h(req, res, next).catch(e => res.headersSent ? console.error(e) : fail(res, e)) : h));
}

const DB_URL = process.env.DATABASE_URL;
if (!DB_URL) { console.error("Missing DATABASE_URL"); process.exit(1); }
const pool = new Pool({ connectionString: DB_URL, ssl: /localhost|127\.0\.0\.1/.test(DB_URL) ? false : { rejectUnauthorized: false } });
const ADMIN = process.env.ADMIN_PASSWORD || "";
const SECRET = process.env.TOKEN_SECRET || ADMIN || "change-me";
const EXPIRE_DAYS = +process.env.EXPIRE_DAYS || 60;
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const DOMAINS = (process.env.ALLOWED_DOMAINS || "").split(",").map(x => x.trim().toLowerCase().replace(/^@/, "")).filter(Boolean);
const gclient = new OAuth2Client(CLIENT_ID);
const FB_ID = process.env.FACEBOOK_APP_ID || "", FB_SECRET = process.env.FACEBOOK_APP_SECRET || "", FB_VER = process.env.FB_API_VERSION || "v23.0";

/* ---- helpers ---- */
const hits = new Map();
const limited = (key, max, ms) => { const n = Date.now(), a = (hits.get(key) || []).filter(t => n - t < ms); a.push(n); hits.set(key, a); return a.length > max; };
const sign = s => crypto.createHmac("sha256", SECRET).update(s).digest("hex");
const mkToken = () => { const e = Date.now() + 12 * 3600e3; return e + "." + sign(String(e)); };
const safeEq = (a, b) => { const x = crypto.createHash("sha256").update(String(a)).digest(), y = crypto.createHash("sha256").update(String(b)).digest(); return crypto.timingSafeEqual(x, y); };
const isAdmin = req => { const [e, h] = (req.get("X-Admin") || "").split("."); return !!(e && h && Date.now() < +e && safeEq(h, sign(e))); };
const needAdmin = (req, res, next) => isAdmin(req) ? next() : res.status(401).json({ error: "Admin lang ang pwede dito." });
const clean = (s, n) => String(s ?? "").trim().slice(0, n);
const norm = s => String(s ?? "").trim().toLowerCase();
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fail = (res, e) => {
  console.error(e);
  const sql = /^[0-9A-Z]{5}$/.test(e?.code || "");   // SQLSTATE lang ang may detalye
  res.status(500).json({ error: "Server error (" + (e?.code || e?.name || "?") + (sql ? ": " + String(e.message).slice(0, 110) : "") + ")." });
};
const b64 = o => Buffer.from(JSON.stringify(o)).toString("base64url");
const mkUser = u => { const p = b64({ ...u, exp: Date.now() + 7 * 864e5 }); return "u." + p + "." + sign("u" + p); };
const getUser = req => {
  const [k, p, h] = (req.get("Authorization") || "").replace("Bearer ", "").split(".");
  if (k !== "u" || !p || !h || !safeEq(h, sign("u" + p))) return null;
  try { const u = JSON.parse(Buffer.from(p, "base64url")); return u.exp > Date.now() ? u : null; } catch { return null; }
};
const needUser = (req, res, next) => (req.user = getUser(req)) ? next() : res.status(401).json({ error: "Mag-login muna.", login: true });
const ownerOrAdmin = async (req, res, next) => {
  if (isAdmin(req)) return next();
  const u = getUser(req); if (!u) return res.status(401).json({ error: "Mag-login muna.", login: true });
  const { rows } = await pool.query("select owner from items where id=$1", [+req.params.id || 0]);
  rows[0]?.owner === u.e ? next() : res.status(403).json({ error: "Sa may-ari o admin lang ito." });
};

/* ---- API ---- */
app.get("/healthz", (_, res) => res.send("ok"));
app.get("/api/config", (_, res) => res.json({ clientId: CLIENT_ID, domains: DOMAINS, fbAppId: FB_ID && FB_SECRET ? FB_ID : "", fbVersion: FB_VER }));

// Google login: sa server ini-verify ang token at ang email domain
app.post("/api/auth/google", async (req, res) => {
  if (!CLIENT_ID) return res.status(503).json({ error: "Wala pang GOOGLE_CLIENT_ID sa server." });
  if (limited("auth:" + req.ip, 20, 600e3)) return res.status(429).json({ error: "Maraming try. Maghintay muna." });
  try {
    const t = await gclient.verifyIdToken({ idToken: String(req.body?.credential || ""), audience: CLIENT_ID });
    const p = t.getPayload(), email = (p.email || "").toLowerCase();
    if (!p.email_verified) return res.status(403).json({ error: "Hindi verified ang email na ito." });
    if (DOMAINS.length && !DOMAINS.includes(email.split("@")[1]))
      return res.status(403).json({ error: "School email lang ang pwede (" + DOMAINS.map(d => "@" + d).join(", ") + ")." });
    const user = { e: email, n: clean(p.name || email.split("@")[0], 60) };
    res.json({ token: mkUser(user), user: { email, name: user.n } });
  } catch { res.status(401).json({ error: "Hindi ma-verify ang Google login." }); }
});

// Student ID + password (naka-hash gamit ang scrypt; hindi nase-save ang mismong password)
const hashPw = async (pw, salt) => (await scrypt(pw, salt, 64)).toString("hex");
const SID = /^[a-z0-9][a-z0-9-]{2,19}$/;
const authOk = (res, sid, name) => res.json({ token: mkUser({ e: "id:" + sid, n: name }), user: { email: "", name } });

app.post("/api/auth/register", async (req, res) => {
  if (limited("reg:" + req.ip, 10, 3600e3)) return res.status(429).json({ error: "Maraming register mula sa device na ito. Subukan ulit mamaya." });
  const sid = norm(req.body?.sid), name = clean(req.body?.name, 60), pw = String(req.body?.password || "");
  if (!SID.test(sid)) return res.status(400).json({ error: "Student ID: 3 hanggang 20 letra, numero o dash lang." });
  if (name.length < 2) return res.status(400).json({ error: "Ilagay ang buong pangalan mo." });
  if (pw.length < 6 || pw.length > 100) return res.status(400).json({ error: "Password: 6 hanggang 100 character." });
  try {
    const salt = crypto.randomBytes(16).toString("hex");
    const r = await pool.query("insert into student_accounts(sid,name,salt,hash,created) values($1,$2,$3,$4,$5) on conflict do nothing returning sid",
      [sid, name, salt, await hashPw(pw, salt), Date.now()]);
    if (!r.rowCount) return res.status(409).json({ error: "May account na ang Student ID na ito. Mag-login na lang." });
    authOk(res, sid, name);
  } catch (e) { fail(res, e); }
});

app.post("/api/auth/login", async (req, res) => {
  const sid = norm(req.body?.sid);
  if (limited("li:" + req.ip, 30, 600e3) || limited("lid:" + sid, 8, 600e3)) return res.status(429).json({ error: "Maraming try. Maghintay ng ilang minuto." });
  try {
    const { rows } = await pool.query("select name,salt,hash from student_accounts where sid=$1", [sid]);
    const u = rows[0];
    const h = await hashPw(String(req.body?.password || "").slice(0, 100), u ? u.salt : "0".repeat(32));
    if (!u || !crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.hash))) return res.status(401).json({ error: "Mali ang Student ID o password." });
    authOk(res, sid, u.name);
  } catch (e) { fail(res, e); }
});

// Facebook login: vine-verify ng server ang token sa Facebook mismo
app.post("/api/auth/facebook", async (req, res) => {
  if (!FB_ID || !FB_SECRET) return res.status(503).json({ error: "Wala pang Facebook login sa server." });
  if (limited("auth:" + req.ip, 20, 600e3)) return res.status(429).json({ error: "Maraming try. Maghintay muna." });
  try {
    const tok = encodeURIComponent(String(req.body?.accessToken || ""));
    const d = await (await fetch(`https://graph.facebook.com/debug_token?input_token=${tok}&access_token=${encodeURIComponent(FB_ID + "|" + FB_SECRET)}`)).json();
    if (!d.data?.is_valid || String(d.data.app_id) !== FB_ID) return res.status(401).json({ error: "Hindi ma-verify ang Facebook login." });
    const me = await (await fetch(`https://graph.facebook.com/me?fields=id,name&access_token=${tok}`)).json();
    if (!me.id) throw new Error("no id");
    const user = { e: "fb:" + me.id, n: clean(me.name || "Facebook user", 60) };
    res.json({ token: mkUser(user), user: { email: "", name: user.n } });
  } catch { res.status(401).json({ error: "Hindi ma-verify ang Facebook login." }); }
});

// Public list: walang contact at walang tamang sagot
app.get("/api/items", async (req, res) => {
  try {
    const { rows } = await pool.query(`select id::text as id, type, name, cat, place, date, descr as "desc",
      (img <> '') as "hasImg", (q <> '') as "hasQ", q, status, created,
      (coalesce(owner,'') <> '' and owner = $1) as mine
      from items order by created desc limit 300`, [getUser(req)?.e || ""]);
    res.json(rows);
  } catch (e) { fail(res, e); }
});

app.get("/api/items/:id/img", async (req, res) => {
  try {
    const { rows } = await pool.query("select img from items where id=$1", [+req.params.id || 0]);
    const m = rows[0]?.img?.match(/^data:(image\/jpeg);base64,(.+)$/);
    if (!m) return res.sendStatus(404);
    res.set({ "Content-Type": m[1], "Cache-Control": "public, max-age=86400" }).send(Buffer.from(m[2], "base64"));
  } catch { res.sendStatus(500); }
});

app.post("/api/items", needUser, async (req, res) => {
  if (limited("post:" + req.user.e, 10, 3600e3)) return res.status(429).json({ error: "Sobra na ang post mo. Subukan ulit mamaya." });
  const b = req.body || {};
  const type = b.type === "found" ? "found" : b.type === "lost" ? "lost" : null;
  const name = clean(b.name, 80), place = clean(b.place, 80), contact = clean(b.contact, 120);
  if (!type || !name || !place || !contact) return res.status(400).json({ error: "Kulang ang detalye (pangalan, lugar, contact)." });
  const img = typeof b.img === "string" && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.img) && b.img.length < 300000 ? b.img : "";
  try {
    const { rows } = await pool.query(
      `insert into items(type,name,cat,place,date,descr,contact,q,a,img,status,created,owner,owner_name)
       values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11,$12,$13) returning id::text as id`,
      [type, name, clean(b.cat, 40), place, clean(b.date, 10), clean(b.desc, 300), contact,
       type === "found" ? clean(b.q, 120) : "", type === "found" ? clean(b.a, 120) : "", img, Date.now(), req.user.e, req.user.n]);
    res.json(rows[0]);
  } catch (e) { fail(res, e); }
});

// Verification at contact reveal — sa server nangyayari
app.post("/api/items/:id/claim", needUser, async (req, res) => {
  if (limited("claim:" + req.ip, 30, 600e3)) return res.status(429).json({ error: "Masyadong maraming try. Maghintay muna ng ilang minuto." });
  try {
    const { rows } = await pool.query("select type,q,a,contact,status from items where id=$1", [+req.params.id || 0]);
    const it = rows[0];
    if (!it || it.status === "returned") return res.status(404).json({ error: "Wala na ang post na ito." });
    if (it.type === "found" && it.q) {
      if (limited(`ans:${req.ip}:${req.params.id}`, 5, 600e3)) return res.status(429).json({ error: "5 tries lang kada 10 minuto." });
      if (norm(req.body?.answer) !== norm(it.a)) return res.status(403).json({ error: "Mali ang sagot. Subukan ulit." });
    }
    res.json({ contact: it.contact });
  } catch (e) { fail(res, e); }
});

/* ---- Admin ---- */
app.post("/api/admin/login", (req, res) => {
  if (!ADMIN) return res.status(503).json({ error: "Wala pang ADMIN_PASSWORD sa server." });
  if (limited("login:" + req.ip, 8, 600e3)) return res.status(429).json({ error: "Maraming try. Maghintay muna." });
  if (!safeEq(req.body?.password, ADMIN)) return res.status(401).json({ error: "Maling password." });
  res.json({ token: mkToken() });
});
// Mag-mark ng "naibalik na": kailangan ang pangalan ng nakakuha at kung kailan. Nase-save sa `returns` (hindi nabubura).
app.post("/api/items/:id/return", ownerOrAdmin, async (req, res) => {
  const who = clean(req.body?.name, 80);
  if (!who) return res.status(400).json({ error: "Ilagay ang pangalan ng nakakuha / nag-claim." });
  const now = Date.now(); let when = +req.body?.when;
  if (!when || when > now + 864e5 || when < now - 30 * 864e5) when = now;
  try {
    const { rows } = await pool.query("select * from items where id=$1 and status='open'", [+req.params.id || 0]);
    const it = rows[0];
    if (!it) return res.status(404).json({ error: "Naibalik na o wala na ang post na ito." });
    await pool.query(`insert into item_returns(item_id,item_type,item_name,item_place,item_desc,poster_email,poster_name,claimer_name,returned_at,marked_at,marked_by)
      values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [String(it.id), it.type, it.name, it.place, it.descr, it.owner, it.owner_name, who, when, now, getUser(req)?.e || "admin"]);
    await pool.query("update items set status='returned', returned_at=$2 where id=$1", [it.id, now]);
    res.json({ ok: true });
  } catch (e) { fail(res, e); }
});
app.get("/api/admin/returns", needAdmin, async (_, res) => {
  const { rows } = await pool.query(`select id, item_type as type, item_name as name, item_place as place, poster_name, poster_email,
    claimer_name, returned_at, marked_at, marked_by from item_returns order by marked_at desc limit 500`);
  res.json(rows);
});
app.delete("/api/items/:id", ownerOrAdmin, async (req, res) => {
  await pool.query("delete from items where id=$1", [+req.params.id || 0]); res.json({ ok: true });
});

/* ---- QR Stickers ---- */
const ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const mkCode = () => Array.from(crypto.randomBytes(8), b => ALPHA[b % 32]).join("");
const baseUrl = req => process.env.PUBLIC_URL || `${req.protocol}://${req.get("host")}`;
// ---- contact helpers ----
const digits = v => String(v).replace(/\D/g, "");
const validPhone = v => /^\+?[0-9][0-9 ()-]{6,24}$/.test(v) && digits(v).length >= 10 && digits(v).length <= 13;
const validEmail = v => /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/.test(v);
const fbHref = v => /^https?:\/\/(www\.|m\.)?(facebook\.com|fb\.com|fb\.me)\/\S*$/i.test(v) ? v : /^[A-Za-z0-9.]{5,50}$/.test(v) ? "https://facebook.com/" + v : "";
const igUser = v => (String(v).match(/^(?:https?:\/\/)?(?:www\.)?instagram\.com\/([A-Za-z0-9._]{1,30})\/?$/i) || [])[1] || (String(v).replace(/^@/, "").match(/^[A-Za-z0-9._]{1,30}$/) || [])[0] || "";
const contactBody = s => {
  const phone = s.phone || s.contact || "";
  const row = (icon, text, href) => href ? `<a class="r" href="${esc(href)}">${icon} ${esc(text)}</a>` : `<div class="r">${icon} ${esc(text)}</div>`;
  const out = [row("📞", phone, validPhone(phone) ? "tel:" + String(phone).replace(/[^\d+]/g, "") : "")];
  if (s.fb) out.push(row("📘", /^https?:/i.test(s.fb) ? "Facebook" : s.fb, fbHref(s.fb)));
  if (s.ig) { const u = igUser(s.ig); out.push(row("📸", u ? "@" + u : s.ig, u ? "https://instagram.com/" + u : "")); }
  if (s.email) out.push(row("✉️", s.email, validEmail(s.email) ? "mailto:" + s.email : ""));
  return out.join("");
};
const reportBox = () => `<details style="margin-top:16px;text-align:left"><summary style="cursor:pointer;color:#667090;font-size:.85rem;text-align:center">Mali ba ang numerong ito? I-report</summary>
<p style="font-size:.85rem;color:#445">Hindi sa may-ari ang number, o may mali sa impormasyon? Ipaalam sa admin.</p>
<textarea id="rr" maxlength="200" rows="2" placeholder="Anong mali? (optional)" style="width:100%;box-sizing:border-box;border:1px solid #c9cfe6;border-radius:8px;padding:8px;font:inherit"></textarea>
<button id="rb" style="margin-top:6px;background:#c4232b;color:#fff;border:0;border-radius:8px;padding:9px 16px;font:inherit;font-weight:600;cursor:pointer">I-report</button>
<div id="rm" style="font-size:.85rem;margin-top:6px"></div></details>
<script>document.getElementById("rb").onclick=async()=>{const m=document.getElementById("rm"),b=document.getElementById("rb");b.disabled=true;
try{const r=await fetch("/api/stickers/"+encodeURIComponent(location.pathname.split("/").pop())+"/report",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({reason:document.getElementById("rr").value})});
const j=await r.json().catch(()=>({}));m.textContent=r.ok?"Salamat! Natanggap ng admin ang report.":(j.error||"May error. Subukan ulit.");if(!r.ok)b.disabled=false}catch(e){m.textContent="May error. Subukan ulit.";b.disabled=false}};</script>`;
// ---- end contact helpers ----

app.get("/api/me/stickers", needUser, async (req, res) => {
  const { rows } = await pool.query(`select code, owner_name as name, coalesce(nullif(phone,''), contact) as phone,
    coalesce(fb,'') as fb, coalesce(ig,'') as ig, coalesce(email,'') as email, coalesce(disabled,false) as disabled
    from qr_stickers where owner=$1 order by created desc limit 1`, [req.user.e]);
  res.json(rows);
});
// Isang QR kada tao: kapag may QR na, in-uupdate lang ito (pareho pa rin ang code kaya gumagana pa rin ang naka-print)
app.post("/api/stickers", needUser, async (req, res) => {
  const b = req.body || {}, name = clean(b.name, 60), phone = clean(b.phone, 30), fb = clean(b.fb, 120), ig = clean(b.ig, 60), email = clean(b.email, 100);
  if (name.length < 2) return res.status(400).json({ error: "Ilagay ang buong pangalan mo." });
  if (!validPhone(phone)) return res.status(400).json({ error: "Maglagay ng tamang cellphone number (hal. 09123456789)." });
  if (email && !validEmail(email)) return res.status(400).json({ error: "Hindi tama ang email." });
  const { rows } = await pool.query("select code from qr_stickers where owner=$1 order by created desc limit 1", [req.user.e]);
  let code = rows[0]?.code;
  if (code) await pool.query("update qr_stickers set owner_name=$2, label=$2, contact=$3, phone=$3, fb=$4, ig=$5, email=$6 where code=$1", [code, name, phone, fb, ig, email]);
  else {
    code = mkCode();
    await pool.query("insert into qr_stickers(code,owner,owner_name,label,contact,phone,fb,ig,email,created) values($1,$2,$3,$3,$4,$4,$5,$6,$7,$8)",
      [code, req.user.e, name, phone, fb, ig, email, Date.now()]);
  }
  res.json({ code });
});
// Report: kahit sino (hindi kailangan ng login) ay pwedeng mag-report ng maling QR
app.post("/api/stickers/:code/report", async (req, res) => {
  if (limited("rep:" + req.ip, 5, 3600e3) || limited(`rep:${req.ip}:${String(req.params.code).toUpperCase()}`, 1, 3600e3))
    return res.status(429).json({ error: "Naipadala mo na ang report. Salamat, babantayan ito ng admin." });
  const { rows } = await pool.query("select code from qr_stickers where upper(code)=upper($1)", [req.params.code]);
  if (!rows[0]) return res.status(404).json({ error: "Hindi mahanap ang QR." });
  await pool.query("insert into sticker_reports(code,reason,created,status) values($1,$2,$3,'open')", [rows[0].code, clean(req.body?.reason, 200), Date.now()]);
  res.json({ ok: true });
});
app.get("/api/admin/reports", needAdmin, async (_, res) => {
  const { rows } = await pool.query(`select r.id::text as id, r.code, r.reason, r.created, s.owner_name as name,
    coalesce(nullif(s.phone,''), s.contact) as phone, coalesce(s.fb,'') as fb, coalesce(s.ig,'') as ig, coalesce(s.email,'') as email,
    coalesce(s.disabled,false) as disabled,
    (select count(*)::int from sticker_reports x where x.code = r.code and x.status = 'open') as open_count
    from sticker_reports r left join qr_stickers s on s.code = r.code where r.status = 'open' order by r.created desc limit 200`);
  res.json(rows);
});
app.patch("/api/admin/stickers/:code/disabled", needAdmin, async (req, res) => {
  await pool.query("update qr_stickers set disabled=$2 where code=$1", [req.params.code, !!req.body?.disabled]); res.json({ ok: true });
});
app.delete("/api/admin/stickers/:code", needAdmin, async (req, res) => {
  await pool.query("delete from qr_stickers where code=$1", [req.params.code]);
  await pool.query("update sticker_reports set status='resolved' where code=$1", [req.params.code]); res.json({ ok: true });
});
app.patch("/api/admin/reports/:id/resolve", needAdmin, async (req, res) => {
  await pool.query("update sticker_reports set status='resolved' where id=$1", [+req.params.id || 0]); res.json({ ok: true });
});
app.delete("/api/stickers/:code", needUser, async (req, res) => {
  await pool.query("delete from qr_stickers where code=$1 and owner=$2", [req.params.code, req.user.e]); res.json({ ok: true });
});

const page = (title, body) => `<!doctype html><html lang="fil"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>
body{margin:0;font-family:system-ui,sans-serif;background:#f3f5fb;color:#1b2038;display:grid;place-items:center;min-height:100vh;padding:16px;box-sizing:border-box}
.c{background:#fff;border-radius:16px;padding:24px;max-width:420px;width:100%;text-align:center;border-top:6px solid #c4232b;box-shadow:0 4px 20px #0001}
.big{font-size:3rem}.ct{background:#eef1ff;border:2px dashed #2b3a9e;border-radius:12px;padding:14px;font-weight:700;font-size:1.1rem;word-break:break-word;margin:14px 0}
a.r,div.r{display:block;background:#eef1ff;border:2px solid #2b3a9e;border-radius:12px;padding:12px;margin:8px 0;color:#1b2038;text-decoration:none;font-weight:700;word-break:break-word}
a.b{display:inline-block;background:#2b3a9e;color:#fff;text-decoration:none;padding:10px 18px;border-radius:10px;font-weight:600}
</style></head><body><div class="c">${body}</div></body></html>`;

// Kailangan ng Facebook para ma-Live ang app (privacy policy / data deletion)
app.get("/privacy", (_, res) => res.send(page("Privacy", `<h2>Privacy at Pagbura ng Data</h2><div style="text-align:left;font-size:.95rem;line-height:1.55">
<p>Ang CCTC Lost &amp; Found ay proyekto ng mga estudyante para sa campus.</p>
<p><b>Anong data ang kinokolekta:</b> ang Student ID at pangalan na inilagay mo sa pag-register, ang password mo (naka-hash, hindi nababasa ng kahit sino), at ang mga inilagay mo sa post o sticker (item, lugar, contact, larawan).</p>
<p><b>Para saan:</b> para makita kung sino ang nag-post at para maibalik ang mga nawawalang gamit. Hindi ito ibinebenta o ibinabahagi.</p>
<p><b>Pagbura ng data:</b> pwede mong burahin ang sarili mong post at sticker sa mismong app. Para mabura ang lahat ng data mo, makipag-ugnayan sa admin${process.env.CONTACT_EMAIL ? " sa " + esc(process.env.CONTACT_EMAIL) : ""}. Awtomatikong nabubura rin ang post pagkalipas ng ${EXPIRE_DAYS} araw.</p></div><a class="b" href="/">Bumalik</a>`)));

// Ito ang bubukas kapag na-scan ng nakakita ang sticker
app.get("/s/:code", async (req, res) => {
  if (limited("scan:" + req.ip, 60, 600e3)) return res.status(429).send(page("Sandali", "<p>Maraming scan. Subukan ulit mamaya.</p>"));
  const { rows } = await pool.query("select owner_name,label,contact,phone,fb,ig,email,coalesce(disabled,false) as disabled from qr_stickers where upper(code)=upper($1)", [req.params.code]);
  const s = rows[0];
  if (!s) return res.status(404).send(page("Wala", "<div class='big'>🤔</div><h2>Hindi mahanap ang sticker</h2><a class='b' href='/'>Lost &amp; Found</a>"));
  if (s.disabled) return res.send(page("Hindi available", "<div class='big'>🚫</div><h2>Hindi available ang contact</h2><p>Na-disable ang QR na ito. Kung nakita mo ang gamit, ihabilin sa guard house o sa lost and found ng school. Salamat!</p><a class='b' href='/'>Lost &amp; Found</a>"));
  res.send(page("Nakita mo ang gamit ko", `<div class="big">🎒</div><h2>Salamat sa pagtulong!</h2><p>Ang gamit na ito ay pag-aari ni <b>${esc(s.owner_name || s.label)}</b>.</p><p>Paki-contact siya dito:</p>${contactBody(s)}${reportBox()}<p style="color:#667090;font-size:.85rem;margin-top:16px">Consolatrix College of Toledo City, Inc.</p>`));
});

// Printable sheet ng MALILIIT na sticker (default 20mm, mas maliit sa bagong 1-peso coin na 23mm)
app.get("/sticker/:code", async (req, res) => {
  const { rows } = await pool.query("select label from qr_stickers where upper(code)=upper($1)", [req.params.code]);
  if (!rows[0]) return res.sendStatus(404);
  const S = Math.min(40, Math.max(12, +req.query.s || 20)), N = Math.min(96, Math.max(1, Math.round(+req.query.n) || 24));
  // Buong uppercase ang URL = "alphanumeric mode" ng QR: mas kaunting tuldok, mas malaki ang bawat tuldok kahit maliit ang sticker
  const url = `${baseUrl(req)}/s/${req.params.code}`.toUpperCase();
  const svg = await QRCode.toString(url, { type: "svg", margin: 0, errorCorrectionLevel: "M", color: { dark: "#0a0f3a", light: "#ffffff" } });
  res.send(stickerPage(svg, rows[0].label, S, N));
});
function stickerPage(svg, label, S, N) {
  const mods = +(svg.match(/viewBox="0 0 (\d+) /) || [])[1] || 29, pad = +(S * 0.075).toFixed(2), mod = (S - 2 * pad) / mods;
  const warn = mod < 0.5 ? "⚠️ Masyadong maliit: baka mahirapang i-scan. Subukan ang 18mm pataas." : "";
  const sizes = [16, 18, 20, 25].map(x => `<a href="?s=${x}&n=${N}" class="${x === S ? "on" : ""}">${x}mm</a>`).join("");
  const counts = [12, 24, 48].map(x => `<a href="?s=${S}&n=${x}" class="${x === N ? "on" : ""}">${x} pcs</a>`).join("");
  return `<!doctype html><html lang="fil"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sticker - ${esc(label)}</title><style>
@page{size:A4;margin:10mm}
body{margin:0;font-family:system-ui,sans-serif;background:#f3f5fb;color:#1b2038;text-align:center}
.bar{padding:14px;max-width:560px;margin:0 auto}.bar h1{font-size:1.1rem;margin:0 0 4px}.bar p{margin:6px 0;font-size:.85rem;color:#556}
.opt{display:flex;gap:6px;justify-content:center;align-items:center;flex-wrap:wrap;margin:8px 0}
.opt a{border:1px solid #c9cfe6;background:#fff;color:#1b2038;border-radius:99px;padding:6px 12px;text-decoration:none;font-size:.85rem}
.opt a.on{background:#2b3a9e;color:#fff;border-color:#2b3a9e}
.bar button{background:#c4232b;color:#fff;border:0;border-radius:10px;padding:11px 22px;font:inherit;font-weight:700;cursor:pointer;margin-top:6px}
.warn{color:#c4232b;font-weight:600}
.sheet{display:grid;grid-template-columns:repeat(auto-fill,${S}mm);gap:3mm;justify-content:center;padding:4mm;background:#fff}
.s{width:${S}mm;height:${S}mm;box-sizing:border-box;padding:${pad}mm;background:#fff;border-radius:1.5mm;outline:.2mm dashed #aaa}
.s svg{width:100%;height:100%;display:block}
@media print{body{background:#fff}.bar{display:none}.sheet{padding:0}}
</style></head><body><div class="bar"><h1>🏷️ ${esc(label)}</h1>
<div class="opt">Laki: ${sizes}</div><div class="opt">Dami: ${counts}</div>
<p>Bawat sticker: <b>${S}mm</b> (ang bagong 1-peso coin ay 23mm). Bawat tuldok ng QR: ~${mod.toFixed(2)}mm.</p>
${warn ? `<p class="warn">${warn}</p>` : ""}
<button onclick="print()">🖨️ I-print ngayon</button>
<p>Sa print settings: <b>Scale 100%</b> (huwag "Fit to page"), pinakamataas na quality, itim na tinta. I-print muna nang <b>isa</b> at i-scan bago gupitin lahat. Gupitin sa dashed line.</p></div>
<div class="sheet">${`<div class="s">${svg}</div>`.repeat(N)}</div></body></html>`;
}

app.use(express.static(path.join(__dirname, "public")));

/* ---- start ---- */
(async () => {
  await pool.query(`create table if not exists items(
    id serial primary key, type text not null, name text not null, cat text, place text, date text, descr text,
    contact text not null, q text default '', a text default '', img text default '', status text default 'open', created bigint)`);
  await pool.query("alter table items add column if not exists owner text");
  await pool.query(`create table if not exists student_accounts(sid text primary key, name text not null, salt text not null, hash text not null, created bigint)`);
  await pool.query("alter table items add column if not exists owner_name text");
  await pool.query("alter table items add column if not exists returned_at bigint");
  await pool.query(`create table if not exists item_returns(id serial primary key, item_id text, item_type text, item_name text, item_place text, item_desc text,
    poster_email text, poster_name text, claimer_name text not null, returned_at bigint, marked_at bigint, marked_by text)`);
  await pool.query(`create table if not exists qr_stickers(code text primary key, owner text not null, owner_name text, label text not null, contact text not null, created bigint)`);
  await pool.query("alter table qr_stickers add column if not exists phone text, add column if not exists fb text, add column if not exists ig text, add column if not exists email text");
  await pool.query("alter table qr_stickers add column if not exists disabled boolean default false");
  await pool.query("create table if not exists sticker_reports(id serial primary key, code text not null, reason text, created bigint, status text default 'open')");
  // Ayusin ang mga column na iba ang type mula sa mga lumang bersyon (hal. owner na integer)
  const want = { owner: "text", owner_name: "text", type: "text", name: "text", cat: "text", place: "text", date: "text", descr: "text",
    contact: "text", q: "text", a: "text", img: "text", status: "text", created: "bigint", returned_at: "bigint" };
  const { rows: cols } = await pool.query("select column_name, data_type from information_schema.columns where table_schema = current_schema() and table_name = 'items'");
  const bad = cols.filter(c => want[c.column_name] && c.data_type !== want[c.column_name]);
  if (bad.length) {
    const { rows: fks } = await pool.query("select conname from pg_constraint where conrelid = 'items'::regclass and contype = 'f'");
    for (const f of fks) await pool.query(`alter table items drop constraint "${f.conname}"`);
    for (const c of bad) {
      const col = `"${c.column_name}"`, ty = want[c.column_name];
      console.log("Fixing column type:", c.column_name, c.data_type, "->", ty);
      await pool.query(`alter table items alter column ${col} drop default`).catch(() => {});
      await pool.query(`alter table items alter column ${col} drop not null`).catch(() => {});
      await pool.query(`alter table items alter column ${col} type ${ty} using ${col}::${ty}`);
    }
  }
  const purge = () => pool.query("delete from items where created < $1 or (status='returned' and returned_at < $2)",
    [Date.now() - EXPIRE_DAYS * 864e5, Date.now() - (+process.env.RETURNED_KEEP_DAYS || 3) * 864e5]).catch(console.error);
  purge(); setInterval(() => { purge(); hits.clear(); }, 3600e3);
  app.listen(process.env.PORT || 3000, () => console.log("Running"));
})().catch(e => { console.error(e); process.exit(1); });
