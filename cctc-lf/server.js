const express = require("express"), { Pool } = require("pg"), crypto = require("crypto"), path = require("path");
const { OAuth2Client } = require("google-auth-library"), QRCode = require("qrcode");
const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "400kb" }));

const DB_URL = process.env.DATABASE_URL;
if (!DB_URL) { console.error("Missing DATABASE_URL"); process.exit(1); }
const pool = new Pool({ connectionString: DB_URL, ssl: /localhost|127\.0\.0\.1/.test(DB_URL) ? false : { rejectUnauthorized: false } });
const ADMIN = process.env.ADMIN_PASSWORD || "";
const SECRET = process.env.TOKEN_SECRET || ADMIN || "change-me";
const EXPIRE_DAYS = +process.env.EXPIRE_DAYS || 60;
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const DOMAINS = (process.env.ALLOWED_DOMAINS || "").split(",").map(x => x.trim().toLowerCase().replace(/^@/, "")).filter(Boolean);
const gclient = new OAuth2Client(CLIENT_ID);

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
const b64 = o => Buffer.from(JSON.stringify(o)).toString("base64url");
const mkUser = u => { const p = b64({ ...u, exp: Date.now() + 7 * 864e5 }); return "u." + p + "." + sign("u" + p); };
const getUser = req => {
  const [k, p, h] = (req.get("Authorization") || "").replace("Bearer ", "").split(".");
  if (k !== "u" || !p || !h || !safeEq(h, sign("u" + p))) return null;
  try { const u = JSON.parse(Buffer.from(p, "base64url")); return u.exp > Date.now() ? u : null; } catch { return null; }
};
const needUser = (req, res, next) => (req.user = getUser(req)) ? next() : res.status(401).json({ error: "Mag-login muna gamit ang school account.", login: true });
const ownerOrAdmin = async (req, res, next) => {
  if (isAdmin(req)) return next();
  const u = getUser(req); if (!u) return res.status(401).json({ error: "Mag-login muna.", login: true });
  const { rows } = await pool.query("select owner from items where id=$1", [+req.params.id || 0]);
  rows[0]?.owner === u.e ? next() : res.status(403).json({ error: "Sa may-ari o admin lang ito." });
};

/* ---- API ---- */
app.get("/healthz", (_, res) => res.send("ok"));
app.get("/api/config", (_, res) => res.json({ clientId: CLIENT_ID, domains: DOMAINS }));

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

// Public list: walang contact at walang tamang sagot
app.get("/api/items", async (req, res) => {
  try {
    const { rows } = await pool.query(`select id::text as id, type, name, cat, place, date, descr as "desc",
      (img <> '') as "hasImg", (q <> '') as "hasQ", q, status, created,
      (coalesce(owner,'') <> '' and owner = $1) as mine
      from items order by created desc limit 300`, [getUser(req)?.e || ""]);
    res.json(rows);
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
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
      `insert into items(type,name,cat,place,date,descr,contact,q,a,img,status,created,owner)
       values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11,$12) returning id::text as id`,
      [type, name, clean(b.cat, 40), place, clean(b.date, 10), clean(b.desc, 300), contact,
       type === "found" ? clean(b.q, 120) : "", type === "found" ? clean(b.a, 120) : "", img, Date.now(), req.user.e]);
    res.json(rows[0]);
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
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
  } catch { res.status(500).json({ error: "Server error." }); }
});

/* ---- Admin ---- */
app.post("/api/admin/login", (req, res) => {
  if (!ADMIN) return res.status(503).json({ error: "Wala pang ADMIN_PASSWORD sa server." });
  if (limited("login:" + req.ip, 8, 600e3)) return res.status(429).json({ error: "Maraming try. Maghintay muna." });
  if (!safeEq(req.body?.password, ADMIN)) return res.status(401).json({ error: "Maling password." });
  res.json({ token: mkToken() });
});
app.patch("/api/items/:id/returned", ownerOrAdmin, async (req, res) => {
  await pool.query("update items set status='returned' where id=$1", [+req.params.id || 0]); res.json({ ok: true });
});
app.delete("/api/items/:id", ownerOrAdmin, async (req, res) => {
  await pool.query("delete from items where id=$1", [+req.params.id || 0]); res.json({ ok: true });
});

/* ---- QR Stickers ---- */
const mkCode = () => crypto.randomBytes(6).toString("base64url").replace(/[-_]/g, "x").slice(0, 8);
const baseUrl = req => process.env.PUBLIC_URL || `${req.protocol}://${req.get("host")}`;
app.get("/api/me/stickers", needUser, async (req, res) => {
  const { rows } = await pool.query("select code,label,contact,created from stickers where owner=$1 order by created desc", [req.user.e]);
  res.json(rows);
});
app.post("/api/stickers", needUser, async (req, res) => {
  const label = clean(req.body?.label, 60), contact = clean(req.body?.contact, 120);
  if (!label || !contact) return res.status(400).json({ error: "Lagyan ng pangalan ng gamit at contact." });
  const { rows: c } = await pool.query("select count(*)::int as n from stickers where owner=$1", [req.user.e]);
  if (c[0].n >= 30) return res.status(400).json({ error: "Hanggang 30 sticker lang kada tao." });
  const code = mkCode();
  await pool.query("insert into stickers(code,owner,owner_name,label,contact,created) values($1,$2,$3,$4,$5,$6)", [code, req.user.e, req.user.n, label, contact, Date.now()]);
  res.json({ code });
});
app.delete("/api/stickers/:code", needUser, async (req, res) => {
  await pool.query("delete from stickers where code=$1 and owner=$2", [req.params.code, req.user.e]); res.json({ ok: true });
});

const page = (title, body) => `<!doctype html><html lang="fil"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>
body{margin:0;font-family:system-ui,sans-serif;background:#f3f5fb;color:#1b2038;display:grid;place-items:center;min-height:100vh;padding:16px;box-sizing:border-box}
.c{background:#fff;border-radius:16px;padding:24px;max-width:420px;width:100%;text-align:center;border-top:6px solid #c4232b;box-shadow:0 4px 20px #0001}
.big{font-size:3rem}.ct{background:#eef1ff;border:2px dashed #2b3a9e;border-radius:12px;padding:14px;font-weight:700;font-size:1.1rem;word-break:break-word;margin:14px 0}
a.b{display:inline-block;background:#2b3a9e;color:#fff;text-decoration:none;padding:10px 18px;border-radius:10px;font-weight:600}
</style></head><body><div class="c">${body}</div></body></html>`;

// Ito ang bubukas kapag na-scan ng nakakita ang sticker
app.get("/s/:code", async (req, res) => {
  if (limited("scan:" + req.ip, 60, 600e3)) return res.status(429).send(page("Sandali", "<p>Maraming scan. Subukan ulit mamaya.</p>"));
  const { rows } = await pool.query("select label,contact,owner_name from stickers where code=$1", [req.params.code]);
  const s = rows[0];
  if (!s) return res.status(404).send(page("Wala", "<div class='big'>🤔</div><h2>Hindi mahanap ang sticker</h2><a class='b' href='/'>Lost &amp; Found</a>"));
  res.send(page("Nakita mo ang gamit ko", `<div class="big">🎒</div><h2>Salamat sa pagtulong!</h2><p>Ang <b>${esc(s.label)}</b> na ito ay pag-aari ni <b>${esc(String(s.owner_name).split(" ")[0])}</b>.</p><p>Paki-contact siya dito:</p><div class="ct">${esc(s.contact)}</div><p style="color:#667090;font-size:.85rem">Consolatrix College of Toledo City, Inc.</p>`));
});

// Printable sheet (6 sticker kada A4)
app.get("/sticker/:code", async (req, res) => {
  const { rows } = await pool.query("select label from stickers where code=$1", [req.params.code]);
  if (!rows[0]) return res.sendStatus(404);
  const svg = await QRCode.toString(`${baseUrl(req)}/s/${req.params.code}`, { type: "svg", margin: 0, color: { dark: "#1d2670", light: "#ffffff" } });
  const one = `<div class="s"><div class="h">NAWAWALA? I-SCAN AKO</div><div class="q">${svg}</div><div class="l">${esc(rows[0].label)}</div><div class="f"><img src="/logo.jpg" alt="">CCTC Lost &amp; Found</div></div>`;
  res.send(`<!doctype html><html lang="fil"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sticker - ${esc(rows[0].label)}</title><style>
@page{size:A4;margin:10mm}
body{margin:0;font-family:system-ui,sans-serif;background:#eee;text-align:center}
.bar{padding:12px}.bar button{background:#2b3a9e;color:#fff;border:0;border-radius:8px;padding:10px 18px;font:inherit;font-weight:600;cursor:pointer}
.sheet{display:grid;grid-template-columns:repeat(3,62mm);gap:6mm;justify-content:center;padding:6mm}
.s{width:62mm;border:.4mm dashed #888;border-radius:4mm;overflow:hidden;background:#fff;break-inside:avoid}
.h{background:#2b3a9e;color:#fff;padding:2mm;font-weight:800;font-size:3.6mm;border-bottom:1.2mm solid #c4232b}
.q{padding:3mm 6mm 1mm}.q svg{width:100%;height:auto;display:block}
.l{font-weight:700;font-size:3.8mm;padding:0 2mm}
.f{font-size:2.6mm;color:#555;padding:1mm 2mm 2.5mm;display:flex;gap:1.5mm;justify-content:center;align-items:center}.f img{width:5mm;height:5mm;border-radius:50%}
@media print{body{background:#fff}.bar{display:none}}
</style></head><body><div class="bar"><button onclick="print()">🖨️ I-print (6 sticker)</button><p>Gupitin sa dashed line, tapos idikit sa ID, tumbler, bag o laptop.</p></div><div class="sheet">${one.repeat(6)}</div></body></html>`);
});

app.use(express.static(path.join(__dirname, "public")));

/* ---- start ---- */
(async () => {
  await pool.query(`create table if not exists items(
    id serial primary key, type text not null, name text not null, cat text, place text, date text, descr text,
    contact text not null, q text default '', a text default '', img text default '', status text default 'open', created bigint)`);
  await pool.query("alter table items add column if not exists owner text");
  await pool.query(`create table if not exists stickers(code text primary key, owner text not null, owner_name text, label text not null, contact text not null, created bigint)`);
  const purge = () => pool.query("delete from items where created < $1", [Date.now() - EXPIRE_DAYS * 864e5]).catch(console.error);
  purge(); setInterval(() => { purge(); hits.clear(); }, 3600e3);
  app.listen(process.env.PORT || 3000, () => console.log("Running"));
})().catch(e => { console.error(e); process.exit(1); });
