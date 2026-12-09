
const express = require("express"), { Pool } = require("pg"), crypto = require("crypto"), path = require("path");
const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "400kb" }));

const DB_URL = process.env.DATABASE_URL;
if (!DB_URL) { console.error("Missing DATABASE_URL"); process.exit(1); }
const pool = new Pool({ connectionString: DB_URL, ssl: /localhost|127\.0\.0\.1/.test(DB_URL) ? false : { rejectUnauthorized: false } });
const ADMIN = process.env.ADMIN_PASSWORD || "";
const SECRET = process.env.TOKEN_SECRET || ADMIN || "change-me";
const EXPIRE_DAYS = +process.env.EXPIRE_DAYS || 60;

/* ---- helpers ------ */
const hits = new Map();
const limited = (key, max, ms) => { const n = Date.now(), a = (hits.get(key) || []).filter(t => n - t < ms); a.push(n); hits.set(key, a); return a.length > max; };
const sign = s => crypto.createHmac("sha256", SECRET).update(s).digest("hex");
const mkToken = () => { const e = Date.now() + 12 * 3600e3; return e + "." + sign(String(e)); };
const safeEq = (a, b) => { const x = crypto.createHash("sha256").update(String(a)).digest(), y = crypto.createHash("sha256").update(String(b)).digest(); return crypto.timingSafeEqual(x, y); };
const isAdmin = req => { const [e, h] = (req.get("Authorization") || "").replace("Bearer ", "").split("."); return !!(e && h && Date.now() < +e && safeEq(h, sign(e))); };
const needAdmin = (req, res, next) => isAdmin(req) ? next() : res.status(401).json({ error: "Admin lang ang pwede dito." });
const clean = (s, n) => String(s ?? "").trim().slice(0, n);
const norm = s => String(s ?? "").trim().toLowerCase();

/* ---- API ---- */
app.get("/healthz", (_, res) => res.send("ok"));

// Public list: walang contact at walang tamang sagot
app.get("/api/items", async (_, res) => {
  try {
    const { rows } = await pool.query(`select id::text as id, type, name, cat, place, date, descr as "desc",
      (img <> '') as "hasImg", (q <> '') as "hasQ", q, status, created
      from items order by created desc limit 300`);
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

app.post("/api/items", async (req, res) => {
  if (limited("post:" + req.ip, 10, 3600e3)) return res.status(429).json({ error: "Sobra na ang post mo. Subukan ulit mamaya." });
  const b = req.body || {};
  const type = b.type === "found" ? "found" : b.type === "lost" ? "lost" : null;
  const name = clean(b.name, 80), place = clean(b.place, 80), contact = clean(b.contact, 120);
  if (!type || !name || !place || !contact) return res.status(400).json({ error: "Kulang ang detalye (pangalan, lugar, contact)." });
  const img = typeof b.img === "string" && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.img) && b.img.length < 300000 ? b.img : "";
  try {
    const { rows } = await pool.query(
      `insert into items(type,name,cat,place,date,descr,contact,q,a,img,status,created)
       values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11) returning id::text as id`,
      [type, name, clean(b.cat, 40), place, clean(b.date, 10), clean(b.desc, 300), contact,
       type === "found" ? clean(b.q, 120) : "", type === "found" ? clean(b.a, 120) : "", img, Date.now()]);
    res.json(rows[0]);
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

// Verification at contact reveal — sa server nangyayari
app.post("/api/items/:id/claim", async (req, res) => {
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
app.patch("/api/items/:id/returned", needAdmin, async (req, res) => {
  await pool.query("update items set status='returned' where id=$1", [+req.params.id || 0]); res.json({ ok: true });
});
app.delete("/api/items/:id", needAdmin, async (req, res) => {
  await pool.query("delete from items where id=$1", [+req.params.id || 0]); res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, "public")));

/* ---- start ---- */
(async () => {
  await pool.query(`create table if not exists items(
    id serial primary key, type text not null, name text not null, cat text, place text, date text, descr text,
    contact text not null, q text default '', a text default '', img text default '', status text default 'open', created bigint)`);
  const purge = () => pool.query("delete from items where created < $1", [Date.now() - EXPIRE_DAYS * 864e5]).catch(console.error);
  purge(); setInterval(() => { purge(); hits.clear(); }, 3600e3);
  app.listen(process.env.PORT || 3000, () => console.log("Running"));
})().catch(e => { console.error(e); process.exit(1); });

        
