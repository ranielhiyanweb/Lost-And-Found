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

/* ---- helpers ---- */
const hits = new Map();
const limited = (key, max, ms) => { const n = Date.now(), a = (hits.get(key) || []).filter(t => n - t < ms); a.push(n); hits.set(key, a); return a.length > max; };
const sign = s => crypto.createHmac("sha256", SECRET).update(s).digest("hex");
const safeEq = (a, b) => { const x = crypto.createHash("sha256").update(String(a)).digest(), y = crypto.createHash("sha256").update(String(b)).digest(); return crypto.timingSafeEqual(x, y); };
const clean = (s, n) => String(s ?? "").trim().slice(0, n);
const norm = s => String(s ?? "").trim().toLowerCase();
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// Token: base64url("kind:id:expiry").signature   (kind a = admin, u = student)
const mkToken = (kind, id = "") => {
  const e = Date.now() + (kind === "a" ? 12 * 3600e3 : 30 * 864e5), p = `${kind}:${id}:${e}`;
  return Buffer.from(p).toString("base64url") + "." + sign(p);
};
const who = req => {
  try {
    const [b, h] = (req.get("Authorization") || "").replace("Bearer ", "").split(".");
    const p = Buffer.from(b || "", "base64url").toString();
    if (!h || !safeEq(h, sign(p))) return null;
    const [k, id, e] = p.split(":");
    if (Date.now() > +e) return null;
    return k === "a" ? { admin: true } : { uid: +id };
  } catch { return null; }
};
const needAdmin = (req, res, next) => who(req)?.admin ? next() : res.status(401).json({ error: "Admin lang ang pwede dito." });
const needUser = (req, res, next) => { const m = who(req); if (!m?.uid) return res.status(401).json({ error: "Mag-login muna." }); req.uid = m.uid; next(); };

const hashPw = p => { const s = crypto.randomBytes(16).toString("hex"); return s + ":" + crypto.scryptSync(p, s, 32).toString("hex"); };
const checkPw = (p, h) => { const [s, x] = String(h).split(":"); return safeEq(crypto.scryptSync(String(p), s, 32).toString("hex"), x); };
const userOut = u => ({ id: u.id, sid: u.sid, name: u.name });

/* ---- API ---- */
app.get("/healthz", (_, res) => res.send("ok"));

/* ---- Student accounts ---- */
app.post("/api/register", async (req, res) => {
  if (limited("reg:" + req.ip, 10, 3600e3)) return res.status(429).json({ error: "Maraming try. Subukan ulit mamaya." });
  const sid = clean(req.body?.sid, 20).toUpperCase(), name = clean(req.body?.name, 60), pw = String(req.body?.password ?? "");
  if (!/^[A-Z0-9-]{3,20}$/.test(sid)) return res.status(400).json({ error: "Maling Student ID (letters, numbers, dash lang)." });
  if (name.length < 2) return res.status(400).json({ error: "Ilagay ang pangalan." });
  if (pw.length < 6 || pw.length > 100) return res.status(400).json({ error: "Password: 6 characters pataas." });
  try {
    const { rows } = await pool.query("insert into users(sid,name,pw,created) values($1,$2,$3,$4) returning id,sid,name", [sid, name, hashPw(pw), Date.now()]);
    res.json({ token: mkToken("u", rows[0].id), user: userOut(rows[0]) });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "Naka-register na ang ID number na ito. Mag-login na lang." });
    console.error(e); res.status(500).json({ error: "Server error." });
  }
});

app.post("/api/login", async (req, res) => {
  if (limited("ulogin:" + req.ip, 15, 600e3)) return res.status(429).json({ error: "Maraming try. Maghintay muna." });
  try {
    const { rows } = await pool.query("select id,sid,name,pw from users where sid=$1", [clean(req.body?.sid, 20).toUpperCase()]);
    if (!rows[0] || !checkPw(req.body?.password, rows[0].pw)) return res.status(401).json({ error: "Mali ang ID o password." });
    res.json({ token: mkToken("u", rows[0].id), user: userOut(rows[0]) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

/* ---- Items ---- */
// Public list: walang contact at walang tamang sagot
app.get("/api/items", async (req, res) => {
  try {
    const uid = who(req)?.uid || 0;
    const { rows } = await pool.query(`select id::text as id, type, name, cat, place, date, descr as "desc",
      (img <> '') as "hasImg", (q <> '') as "hasQ", q, status, created, (owner = $1) as mine
      from items order by (status='returned'), created desc limit 300`, [uid]);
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
  if (limited("post:" + req.uid, 10, 3600e3)) return res.status(429).json({ error: "Sobra na ang post mo. Subukan ulit mamaya." });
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
       type === "found" ? clean(b.q, 120) : "", type === "found" ? clean(b.a, 120) : "", img, Date.now(), req.uid]);
    res.json(rows[0]);
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

// Verification at contact reveal — sa server nangyayari (kailangan naka-login)
app.post("/api/items/:id/claim", needUser, async (req, res) => {
  if (limited("claim:" + req.uid, 30, 600e3)) return res.status(429).json({ error: "Masyadong maraming try. Maghintay muna ng ilang minuto." });
  try {
    const { rows } = await pool.query("select type,q,a,contact,status from items where id=$1", [+req.params.id || 0]);
    const it = rows[0];
    if (!it || it.status === "returned") return res.status(404).json({ error: "Wala na ang post na ito." });
    if (it.type === "found" && it.q) {
      if (limited(`ans:${req.uid}:${req.params.id}`, 5, 600e3)) return res.status(429).json({ error: "5 tries lang kada 10 minuto." });
      if (norm(req.body?.answer) !== norm(it.a)) return res.status(403).json({ error: "Mali ang sagot. Subukan ulit." });
    }
    res.json({ contact: it.contact });
  } catch { res.status(500).json({ error: "Server error." }); }
});

// Mark as returned: ang nag-post (may-ari ng post) O admin
app.patch("/api/items/:id/returned", async (req, res) => {
  const me = who(req);
  if (!me) return res.status(401).json({ error: "Mag-login muna." });
  try {
    const r = await pool.query("update items set status='returned' where id=$1 and ($2::boolean or owner=$3) returning id",
      [+req.params.id || 0, !!me.admin, me.uid || 0]);
    if (!r.rowCount) return res.status(403).json({ error: "Ang nag-post lang ang pwedeng mag-mark nito." });
    res.json({ ok: true });
  } catch { res.status(500).json({ error: "Server error." }); }
});

/* ---- QR Stickers ---- */
app.get("/api/stickers", needUser, async (req, res) => {
  const { rows } = await pool.query("select code,label,created from stickers where owner=$1 order by created desc", [req.uid]);
  res.json(rows);
});
app.post("/api/stickers", needUser, async (req, res) => {
  const label = clean(req.body?.label, 60);
  if (!label) return res.status(400).json({ error: "Lagyan ng pangalan ang sticker (hal. Blue tumbler)." });
  const c = await pool.query("select count(*)::int n from stickers where owner=$1", [req.uid]);
  if (c.rows[0].n >= 20) return res.status(400).json({ error: "Max 20 stickers." });
  const code = crypto.randomBytes(6).toString("base64url");
  await pool.query("insert into stickers(code,owner,label,created) values($1,$2,$3,$4)", [code, req.uid, label, Date.now()]);
  res.json({ code, label });
});
app.delete("/api/stickers/:code", needUser, async (req, res) => {
  await pool.query("delete from stickers where code=$1 and owner=$2", [req.params.code, req.uid]);
  res.json({ ok: true });
});
app.get("/api/messages", needUser, async (req, res) => {
  const { rows } = await pool.query(`select m.id, s.label, m.note, m.place, m.contact, m.created from messages m
    join stickers s on s.code=m.code where s.owner=$1 order by m.created desc limit 50`, [req.uid]);
  res.json(rows);
});

// Public scan page (walang login; hindi ipinapakita ang contact ng may-ari)
const page = (title, body) => `<!DOCTYPE html><html lang="fil"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;background:#f3f5fb;color:#1b2038;margin:0;padding:18px}main{max-width:440px;margin:0 auto;background:#fff;border-radius:16px;padding:20px;border-top:5px solid #c4232b}
input,textarea{font:inherit;width:100%;box-sizing:border-box;padding:10px;border:1px solid #dde2f0;border-radius:10px;margin:4px 0 10px}button{font:inherit;font-weight:600;border:0;border-radius:10px;padding:12px 18px;background:#2b3a9e;color:#fff;width:100%}
h1{font-size:1.3rem;margin-top:0}label{font-size:.85rem;font-weight:600}.ok{color:#1e8a4c;font-weight:600}.err{color:#c4232b}</style></head><body><main>${body}</main></body></html>`;

app.get("/s/:code", async (req, res) => {
  const code = clean(req.params.code, 20);
  const { rows } = await pool.query("select s.label,u.name from stickers s join users u on u.id=s.owner where s.code=$1", [code]);
  if (!rows[0]) return res.status(404).send(page("Hindi nakita", "<h1>Hindi valid ang sticker</h1><p>Baka nabura na ng may-ari.</p>"));
  const first = rows[0].name.split(" ")[0];
  res.send(page("Nakita mo ba ito?", `<h1>Salamat sa pagtulong! 🙏</h1>
<p>Pag-aari ito ni <b>${esc(first)}</b> ng CCTC: <b>${esc(rows[0].label)}</b>.</p>
<p>Iwan ang contact mo para maipaalam sa kanya. Hindi ipinapakita ang contact info ng may-ari.</p>
<label>Saan mo nakita?</label><input id="p" maxlength="80" placeholder="hal. Canteen">
<label>Contact mo (FB / number) *</label><input id="c" maxlength="120">
<label>Mensahe (optional)</label><textarea id="n" rows="2" maxlength="300"></textarea>
<button id="go">Ipadala</button><p id="m"></p>
<script>go.onclick=async()=>{const r=await fetch("/api/stickers/${esc(code)}/found",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({place:p.value,contact:c.value,note:n.value})});const j=await r.json().catch(()=>({}));m.className=r.ok?"ok":"err";m.textContent=r.ok?"Naipadala na! Salamat 💙":(j.error||"May error.");if(r.ok)go.disabled=true}</script>`));
});
app.post("/api/stickers/:code/found", async (req, res) => {
  if (limited("scan:" + req.ip, 10, 3600e3)) return res.status(429).json({ error: "Sobra na ang try. Subukan ulit mamaya." });
  const contact = clean(req.body?.contact, 120);
  if (!contact) return res.status(400).json({ error: "Ilagay ang contact mo." });
  const s = await pool.query("select owner from stickers where code=$1", [clean(req.params.code, 20)]);
  if (!s.rows[0]) return res.status(404).json({ error: "Hindi valid ang sticker." });
  await pool.query("insert into messages(code,owner,note,contact,place,created) values($1,$2,$3,$4,$5,$6)",
    [clean(req.params.code, 20), s.rows[0].owner, clean(req.body?.note, 300), contact, clean(req.body?.place, 80), Date.now()]);
  res.json({ ok: true });
});

/* ---- Admin ---- */
app.post("/api/admin/login", (req, res) => {
  if (!ADMIN) return res.status(503).json({ error: "Wala pang ADMIN_PASSWORD sa server." });
  if (limited("login:" + req.ip, 8, 600e3)) return res.status(429).json({ error: "Maraming try. Maghintay muna." });
  if (!safeEq(req.body?.password, ADMIN)) return res.status(401).json({ error: "Maling password." });
  res.json({ token: mkToken("a") });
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
  await pool.query("alter table items add column if not exists owner int");
  await pool.query(`create table if not exists users(
    id serial primary key, sid text unique not null, name text not null, pw text not null, created bigint)`);
  await pool.query(`create table if not exists stickers(
    code text primary key, owner int not null, label text not null, created bigint)`);
  await pool.query(`create table if not exists messages(
    id serial primary key, code text not null, owner int, note text, contact text, place text, created bigint)`);
  const purge = () => Promise.all([
    pool.query("delete from items where created < $1", [Date.now() - EXPIRE_DAYS * 864e5]),
    pool.query("delete from messages where created < $1", [Date.now() - EXPIRE_DAYS * 864e5])
  ]).catch(console.error);
  purge(); setInterval(() => { purge(); hits.clear(); }, 3600e3);
  app.listen(process.env.PORT || 3000, () => console.log("Running"));
})().catch(e => { console.error(e); process.exit(1); });
