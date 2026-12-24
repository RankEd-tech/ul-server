const express = require("express"), http = require("http"), { Server } = require("socket.io");
const app = express(), server = http.createServer(app), io = new Server(server);
app.use(express.static(__dirname + "/public"));
// ---------- accounts ----------
const crypto = require("crypto"), { promisify } = require("util"), { Pool } = require("pg");
const scrypt = promisify(crypto.scrypt);
const { DATABASE_URL, BREVO_API_KEY, MAIL_FROM, TEACHER_CODE, RENDER } = process.env;
if (!DATABASE_URL) throw new Error("Set the DATABASE_URL environment variable.");
const db = new Pool({ connectionString: DATABASE_URL });
db.on("error", e => console.error("Database connection dropped:", e.message));

const sha = s => crypto.createHash("sha256").update(s).digest("hex");
async function hashPw(pw, salt = crypto.randomBytes(16).toString("hex")) {
  return salt + ":" + (await scrypt(pw, salt, 64)).toString("hex");
}
const checkPw = async (pw, stored) =>
  crypto.timingSafeEqual(Buffer.from(await hashPw(pw, stored.split(":")[0])), Buffer.from(stored));

const hits = new Map(); // simple in-memory rate limit
function limited(key, max, ms) {
  const now = Date.now(), list = (hits.get(key) || []).filter(t => now - t < ms);
  list.push(now); hits.set(key, list);
  return list.length > max;
}

async function sendCode(email, code) {
  if (!BREVO_API_KEY && !RENDER) return console.log("Local test code for " + email + ": " + code);
  const r = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": BREVO_API_KEY, "content-type": "application/json" },
    body: JSON.stringify({
      sender: { name: "RankEd", email: MAIL_FROM },
      to: [{ email }],
      subject: "Your RankEd verification code",
      textContent: `Your RankEd code is ${code}. It expires in 10 minutes. If you did not ask for it, ignore this email.`
    })
  });
  if (!r.ok) throw new Error("Brevo " + r.status + ": " + await r.text());
}

async function newSession(u) {
  const token = crypto.randomBytes(32).toString("hex");
  await db.query("INSERT INTO sessions VALUES ($1,$2,now()+interval '30 days')", [sha(token), u.username]);
  return { token, username: u.username, role: u.role, profile: u.profile };
}
async function userFor(req) {
  const token = (req.get("authorization") || "").replace("Bearer ", "");
  const r = await db.query("SELECT u.* FROM sessions s JOIN users u USING (username) WHERE s.token=$1 AND s.expires>now()", [sha(token)]);
  return r.rows[0];
}

app.set("trust proxy", 1);
app.use("/api", express.json({ limit: "50kb" }));
const route = fn => (req, res) => fn(req, res, req.body || {}).catch(e => {
  console.error(e); res.status(500).json({ error: "Something went wrong. Please try again." });
});
const fail = (res, msg, status = 400) => res.status(status).json({ error: msg });
const reserved = ["ayla", "ben", "chen", "admin", "constructor", "prototype", "__proto__"];

app.post("/api/signup/start", route(async (req, res, b) => {
  const email = String(b.email || "").trim().toLowerCase();
  const username = String(b.username || "").trim().toLowerCase();
  const password = String(b.password || "");
  const role = b.role === "teacher" ? "teacher" : "student";
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail(res, "Enter a valid email address.");
  if (!/^[a-z0-9_]{3,20}$/.test(username) || reserved.includes(username)) return fail(res, "Choose another username: 3–20 letters, numbers or _.");
  if (password.length < 8 || password.length > 100) return fail(res, "Password must be 8–100 characters.");
  if (role === "teacher" && (!TEACHER_CODE || b.teacherCode !== TEACHER_CODE)) return fail(res, "That teacher code is not correct.");
  if (limited("send:" + req.ip, 30, 3600000)) return fail(res, "Too many codes requested. Try again later.", 429);
  const taken = await db.query("SELECT email FROM users WHERE email=$1 OR username=$2", [email, username]);
  if (taken.rowCount) return fail(res, taken.rows[0].email === email ? "That email already has an account." : "That username is taken.");

  const code = String(crypto.randomInt(100000, 1000000));
  // one pending code per email, with a 60 second wait before a resend
  const saved = await db.query(`INSERT INTO pending (email,username,pw,role,code,expires,sent,attempts)
    VALUES ($1,$2,$3,$4,$5,now()+interval '10 minutes',now(),0)
    ON CONFLICT (email) DO UPDATE SET username=$2,pw=$3,role=$4,code=$5,expires=now()+interval '10 minutes',sent=now(),attempts=0
    WHERE pending.sent < now()-interval '60 seconds'`,
    [email, username, await hashPw(password), role, sha(code)]);
  if (!saved.rowCount) return fail(res, "Wait a minute before asking for another code.", 429);
  try { await sendCode(email, code); }
  catch (e) {
    console.error(e.message);
    await db.query("DELETE FROM pending WHERE email=$1", [email]);
    return fail(res, "We could not send the email. Try again shortly.", 502);
  }
  res.json({ ok: true });
}));

app.post("/api/signup/verify", route(async (req, res, b) => {
  const email = String(b.email || "").trim().toLowerCase();
  const r = await db.query("UPDATE pending SET attempts=attempts+1 WHERE email=$1 AND attempts<5 AND expires>now() RETURNING *", [email]);
  const p = r.rows[0];
  if (!p) return fail(res, "That code has expired or had too many tries. Send a new one.");
  if (p.code !== sha(String(b.code || "").trim())) return fail(res, "Incorrect code.");
  const made = await db.query("INSERT INTO users (username,email,pw,role) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING *",
    [p.username, p.email, p.pw, p.role]);
  if (!made.rowCount) return fail(res, "That username or email was just taken.");
  await db.query("DELETE FROM pending WHERE email=$1", [email]);
  res.json(await newSession(made.rows[0]));
}));

app.post("/api/login", route(async (req, res, b) => {
  const id = String(b.id || "").trim().toLowerCase();
  if (limited("login:" + req.ip + ":" + id, 10, 900000)) return fail(res, "Too many tries. Wait 15 minutes.", 429);
  const u = (await db.query("SELECT * FROM users WHERE username=$1 OR email=$1", [id])).rows[0];
  if (!u || !await checkPw(String(b.password || ""), u.pw)) return fail(res, "Username or password is incorrect.", 401);
  res.json(await newSession(u));
}));

app.get("/api/me", route(async (req, res) => {
  const u = await userFor(req);
  if (!u) return fail(res, "Please log in again.", 401);
  res.json({ username: u.username, role: u.role, profile: u.profile });
}));
app.put("/api/profile", route(async (req, res, b) => {
  const u = await userFor(req);
  if (!u) return fail(res, "Please log in again.", 401);
  const { pw, role, ...profile } = b;
  await db.query("UPDATE users SET profile=$1 WHERE username=$2", [profile, u.username]);
  if (u.profile?.av !== profile.av || u.profile?.xp !== profile.xp) ping(...(await friendsOf(u.username)).filter(r => r.ok).map(r => r.username));
  res.json({ ok: true });
}));
app.post("/api/logout", route(async (req, res) => {
  await db.query("DELETE FROM sessions WHERE token=$1", [sha((req.get("authorization") || "").replace("Bearer ", ""))]);
  res.json({ ok: true });
}));

// ---------- friends ----------
const online = new Map(); // username -> number of open tabs
const social = io.of("/social");
const ping = (...names) => names.forEach(n => social.to("u:" + n).emit("friends"));
const clean = v => String(v || "").trim().toLowerCase();
const authed = fn => route(async (req, res, b) => {
  const u = await userFor(req);
  if (!u) return fail(res, "Please log in again.", 401);
  return fn(u, res, b);
});
const friendsOf = async name => (await db.query(
  `SELECT u.username, u.profile, f.ok, f.a FROM friends f
   JOIN users u ON u.username = CASE WHEN f.a=$1 THEN f.b ELSE f.a END
   WHERE f.a=$1 OR f.b=$1 ORDER BY u.username`, [name])).rows;

app.get("/api/friends", authed(async (u, res) => {
  const rows = await friendsOf(u.username);
  res.json({
    friends: rows.filter(r => r.ok).map(r => {
      const av = String(r.profile?.av || "🙁");
      return { username: r.username, xp: Number(r.profile?.xp) || 0, online: online.has(r.username),
        av: av.length <= 8 && !/[<>"'&]/.test(av) ? av : "🙁" };
    }),
    incoming: rows.filter(r => !r.ok && r.a !== u.username).map(r => r.username)
  });
}));
app.post("/api/friends", authed(async (u, res, b) => {
  const name = clean(b.username);
  if (limited("friend:" + u.username, 30, 3600000)) return fail(res, "Too many requests. Try again later.", 429);
  const t = (await db.query("SELECT username FROM users WHERE username=$1 AND role='student'", [name])).rows[0];
  if (u.role !== "student" || !t || name === u.username) return fail(res, "No student with that username.");
  const back = await db.query("UPDATE friends SET ok=true WHERE a=$1 AND b=$2", [name, u.username]);
  if (!back.rowCount) await db.query("INSERT INTO friends (a,b) VALUES ($1,$2) ON CONFLICT DO NOTHING", [u.username, name]);
  ping(u.username, name);
  res.json({ added: back.rowCount > 0 });
}));
app.post("/api/friends/respond", authed(async (u, res, b) => {
  const name = clean(b.username);
  if (b.accept) await db.query("UPDATE friends SET ok=true WHERE a=$1 AND b=$2", [name, u.username]);
  else await db.query("DELETE FROM friends WHERE (a=$1 AND b=$2) OR (a=$2 AND b=$1)", [name, u.username]);
  ping(u.username, name);
  res.json({ ok: true });
}));

social.use(async (socket, next) => {
  try {
    const r = await db.query("SELECT username FROM sessions WHERE token=$1 AND expires>now()", [sha(String(socket.handshake.auth.token || ""))]);
    if (!r.rows[0]) return next(new Error("login"));
    socket.data.name = r.rows[0].username; next();
  } catch (e) { next(new Error("server")); }
});
social.on("connection", async socket => {
  const me = socket.data.name;
  const tell = async () => { try { ping(...(await friendsOf(me)).filter(r => r.ok).map(r => r.username)); } catch (e) { console.error(e.message); } };
  socket.join("u:" + me); online.set(me, (online.get(me) || 0) + 1);
  socket.on("disconnect", () => {
    const n = online.get(me) - 1;
    n > 0 ? online.set(me, n) : online.delete(me); tell();
  });
  socket.on("invite", async (d, reply) => {
    if (typeof reply !== "function") return;
    try {
      const to = clean(d?.to), code = String(d?.code || "");
      if (!rooms.has(code) || !["ul", "con", "fac"].includes(d.game) || limited("inv:" + me, 30, 60000)) return reply(false);
      if (!online.has(to) || !(await friendsOf(me)).some(r => r.ok && r.username === to)) return reply(false);
      social.to("u:" + to).emit("invite", { from: me, code, game: d.game }); reply(true);
    } catch (e) { console.error(e.message); reply(false); }
  });
  tell();
});

const tables = `
CREATE TABLE IF NOT EXISTS users (username text PRIMARY KEY, email text UNIQUE NOT NULL, pw text NOT NULL, role text NOT NULL, profile jsonb);
CREATE TABLE IF NOT EXISTS pending (email text PRIMARY KEY, username text, pw text, role text, code text, expires timestamptz, sent timestamptz, attempts int);
CREATE TABLE IF NOT EXISTS sessions (token text PRIMARY KEY, username text REFERENCES users ON DELETE CASCADE, expires timestamptz);
CREATE TABLE IF NOT EXISTS friends (a text REFERENCES users ON DELETE CASCADE, b text REFERENCES users ON DELETE CASCADE, ok boolean NOT NULL DEFAULT false, PRIMARY KEY (a,b));`;
// ---------- online play (unchanged) ----------
const rooms = new Map(); // code -> Map(socket id -> slot)
io.on("connection", socket => {
  let code = null;
  socket.on("join", (want, reply) => {
    if (code || typeof reply !== "function") return;
    let c = typeof want === "string" ? want.trim().toUpperCase() : "";
    if (!c) { do c = Math.random().toString(36).slice(2, 6).toUpperCase(); while (c.length < 4 || rooms.has(c)); rooms.set(c, new Map()); }
    const room = rooms.get(c);
    if (!room) return reply({ error: "No room with that code." });
    if (room.size >= 10) return reply({ error: "That room is full." });
    let slot = 0; while ([...room.values()].includes(slot)) slot++;
    room.set(socket.id, slot); code = c; socket.join(c); reply({ code, slot });
  });
  socket.on("msg", d => {
    if (code && d && typeof d === "object") socket.to(code).emit("msg", { ...d, from: rooms.get(code).get(socket.id) });
  });
  socket.on("disconnect", () => {
    const room = rooms.get(code); if (!room) return;
    const slot = room.get(socket.id); room.delete(socket.id); socket.to(code).emit("gone", slot);
    if (slot === 0) rooms.delete(code);
    if (!room.size) rooms.delete(code);
  });
});
db.query(tables).then(() => server.listen(process.env.PORT || 3000, () => console.log("Open http://localhost:3000")))
  .catch(e => { console.error("Could not reach the database:", e.message); process.exit(1); });
