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
app.use("/api/firm/task", express.json({ limit: "600kb" }));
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
  res.json({ username: u.username, email: u.email, role: u.role, profile: u.profile });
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

// ---------- firms ----------
const newCode = p => p + "-" + crypto.randomBytes(4).toString("hex").toUpperCase();
const label = v => String(v || "").trim().slice(0, 40);
const rows = async (sql, args) => (await db.query(sql, args)).rows;
const member = async (u, firm) => (await rows("SELECT * FROM members WHERE username=$1 AND firm=$2", [u.username, Number(firm) || 0]))[0];
const pingFirm = async firm => (await rows("SELECT username FROM members WHERE firm=$1", [firm])).forEach(r => social.to("u:" + r.username).emit("firm"));
const TODAY = "(created AT TIME ZONE 'Asia/Singapore')::date = (now() AT TIME ZONE 'Asia/Singapore')::date";
const addDept = (firm, name) => db.query("INSERT INTO depts (firm,name,code) VALUES ($1,$2,$3)", [firm, name, newCode("D")]);

app.get("/api/firm", authed(async (u, res) => {
  const teacher = u.role === "teacher";
  const firms = await rows("SELECT f.*, m.dept FROM members m JOIN firms f ON f.id=m.firm WHERE m.username=$1 ORDER BY f.id", [u.username]);
  const f = firms.find(x => x.id === Number(res.req.query.id)) || firms[0];
  if (!f) return res.json({ firms: [], unread: 0 });
  const depts = await rows("SELECT id,name,code FROM depts WHERE firm=$1 ORDER BY id", [f.id]);
  const desks = await rows("SELECT m.dept, u.username, u.profile->>'av' AS av FROM members m JOIN users u USING (username) WHERE m.firm=$1 AND m.dept IS NOT NULL ORDER BY u.username", [f.id]);
  const tasks = await rows(`SELECT t.id,t.dept,t.author,t.question,t.image IS NOT NULL AS pic,a.answer FROM tasks t
    LEFT JOIN answers a ON a.task=t.id AND a.username=$2
    WHERE t.firm=$1 AND ($3 OR t.dept IS NULL OR t.dept=$4) ORDER BY t.id DESC LIMIT 40`, [f.id, u.username, teacher, f.dept]);
  if (teacher) {
    const all = await rows("SELECT a.task,a.username,a.answer FROM answers a JOIN tasks t ON t.id=a.task WHERE t.firm=$1", [f.id]);
    tasks.forEach(t => t.answers = all.filter(a => a.task === t.id));
  }
  const used = (await rows(`SELECT count(*)::int AS n FROM tasks WHERE firm=$1 AND author=$2 AND ${TODAY}`, [f.id, u.username]))[0].n;
  res.json({
    firms: firms.map(x => ({ id: x.id, name: x.name })), id: f.id, name: f.name, dept: f.dept,
    code: teacher ? f.code : undefined, left: 3 - used, tasks,
    unread: teacher ? 0 : tasks.filter(t => t.answer === null).length,
    depts: depts.map(d => ({ id: d.id, name: d.name, code: teacher ? d.code : undefined,
      desks: desks.filter(x => x.dept === d.id).map(x => ({ username: x.username, av: /^[^<>"'&]{1,8}$/.test(x.av) ? x.av : "🙁" })) }))
  });
}));
app.post("/api/firm/create", authed(async (u, res, b) => {
  const name = label(b.name), list = (Array.isArray(b.depts) ? b.depts : []).map(label).filter(Boolean);
  if (u.role !== "teacher") return fail(res, "Only teachers can create a Firm.", 403);
  if (!name || !list.length) return fail(res, "Name your Firm and at least one Department.");
  if (list.length > 50 || limited("firm:" + u.username, 10, 3600000)) return fail(res, "That is too many. Try fewer, or wait a while.");
  const id = (await rows("INSERT INTO firms (name,code) VALUES ($1,$2) RETURNING id", [name, newCode("F")]))[0].id;
  for (const d of list) await addDept(id, d);
  await db.query("INSERT INTO members (username,firm) VALUES ($1,$2)", [u.username, id]);
  res.json({ id });
}));
app.post("/api/firm/dept", authed(async (u, res, b) => {
  const name = label(b.name);
  if (u.role !== "teacher" || !name || !await member(u, b.firm)) return fail(res, "Could not add that Department.");
  await addDept(Number(b.firm), name); pingFirm(Number(b.firm));
  res.json({ id: Number(b.firm) });
}));
app.post("/api/firm/join", authed(async (u, res, b) => {
  const code = String(b.code || "").trim().toUpperCase(), teacher = u.role === "teacher";
  if (limited("join:" + u.username, 10, 900000)) return fail(res, "Too many tries. Wait 15 minutes.", 429);
  const hit = (await rows(teacher ? "SELECT id AS firm, NULL AS dept FROM firms WHERE code=$1" : "SELECT firm, id AS dept FROM depts WHERE code=$1", [code]))[0];
  if (!hit) return fail(res, teacher ? "No Firm has that code." : "No Department has that code.");
  // a student has one desk, so joining again moves it
  if (!teacher) await db.query("DELETE FROM members WHERE username=$1", [u.username]);
  await db.query("INSERT INTO members (username,firm,dept) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", [u.username, hit.firm, hit.dept]);
  pingFirm(hit.firm);
  res.json({ id: hit.firm });
}));
app.post("/api/firm/task", authed(async (u, res, b) => {
  const firm = Number(b.firm), dept = Number(b.dept) || null;
  const question = String(b.question || "").trim().slice(0, 1000), image = String(b.image || "") || null;
  if (u.role !== "teacher" || !await member(u, firm)) return fail(res, "You are not a teacher in this Firm.", 403);
  if (!question && !image) return fail(res, "Write a question or add an image.");
  if (image && (image.length > 500000 || !/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(image))) return fail(res, "That image is too large or not supported.");
  if (dept && !(await rows("SELECT 1 FROM depts WHERE id=$1 AND firm=$2", [dept, firm])).length) return fail(res, "No such Department.");
  const made = await db.query(`INSERT INTO tasks (firm,dept,author,question,image) SELECT $1::int,$2::int,$3::text,$4::text,$5::text
    WHERE (SELECT count(*) FROM tasks WHERE firm=$1 AND author=$3 AND ${TODAY}) < 3`, [firm, dept, u.username, question, image]);
  if (!made.rowCount) return fail(res, "You have given 3 tasks today. Try again tomorrow.", 429);
  pingFirm(firm);
  res.json({ id: firm });
}));
const taskFor = async (u, id) => (await rows(`SELECT t.* FROM tasks t JOIN members m ON m.firm=t.firm AND m.username=$1
  WHERE t.id=$2 AND ($3 OR t.dept IS NULL OR t.dept=m.dept)`, [u.username, Number(id) || 0, u.role === "teacher"]))[0];
app.get("/api/firm/image/:id", authed(async (u, res) => {
  const t = await taskFor(u, res.req.params.id);
  if (!t) return fail(res, "Task not found.", 404);
  res.json({ image: t.image });
}));
app.post("/api/firm/answer", authed(async (u, res, b) => {
  const t = await taskFor(u, b.task), answer = String(b.answer || "").trim().slice(0, 2000);
  if (u.role !== "student" || !t || !answer) return fail(res, "Write an answer first.");
  await db.query("INSERT INTO answers (task,username,answer) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", [t.id, u.username, answer]);
  pingFirm(t.firm);
  res.json({ id: t.firm });
}));

// ---------- password change by emailed code ----------
app.post("/api/password/start", route(async (req, res, b) => {
  const id = String(b.id || "").trim().toLowerCase();
  if (!id) return fail(res, "Enter your username or email.");
  if (limited("pwip:" + req.ip, 30, 3600000)) return fail(res, "Too many codes requested. Try again later.", 429);
  const u = (await db.query("SELECT username,email FROM users WHERE username=$1 OR email=$1", [id])).rows[0];
  // same reply whether or not the account exists
  if (u && !limited("pw:" + u.username, 5, 3600000)) {
    const code = String(crypto.randomInt(100000, 1000000));
    const saved = await db.query(`INSERT INTO resets (username,code,expires,sent,attempts) VALUES ($1,$2,now()+interval '10 minutes',now(),0)
      ON CONFLICT (username) DO UPDATE SET code=$2,expires=now()+interval '10 minutes',sent=now(),attempts=0
      WHERE resets.sent < now()-interval '60 seconds'`, [u.username, sha(code)]);
    if (saved.rowCount) sendCode(u.email, code).catch(e => console.error(e.message));
  }
  res.json({ ok: true });
}));
app.post("/api/password/finish", route(async (req, res, b) => {
  const id = String(b.id || "").trim().toLowerCase(), password = String(b.password || "");
  if (password.length < 8 || password.length > 100) return fail(res, "Password must be 8–100 characters.");
  const r = await db.query(`UPDATE resets SET attempts=attempts+1 WHERE username=(SELECT username FROM users WHERE username=$1 OR email=$1)
    AND attempts<5 AND expires>now() RETURNING *`, [id]);
  const p = r.rows[0];
  if (!p || p.code !== sha(String(b.code || "").trim())) return fail(res, "That code is wrong or has expired.");
  const used = await db.query("DELETE FROM resets WHERE username=$1 AND code=$2", [p.username, p.code]);
  if (!used.rowCount) return fail(res, "That code has already been used.");
  const u = (await db.query("UPDATE users SET pw=$1 WHERE username=$2 RETURNING *", [await hashPw(password), p.username])).rows[0];
  // sign out every other device
  await db.query("DELETE FROM sessions WHERE username=$1", [u.username]);
  social.in("u:" + u.username).disconnectSockets();
  res.json(await newSession(u));
}));

// ---------- firm quests ----------
const MODES = ["conq", "math", "ul"], lastTick = new Map();
app.get("/api/quests", authed(async (u, res) => {
  const firms = await rows("SELECT f.id,f.name FROM members m JOIN firms f ON f.id=m.firm WHERE m.username=$1 ORDER BY f.id", [u.username]);
  const f = firms.find(x => x.id === Number(res.req.query.firm)) || firms[0];
  if (!f) return res.json({ firms: [], list: [] });
  const list = await rows(`SELECT q.id,q.period,q.mode,q.minutes,q.author,
    COALESCE((SELECT seconds FROM quest_time WHERE quest=q.id AND username=$2),0) AS seconds,
    (SELECT count(*)::int FROM quest_time t JOIN members m ON m.username=t.username AND m.firm=q.firm WHERE t.quest=q.id AND t.seconds>=q.minutes*60) AS done
    FROM quests q WHERE q.firm=$1 AND q.expires>now() ORDER BY q.id DESC`, [f.id, u.username]);
  const total = (await rows("SELECT count(*)::int AS n FROM members WHERE firm=$1 AND dept IS NOT NULL", [f.id]))[0].n;
  res.json({ firms, firm: f.id, total, list });
}));
app.post("/api/quests", authed(async (u, res, b) => {
  const firm = Number(b.firm), minutes = Number(b.minutes), weekly = b.period === "weekly";
  if (u.role !== "teacher" || !await member(u, firm)) return fail(res, "You are not a teacher in this Firm.", 403);
  if (!MODES.includes(b.mode) || !Number.isInteger(minutes) || minutes < 1 || minutes > 300) return fail(res, "Choose a game and 1–300 minutes.");
  if ((await rows("SELECT count(*)::int AS n FROM quests WHERE firm=$1 AND expires>now()", [firm]))[0].n >= 10) return fail(res, "This Firm already has 10 active quests.");
  const end = weekly ? "now() + interval '7 days'"
    : "(date_trunc('day', now() AT TIME ZONE 'Asia/Singapore') + interval '1 day') AT TIME ZONE 'Asia/Singapore'";
  await db.query(`INSERT INTO quests (firm,author,period,mode,minutes,expires) VALUES ($1,$2,$3,$4,$5,${end})`, [firm, u.username, weekly ? "weekly" : "daily", b.mode, minutes]);
  pingFirm(firm);
  res.json({ ok: true });
}));
app.post("/api/quests/delete", authed(async (u, res, b) => {
  const q = (await rows("SELECT firm FROM quests WHERE id=$1", [Number(b.id) || 0]))[0];
  if (!q || u.role !== "teacher" || !await member(u, q.firm)) return fail(res, "Could not remove that quest.", 403);
  await db.query("DELETE FROM quests WHERE id=$1", [Number(b.id)]);
  pingFirm(q.firm);
  res.json({ ok: true });
}));
app.post("/api/quests/tick", authed(async (u, res, b) => {
  if (u.role !== "student" || !MODES.includes(b.mode)) return res.json({ ok: false });
  // the server decides how much time counts, so extra requests add nothing
  const now = Date.now(), add = Math.min(15, Math.round((now - (lastTick.get(u.username) || now - 15000)) / 1000));
  if (add > 0) {
    lastTick.set(u.username, now);
    await db.query(`INSERT INTO quest_time (quest,username,seconds) SELECT q.id,$1::text,$2::int FROM quests q
      JOIN members m ON m.firm=q.firm AND m.username=$1 WHERE q.mode=$3 AND q.expires>now()
      ON CONFLICT (quest,username) DO UPDATE SET seconds=quest_time.seconds+$2::int`, [u.username, add, b.mode]);
  }
  res.json({ ok: true });
}));

// ---------- direct messages (friends only) ----------
const areFriends = async (a, b) => (await friendsOf(a)).some(r => r.ok && r.username === b);
app.get("/api/dm/unread", authed(async (u, res) => {
  const list = await rows(`SELECT m.sender, count(*)::int AS n FROM messages m JOIN friends f ON f.ok AND ((f.a=m.sender AND f.b=m.recipient) OR (f.b=m.sender AND f.a=m.recipient))
    WHERE m.recipient=$1 AND NOT m.seen GROUP BY m.sender`, [u.username]);
  res.json({ unread: Object.fromEntries(list.map(r => [r.sender, r.n])) });
}));
app.get("/api/dm/with/:name", authed(async (u, res) => {
  const name = clean(res.req.params.name);
  if (!await areFriends(u.username, name)) return fail(res, "You can only message friends.", 403);
  await db.query("UPDATE messages SET seen=true WHERE sender=$1 AND recipient=$2", [name, u.username]);
  const list = await rows("SELECT sender,body FROM messages WHERE (sender=$1 AND recipient=$2) OR (sender=$2 AND recipient=$1) ORDER BY id DESC LIMIT 50", [u.username, name]);
  res.json({ list: list.reverse() });
}));
app.post("/api/dm", authed(async (u, res, b) => {
  const to = clean(b.to), body = String(b.text || "").trim().slice(0, 300);
  if (!body) return fail(res, "Write a message first.");
  if (limited("dm:" + u.username, 20, 30000)) return fail(res, "Slow down a little.", 429);
  if (!await areFriends(u.username, to)) return fail(res, "You can only message friends.", 403);
  await db.query("INSERT INTO messages (sender,recipient,body) VALUES ($1,$2,$3)", [u.username, to, body]);
  social.to("u:" + to).to("u:" + u.username).emit("dm", { from: u.username, to });
  res.json({ ok: true });
}));

const tables = `
CREATE TABLE IF NOT EXISTS users (username text PRIMARY KEY, email text UNIQUE NOT NULL, pw text NOT NULL, role text NOT NULL, profile jsonb);
CREATE TABLE IF NOT EXISTS pending (email text PRIMARY KEY, username text, pw text, role text, code text, expires timestamptz, sent timestamptz, attempts int);
CREATE TABLE IF NOT EXISTS sessions (token text PRIMARY KEY, username text REFERENCES users ON DELETE CASCADE, expires timestamptz);
CREATE TABLE IF NOT EXISTS friends (a text REFERENCES users ON DELETE CASCADE, b text REFERENCES users ON DELETE CASCADE, ok boolean NOT NULL DEFAULT false, PRIMARY KEY (a,b));
CREATE TABLE IF NOT EXISTS firms (id serial PRIMARY KEY, name text, code text UNIQUE);
CREATE TABLE IF NOT EXISTS depts (id serial PRIMARY KEY, firm int REFERENCES firms ON DELETE CASCADE, name text, code text UNIQUE);
CREATE TABLE IF NOT EXISTS members (username text REFERENCES users ON DELETE CASCADE, firm int REFERENCES firms ON DELETE CASCADE, dept int REFERENCES depts ON DELETE CASCADE, PRIMARY KEY (username,firm));
CREATE TABLE IF NOT EXISTS tasks (id serial PRIMARY KEY, firm int REFERENCES firms ON DELETE CASCADE, dept int REFERENCES depts ON DELETE CASCADE, author text, question text, image text, created timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS answers (task int REFERENCES tasks ON DELETE CASCADE, username text REFERENCES users ON DELETE CASCADE, answer text, PRIMARY KEY (task,username));
CREATE TABLE IF NOT EXISTS resets (username text PRIMARY KEY REFERENCES users ON DELETE CASCADE, code text, expires timestamptz, sent timestamptz, attempts int);
CREATE TABLE IF NOT EXISTS quests (id serial PRIMARY KEY, firm int REFERENCES firms ON DELETE CASCADE, author text, period text, mode text, minutes int, expires timestamptz);
CREATE TABLE IF NOT EXISTS quest_time (quest int REFERENCES quests ON DELETE CASCADE, username text REFERENCES users ON DELETE CASCADE, seconds int, PRIMARY KEY (quest,username));
CREATE TABLE IF NOT EXISTS messages (id serial PRIMARY KEY, sender text REFERENCES users ON DELETE CASCADE, recipient text REFERENCES users ON DELETE CASCADE, body text, seen boolean NOT NULL DEFAULT false);`;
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
  // live chat in an online room: the name comes from the login, never from the message
  const whoIs = async token => (await db.query("SELECT username FROM sessions WHERE token=$1 AND expires>now()", [sha(String(token || ""))])).rows[0]?.username;
  const teamKey = v => typeof v === "string" && v.length <= 12 ? v : null;
  socket.on("chatme", async d => {
    socket.data.team = teamKey(d?.team);
    try { socket.data.name = await whoIs(d?.token); } catch (e) { console.error(e.message); }
  });
  socket.on("chat", async d => {
    try {
      const text = String(d?.text || "").trim().slice(0, 200), to = ["team", "party"].includes(d?.to) ? d.to : "all";
      if (!code || !text) return;
      const name = await whoIs(d.token);
      if (!name || limited("chat:" + name, 8, 10000)) return;
      const team = teamKey(d.team), pals = to === "party" ? (await friendsOf(name)).filter(r => r.ok).map(r => r.username) : [];
      if (to === "team" && team === null) return;
      const others = (await io.in(code).fetchSockets()).filter(s => s.id !== socket.id &&
        (to === "all" || (to === "team" ? s.data.team === team : pals.includes(s.data.name))));
      others.forEach(s => s.emit("chat", { from: name, text, to }));
      socket.emit("chat", { from: name, text, to, alone: to !== "all" && !others.length });
    } catch (e) { console.error(e.message); }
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
