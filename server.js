require('dotenv').config();
const express = require('express'), http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), nodemailer = require('nodemailer');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'change-moi';
const CREATOR = (process.env.CREATOR_EMAIL || '').toLowerCase();
const DB_FILE = path.join(__dirname, 'data.json');

let db = { users: [], servers: [], messages: [], requests: [] };
if (fs.existsSync(DB_FILE)) db = Object.assign(db, JSON.parse(fs.readFileSync(DB_FILE, 'utf8')));
const save = () => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
const id = () => crypto.randomBytes(8).toString('hex');

const BADGES = ['creator', 'moderator', 'verified', 'early', 'partner', 'bughunter', 'supporter'];
const isCreator = u => u.role === 'creator';
const pub = u => ({ id: u.id, username: u.username, role: u.role, badges: u.badges, banned: !!u.banned });
const sv = s => ({ id: s.id, name: s.name, ownerId: s.ownerId, inviteCode: s.inviteCode, customSlug: s.customSlug || null, channels: s.channels });
const canSee = (s, u) => s.members.includes(u.id) || isCreator(u);
const findByCode = c => db.servers.find(s => s.inviteCode === c || s.customSlug === c);
const slugTaken = slug => !!findByCode(slug) || db.requests.some(r => r.status === 'pending' && r.slug === slug);

// ---------- Email ----------
const mailer = process.env.SMTP_HOST ? nodemailer.createTransport({
  host: process.env.SMTP_HOST, port: +process.env.SMTP_PORT || 587,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
}) : null;
async function sendCode(email, code) {
  if (!mailer) return console.log(`\n[DEV] Code de vérification pour ${email} : ${code}\n`);
  await mailer.sendMail({
    from: process.env.SMTP_USER, to: email, subject: 'Ton code Nocturne',
    text: `Ton code de vérification : ${code}\nIl expire dans 10 minutes.`
  });
}

// ---------- App ----------
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
const server = http.createServer(app);
const io = new Server(server);

function auth(req, res, next) {
  try {
    const t = (req.headers.authorization || '').replace('Bearer ', '');
    const u = db.users.find(x => x.id === jwt.verify(t, SECRET).id);
    if (!u) throw 0;
    if (u.banned) return res.status(403).json({ error: 'Compte banni : ' + (u.banReason || 'sans motif') });
    req.user = u; next();
  } catch { res.status(401).json({ error: 'Non connecté' }); }
}
const creatorOnly = (req, res, next) => isCreator(req.user) ? next() : res.status(403).json({ error: 'Réservé au créateur' });
const fail = (res, msg, code = 400) => res.status(code).json({ error: msg });
const token = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: '30d' });

// ---------- Inscription / connexion ----------
const pending = new Map();
app.post('/api/register', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!/^\S+@\S+\.\S+$/.test(email)) return fail(res, 'Email invalide');
  if (!/^[\w.-]{3,20}$/.test(username)) return fail(res, 'Pseudo : 3 à 20 caractères (lettres, chiffres, _ . -)');
  if (password.length < 8) return fail(res, 'Mot de passe : 8 caractères minimum');
  if (db.users.some(u => u.email === email || u.username.toLowerCase() === username.toLowerCase()))
    return fail(res, 'Email ou pseudo déjà utilisé', 409);
  const code = String(crypto.randomInt(100000, 1000000));
  pending.set(email, { code, username, hash: await bcrypt.hash(password, 10), exp: Date.now() + 600000, tries: 0 });
  try { await sendCode(email, code); res.json({ ok: true }); }
  catch (e) { console.error(e); fail(res, "Impossible d'envoyer l'email (vérifie le SMTP dans .env)", 500); }
});

app.post('/api/verify', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const p = pending.get(email);
  if (!p || p.exp < Date.now()) return fail(res, 'Code expiré, recommence');
  if (++p.tries > 5) { pending.delete(email); return fail(res, 'Trop d\'essais, recommence'); }
  if (String(req.body.code).trim() !== p.code) return fail(res, 'Code incorrect');
  pending.delete(email);
  const creator = email === CREATOR;
  const u = {
    id: id(), email, username: p.username, hash: p.hash, createdAt: Date.now(),
    role: creator ? 'creator' : 'user',
    badges: creator ? [...BADGES] : ['verified', 'early']
  };
  db.users.push(u); save();
  res.json({ token: token(u), user: pub(u) });
});

app.post('/api/login', async (req, res) => {
  const l = String(req.body.login || '').trim().toLowerCase();
  const u = db.users.find(x => x.email === l || x.username.toLowerCase() === l);
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.hash))) return fail(res, 'Identifiants incorrects', 401);
  if (u.banned) return fail(res, 'Compte banni : ' + (u.banReason || 'sans motif'), 403);
  res.json({ token: token(u), user: pub(u) });
});
app.get('/api/me', auth, (req, res) => res.json({ user: pub(req.user) }));

// ---------- Serveurs ----------
app.get('/api/servers', auth, (req, res) =>
  res.json(db.servers.filter(s => canSee(s, req.user)).map(sv)));

app.post('/api/servers', auth, (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 40);
  if (name.length < 2) return fail(res, 'Nom trop court');
  const s = { id: id(), name, ownerId: req.user.id, inviteCode: crypto.randomBytes(4).toString('hex'),
    members: [req.user.id], channels: [{ id: id(), name: 'général' }] };
  db.servers.push(s); save(); res.json(sv(s));
});

app.get('/api/invite/:code', (req, res) => {
  const s = findByCode(req.params.code.toLowerCase());
  if (!s) return fail(res, 'Invitation invalide', 404);
  res.json({ name: s.name, members: s.members.length, verified: !!s.customSlug });
});

app.post('/api/join', auth, (req, res) => {
  const s = findByCode(String(req.body.code || '').trim().toLowerCase());
  if (!s) return fail(res, 'Invitation invalide', 404);
  if (!s.members.includes(req.user.id)) { s.members.push(req.user.id); save(); }
  res.json(sv(s));
});

app.get('/api/servers/:id', auth, (req, res) => {
  const s = db.servers.find(x => x.id === req.params.id);
  if (!s || !canSee(s, req.user)) return fail(res, 'Serveur introuvable', 404);
  const members = s.members.map(i => db.users.find(u => u.id === i)).filter(Boolean).map(pub);
  res.json({ ...sv(s), members });
});

app.post('/api/servers/:id/channels', auth, (req, res) => {
  const s = db.servers.find(x => x.id === req.params.id);
  if (!s || (s.ownerId !== req.user.id && !isCreator(req.user))) return fail(res, 'Interdit', 403);
  const name = String(req.body.name || '').trim().toLowerCase().replace(/\s+/g, '-').slice(0, 30);
  if (!name) return fail(res, 'Nom invalide');
  const c = { id: id(), name }; s.channels.push(c); save(); res.json(c);
});

const author = m => { const u = db.users.find(x => x.id === m.authorId); return { ...m, author: u ? pub(u) : { username: 'supprimé', badges: [] } }; };
app.get('/api/channels/:cid/messages', auth, (req, res) => {
  const s = db.servers.find(x => x.channels.some(c => c.id === req.params.cid));
  if (!s || !canSee(s, req.user)) return fail(res, 'Interdit', 403);
  res.json(db.messages.filter(m => m.channelId === req.params.cid).slice(-100).map(author));
});

app.delete('/api/messages/:id', auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id);
  if (!m) return fail(res, 'Introuvable', 404);
  if (m.authorId !== req.user.id && !isCreator(req.user)) return fail(res, 'Interdit', 403);
  db.messages = db.messages.filter(x => x !== m); save();
  io.to('c:' + m.channelId).emit('deleted', { id: m.id, channelId: m.channelId });
  res.json({ ok: true });
});

// ---------- Vérification de serveur (lien personnalisé) ----------
app.post('/api/servers/:id/verify-request', auth, (req, res) => {
  const s = db.servers.find(x => x.id === req.params.id);
  if (!s || s.ownerId !== req.user.id) return fail(res, 'Seul le propriétaire peut demander ça', 403);
  if (s.customSlug) return fail(res, 'Ce serveur a déjà un lien personnalisé');
  if (db.requests.some(r => r.serverId === s.id && r.status === 'pending')) return fail(res, 'Une demande est déjà en attente');
  const slug = String(req.body.slug || '').trim().toLowerCase();
  if (!/^[a-z0-9-]{3,24}$/.test(slug)) return fail(res, 'Lien : 3 à 24 caractères (a-z, 0-9, -)');
  if (slugTaken(slug)) return fail(res, 'Ce lien est déjà pris', 409);
  db.requests.push({ id: id(), serverId: s.id, slug, by: req.user.id, status: 'pending', at: Date.now() });
  save(); res.json({ ok: true });
});

// ---------- Panneau créateur ----------
const admin = express.Router();
admin.use(auth, creatorOnly);
admin.get('/overview', (req, res) => res.json({
  users: db.users.map(pub),
  servers: db.servers.map(s => ({ ...sv(s), memberCount: s.members.length })),
  requests: db.requests.filter(r => r.status === 'pending').map(r => ({
    ...r, serverName: (db.servers.find(s => s.id === r.serverId) || {}).name,
    byName: (db.users.find(u => u.id === r.by) || {}).username }))
}));
admin.post('/ban', (req, res) => {
  const u = db.users.find(x => x.id === req.body.userId);
  if (!u || isCreator(u)) return fail(res, 'Impossible de bannir cet utilisateur');
  u.banned = true; u.banReason = String(req.body.reason || '').slice(0, 200); save();
  io.in('u:' + u.id).disconnectSockets(true); res.json({ ok: true });
});
admin.post('/unban', (req, res) => {
  const u = db.users.find(x => x.id === req.body.userId);
  if (!u) return fail(res, 'Introuvable', 404);
  u.banned = false; delete u.banReason; save(); res.json({ ok: true });
});
admin.post('/badge', (req, res) => {
  const u = db.users.find(x => x.id === req.body.userId), b = req.body.badge;
  if (!u || !BADGES.includes(b) || (isCreator(u) && b === 'creator')) return fail(res, 'Requête invalide');
  u.badges = u.badges.includes(b) ? u.badges.filter(x => x !== b) : [...u.badges, b]; save();
  res.json({ badges: u.badges });
});
admin.post('/server-delete', (req, res) => {
  const s = db.servers.find(x => x.id === req.body.serverId);
  if (!s) return fail(res, 'Introuvable', 404);
  const ids = s.channels.map(c => c.id);
  db.servers = db.servers.filter(x => x !== s);
  db.messages = db.messages.filter(m => !ids.includes(m.channelId));
  db.requests = db.requests.filter(r => r.serverId !== s.id); save(); res.json({ ok: true });
});
admin.post('/requests/:rid', (req, res) => {
  const r = db.requests.find(x => x.id === req.params.rid && x.status === 'pending');
  if (!r) return fail(res, 'Introuvable', 404);
  if (req.body.approve) {
    if (findByCode(r.slug)) return fail(res, 'Ce lien est déjà pris', 409);
    db.servers.find(s => s.id === r.serverId).customSlug = r.slug;
  }
  r.status = req.body.approve ? 'approved' : 'rejected'; save(); res.json({ ok: true });
});
app.use('/api/admin', admin);

app.get('/invite/:code', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// ---------- Temps réel ----------
io.use((s, next) => {
  try {
    const u = db.users.find(x => x.id === jwt.verify(s.handshake.auth.token, SECRET).id);
    if (!u || u.banned) throw 0;
    s.user = u; next();
  } catch { next(new Error('auth')); }
});
io.on('connection', s => {
  s.join('u:' + s.user.id);
  s.on('open', ({ channelId }) => {
    const srv = db.servers.find(x => x.channels.some(c => c.id === channelId));
    if (!srv || !canSee(srv, s.user)) return;
    [...s.rooms].filter(r => r.startsWith('c:')).forEach(r => s.leave(r));
    s.join('c:' + channelId);
  });
  s.on('message', ({ channelId, text }) => {
    text = String(text || '').trim().slice(0, 2000);
    const srv = db.servers.find(x => x.channels.some(c => c.id === channelId));
    if (!text || !srv || !canSee(srv, s.user) || s.user.banned) return;
    const m = { id: id(), channelId, authorId: s.user.id, text, at: Date.now() };
    db.messages.push(m); save();
    io.to('c:' + channelId).emit('message', author(m));
  });
});

server.listen(PORT, () => console.log(`Nocturne : http://localhost:${PORT}`));
