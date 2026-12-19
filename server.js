// Vyro Quest — serveur multijoueur (aucune dépendance : Node.js 18+ suffit)
// Lancer :  node server.js      puis ouvrir  http://localhost:8080
// Variables d'environnement : PORT (8080), MAX_JOUEURS (100), DATA_DIR (./data)
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), zlib = require('zlib');

const PORT = +process.env.PORT || 8080;
const MAX = +process.env.MAX_JOUEURS || 100;
const DIR = __dirname;
const DATA = process.env.DATA_DIR || path.join(DIR, 'data');
const FILE = path.join(DATA, 'users.json');
const RAYON = 2200;            // un joueur ne voit que ceux qui sont à moins de 2200 px (zone)
fs.mkdirSync(DATA, { recursive: true });

// ------------------------------------------------------------------ comptes
// Deux modes de stockage :
//  - fichier local  data/users.json  (essais sur ordinateur)
//  - base Upstash Redis (gratuite) si UPSTASH_REDIS_REST_URL et UPSTASH_REDIS_REST_TOKEN sont définies
//    -> indispensable sur un hébergeur gratuit, dont le disque est effacé à chaque redémarrage
const REDIS_URL = (process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/$/, '');
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';
const DISTANT = !!(REDIS_URL && REDIS_TOKEN);
const KP = 'vq:user:';
const PERIODE = DISTANT ? 120000 : 3000;   // écriture groupée (la base gratuite a 500 000 commandes par mois)
let users = {};
const sales = new Set();                    // comptes modifiés, pas encore écrits
if (!DISTANT) { try { users = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) { users = {}; } }

async function redis(cmds) {
  const r = await fetch(REDIS_URL + '/pipeline', { method: 'POST', headers: { Authorization: 'Bearer ' + REDIS_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify(cmds) });
  if (!r.ok) throw new Error('base de données : HTTP ' + r.status);
  return r.json();
}
async function lire(k) {
  if (users[k]) return users[k];
  if (!DISTANT) return null;
  const r = await redis([['GET', KP + k]]), v = r[0] && r[0].result;
  if (v) { try { users[k] = JSON.parse(v); } catch (e) {} }
  return users[k] || null;
}
function ecrireFichier() {
  return new Promise((res, rej) => {
    const tmp = FILE + '.tmp';
    fs.writeFile(tmp, JSON.stringify(users), err => err ? rej(err) : fs.rename(tmp, FILE, e2 => e2 ? rej(e2) : res()));
  });
}
let vidage = false;
async function vider() {
  if (vidage || !sales.size) return;
  vidage = true; const ks = [...sales]; sales.clear();
  try {
    if (DISTANT) await redis(ks.map(k => ['SET', KP + k, JSON.stringify(users[k])]));
    else await ecrireFichier();
  } catch (e) { for (const k of ks) sales.add(k); console.log('Écriture impossible :', e.message); }
  vidage = false;
}
setInterval(vider, PERIODE);
const hash = (mdp, sel) => crypto.scryptSync(mdp, sel, 32).toString('hex');
const cle = n => n.trim().toLowerCase();
const nomAffiche = n => { const b = n.split('@')[0].replace(/[^\p{L}\p{N}_ .-]/gu, '').trim().slice(0, 16); return b || 'Joueur'; };

// anti-spam de connexion : 8 essais par minute et par adresse
const essais = new Map();
function limite(ip) {
  const t = Date.now(), l = (essais.get(ip) || []).filter(x => t - x < 60000);
  l.push(t); essais.set(ip, l); return l.length > 8;
}

// ------------------------------------------------------------------ HTTP (sert le jeu)
let page = null, pageGz = null;
function charger() {
  try { page = fs.readFileSync(path.join(DIR, 'index.html')); pageGz = zlib.gzipSync(page, { level: 9 }); }
  catch (e) { page = null; }
}
charger();
const serveur = http.createServer((req, res) => {
  const u = req.url.split('?')[0];
  if (u === '/healthz') { res.writeHead(200); res.end('ok'); return; }
  if (u === '/' || u === '/index.html') {
    if (!page) charger();
    if (!page) { res.writeHead(404); res.end('index.html introuvable à côté de server.js'); return; }
    const gz = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', ...(gz ? { 'Content-Encoding': 'gzip' } : {}) });
    res.end(gz ? pageGz : page); return;
  }
  res.writeHead(404); res.end('Introuvable');
});

// ------------------------------------------------------------------ WebSocket minimal (RFC 6455)
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const joueurs = new Map();       // id -> connexion authentifiée
let prochainId = 1;

class Conn {
  constructor(socket, ip) {
    this.socket = socket; this.ip = ip; this.buf = Buffer.alloc(0); this.frag = null;
    this.vivant = true; this.derniere = Date.now(); this.id = 0; this.nom = ''; this.cle = '';
    this.etat = null; this.msgs = [];
    socket.on('data', d => this.donnees(d));
    socket.on('close', () => this.fermer());
    socket.on('error', () => this.fermer());
  }
  donnees(d) {
    this.buf = Buffer.concat([this.buf, d]);
    if (this.buf.length > 200000) return this.couper();
    for (;;) {
      const b = this.buf; if (b.length < 2) return;
      const op = b[0] & 15, fin = (b[0] & 128) !== 0, masque = (b[1] & 128) !== 0; let len = b[1] & 127, o = 2;
      if (len === 126) { if (b.length < 4) return; len = b.readUInt16BE(2); o = 4; }
      else if (len === 127) { if (b.length < 10) return; len = Number(b.readBigUInt64BE(2)); o = 10; }
      if (len > 70000 || !masque) return this.couper();
      if (b.length < o + 4 + len) return;
      const m = b.subarray(o, o + 4), p = Buffer.from(b.subarray(o + 4, o + 4 + len));
      for (let i = 0; i < len; i++) p[i] ^= m[i & 3];
      this.buf = b.subarray(o + 4 + len);
      this.derniere = Date.now();
      if (op === 8) return this.couper();
      if (op === 9) { this.trame(10, p); continue; }
      if (op === 10) continue;
      if (op === 1 || op === 0) {
        this.frag = op === 1 ? [p] : (this.frag || []).concat([p]);
        if (fin) { const txt = Buffer.concat(this.frag).toString('utf8'); this.frag = null; this.texte(txt); }
      }
    }
  }
  texte(txt) { let m; try { m = JSON.parse(txt); } catch (e) { return; } if (m && typeof m === 'object') message(this, m); }
  trame(op, payload) {
    if (!this.vivant) return;
    const l = payload.length; let h;
    if (l < 126) h = Buffer.from([128 | op, l]);
    else if (l < 65536) { h = Buffer.alloc(4); h[0] = 128 | op; h[1] = 126; h.writeUInt16BE(l, 2); }
    else { h = Buffer.alloc(10); h[0] = 128 | op; h[1] = 127; h.writeBigUInt64BE(BigInt(l), 2); }
    try { this.socket.write(Buffer.concat([h, payload])); } catch (e) { this.fermer(); }
  }
  envoyer(obj) { this.trame(1, Buffer.from(JSON.stringify(obj))); }
  couper() { try { this.trame(8, Buffer.alloc(0)); this.socket.end(); } catch (e) {} this.fermer(); }
  fermer() {
    if (!this.vivant) return; this.vivant = false;
    if (this.id && joueurs.get(this.id) === this) {
      joueurs.delete(this.id);
      quitterGroupe(this); abandonDuel(this);
      diffuser({ t: 'sys', m: this.nom + ' a quitté le monde' });
      vider();
    }
    try { this.socket.destroy(); } catch (e) {}
  }
}
serveur.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  if (req.url.split('?')[0] !== '/ws' || !key) { socket.destroy(); return; }
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' +
    crypto.createHash('sha1').update(key + GUID).digest('base64') + '\r\n\r\n');
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  new Conn(socket, ip);
});

function diffuser(obj) { const s = Buffer.from(JSON.stringify(obj)); for (const c of joueurs.values()) c.trame(1, s); }


// ------------------------------------------------------------------ monstres partagés (simulés par le serveur)
// Le fichier monde.json (généré à partir du jeu) liste les monstres et les obstacles du monde.
let W = null; try { W = JSON.parse(fs.readFileSync(path.join(DIR, 'monde.json'), 'utf8')); } catch (e) {}
const mons = [], SG = new Map(); let WCS = 0;
function checksum() { let h = mons.length; for (const f of mons) h = (h * 31 + f.z * 7 + f.t * 3 + (f.px | 0) * 5 + (f.py | 0) * 11 + f.max) % 1000000007; return h; }
if (W) {
  for (const [x, y, w, h] of W.sol) { const s = { x, y, w, h }; for (let j = y >> 7; j <= (y + h) >> 7; j++) for (let i = x >> 7; i <= (x + w) >> 7; i++) { const k = j * 1000 + i; (SG.get(k) || SG.set(k, []).get(k)).push(s); } }
  W.mon.forEach((a, i) => mons.push({ i, z: a[0], t: a[1], x: a[2], y: a[3], px: a[2], py: a[3], max: a[4], hp: a[5] ? 0 : a[4], boss: !!a[5], elite: !!a[6],
    dorm: !!a[5], dead: !!a[5], cd: .6, wind: 0, touche: 0, poise: a[6] ? 5 : 3, retour: 0, mort: a[5] ? 99 : 0, d: 0, run: 0, saut: 0, cx: 0, cy: 0, contrib: new Map() }));
  WCS = checksum();
  console.log('Monde chargé : ' + mons.length + ' monstres partagés (somme de contrôle ' + WCS + ')');
} else console.log('monde.json absent : les monstres restent propres à chaque joueur.');

function freeS(x, y) {
  if (x < 110 || x > W.w - 110 || y < 130 || y > W.h - 110) return false;
  const gx = x >> 7, gy = y >> 7;
  for (let j = gy - 1; j <= gy + 1; j++) for (let i = gx - 1; i <= gx + 1; i++) { const b = SG.get(j * 1000 + i); if (b) for (const s of b) if (x + 6 > s.x && x - 6 < s.x + s.w && y > s.y && y - 5 < s.y + s.h) return false; }
  return true;
}
const degatsMonstre = (f, nivJoueur, mult) => Math.max(1, Math.round(W.zs[f.z].att * mult * (1 + .12 * Math.max(0, W.zs[f.z].niv - nivJoueur - 3))));
function infliger(c, a) { const t = Date.now(); if (c.hurtT > t) return false; c.hurtT = t + 800; c.envoyer({ t: 'dmg', a }); return true; }

function tickMonstres(dt) {
  const now = Date.now(), ps = []; for (const c of joueurs.values()) if (c.etat && c.etat.s === 'zone') ps.push(c);
  for (const f of mons) {
    if (f.dead) {
      if (f.dorm) continue; f.mort += dt;
      if (f.retour && now >= f.retour && f.mort > 1) {
        if (f.boss) { f.dorm = true; f.retour = 0; f.mort = 99; }
        else if (!ps.some(c => Math.hypot(c.etat.x - f.px, c.etat.y - f.py) <= 200)) {
          f.hp = f.max; f.dead = false; f.x = f.px; f.y = f.py; f.cd = .6; f.wind = 0; f.touche = 0; f.poise = f.elite ? 5 : 3; f.mort = 0; f.retour = 0; f.run = 0; f.contrib.clear();
        }
      }
      continue;
    }
    let tg = null, td = 1e9;
    for (const c of ps) { const d = Math.hypot(c.etat.x - f.x, c.etat.y - f.y); if (d < td) { td = d; tg = c; } }
    if (!tg || td > 1500) continue;
    f.cd -= dt; f.touche = Math.max(0, f.touche - dt);
    const e = tg.etat, gros = f.boss ? 26 : f.elite ? 12 : 0, zs = W.zs[f.z], tm = W.tm[f.t] || { a: 1 };
    if (f.boss) {
      if (f.saut > 0) {
        f.saut -= dt;
        if (f.saut <= 0) { if (freeS(f.cx, f.cy)) { f.x = f.cx; f.y = f.cy; } for (const c of ps) if (Math.hypot(c.etat.x - f.cx, c.etat.y - f.cy) < 48) infliger(c, degatsMonstre(f, c.etat.lv, 2)); }
        continue;
      }
      f.attente = (f.attente === undefined ? 3 : f.attente) - dt;
      if (f.attente <= 0 && td < 300) { f.attente = 4 + Math.random() * 2; f.saut = .9; f.cx = e.x; f.cy = e.y; continue; }
    }
    const dx = e.x - f.x, dy = e.y - f.y, d = td || 1, hd = Math.hypot(f.x - f.px, f.y - f.py);
    f.run = (d < (f.boss ? 260 : 210) && d > 30 + gros && !f.touche && hd < 420 && !(f.wind > 0)) ? 1 : 0;
    f.d = Math.abs(dx) > Math.abs(dy) ? (dx < 0 ? 2 : 3) : (dy < 0 ? 1 : 0);
    if (f.run) { const v = zs.v * dt, nx = f.x + dx / d * v, ny = f.y + dy / d * v; if (freeS(nx, f.y)) f.x = nx; if (freeS(f.x, ny)) f.y = ny; }
    else if (hd > 14 && !f.touche && !(f.wind > 0)) {
      const hx = f.px - f.x, hy = f.py - f.y, hh = Math.hypot(hx, hy) || 1, v = zs.v * dt * .8, nx = f.x + hx / hh * v, ny = f.y + hy / hh * v;
      if (freeS(nx, f.y)) f.x = nx; if (freeS(f.x, ny)) f.y = ny; f.d = Math.abs(hx) > Math.abs(hy) ? (hx < 0 ? 2 : 3) : (hy < 0 ? 1 : 0); f.run = 1;
    }
    if (f.wind > 0) {
      f.wind -= dt;
      if (f.wind <= 0) { if (tg.hurtT > now) f.wind = .1; else { f.cd = f.boss ? .8 : .9; if (d <= 46 + gros) infliger(tg, degatsMonstre(f, e.lv, f.boss ? 1.3 : tm.a * (f.elite ? 1.3 : 1))); } }
    } else if (d <= 34 + gros && f.cd <= 0 && !f.touche) f.wind = f.boss ? .55 : .45;
  }
}
function frapper(c, m) {
  const f = mons[m.m | 0], e = c.etat, t = Date.now();
  if (!f || f.dead || !e || e.s !== 'zone' || Math.hypot(e.x - f.x, e.y - f.y) > 500) return;
  c.coups = (c.coups || []).filter(x => t - x < 1000); if (c.coups.length >= 30) return; c.coups.push(t);
  const d = Math.max(1, Math.min(m.d | 0, Math.max(60, e.lv * 12)));
  f.hp -= d; f.contrib.set(c.id, t);
  if (!f.boss && !(f.wind > 0)) {
    f.poise -= 1;
    if (f.poise <= 0) { f.touche = .3; f.poise = f.elite ? 5 : 3; const dx = f.x - e.x, dy = f.y - e.y, h = Math.hypot(dx, dy) || 1, nx = f.x + dx / h * 16, ny = f.y + dy / h * 16; if (freeS(nx, f.y)) f.x = nx; if (freeS(f.x, ny)) f.y = ny; }
  }
  if (f.hp <= 0) {
    f.hp = 0; f.dead = true; f.mort = 0; f.wind = 0; f.run = 0; f.saut = 0; f.retour = t + (f.boss ? 600000 : f.elite ? 180000 : 5000);
    const dest = new Set();
    for (const [id, tt] of f.contrib) if (t - tt < 20000) { dest.add(id); const o = joueurs.get(id); if (o && o.grp) for (const mid of o.grp.m) { const q = joueurs.get(mid); if (q && q.etat && q.etat.s === 'zone' && Math.hypot(q.etat.x - f.x, q.etat.y - f.y) < 1800) dest.add(mid); } }
    for (const id of dest) { const o = joueurs.get(id); if (o) o.envoyer({ t: 'kill', m: f.i }); }
    f.contrib.clear();
  }
}
function reveiller(c, m) {
  const z = m.z | 0, e = c.etat; if (!e || e.s !== 'zone') return; let ok = false;
  for (const f of mons) if (f.boss && f.z === z && f.dorm && Math.hypot(e.x - f.px, e.y - f.py) < 7000) {
    f.dorm = false; f.dead = false; f.hp = f.max; f.x = f.px; f.y = f.py; f.cd = .6; f.wind = 0; f.mort = 0; f.retour = 0; f.saut = 0; f.touche = 0; f.attente = 3; f.contrib.clear(); ok = true;
  }
  if (ok) for (const o of joueurs.values()) if (o.mp) o.envoyer({ t: 'boss', z });
}
function diffMonstres() {
  for (const c of joueurs.values()) {
    if (!c.mp || !c.etat || c.etat.s !== 'zone') continue;
    const e = c.etat, L = [];
    for (const f of mons) {
      if (Math.abs(f.x - e.x) > 1500 || Math.abs(f.y - e.y) > 1100) continue;
      const fl = (f.run ? 1 : 0) | (f.wind > 0 ? 2 : 0) | (f.d << 2) | (f.dead && !f.dorm ? 16 : 0) | (f.touche > 0 ? 32 : 0) | (f.saut > 0 ? 64 : 0) | (f.dorm ? 128 : 0);
      L.push(f.saut > 0 ? [f.i, f.x | 0, f.y | 0, Math.max(0, f.hp | 0), fl, f.cx | 0, f.cy | 0] : [f.i, f.x | 0, f.y | 0, Math.max(0, f.hp | 0), fl]);
    }
    if (L.length) c.envoyer({ t: 'mo', l: L });
  }
}
let dernier = Date.now(), tours = 0;
setInterval(() => {
  if (!W) return;
  const t = Date.now(), dt = Math.min(.25, (t - dernier) / 1000); dernier = t;
  tickMonstres(dt); if (++tours % 2 === 0) diffMonstres();
}, 100);


// ------------------------------------------------------------------ amis, groupes et duels
const inv = new Map(), groupes = new Set();
const enLigne = k => { for (const o of joueurs.values()) if (o.cle === k) return o; return null; };
const sys = (c, m) => { if (c) c.envoyer({ t: 'sys', m }); };
const amisDe = c => { const u = users[c.cle]; return (u && u.amis) || []; };
const listeAmis = c => amisDe(c).map(f => { const o = enLigne(f.k); return [f.n, o ? 1 : 0, o && o.etat ? o.etat.lv : 0, f.k, o ? o.id : 0]; });
const envoyerAmis = c => c.envoyer({ t: 'amis', l: listeAmis(c) });
function etatGroupe(g) {
  return { t: 'groupe', chef: g.chef, m: [...g.m].map(id => joueurs.get(id)).filter(Boolean).map(o => [o.id, o.nom, o.etat ? o.etat.lv : 1, o.etat ? o.etat.hp : 100, o.etat ? o.etat.s : 'out']) };
}
function diffGroupe(g) { const s = etatGroupe(g); for (const id of g.m) { const o = joueurs.get(id); if (o) o.envoyer(s); } }
function quitterGroupe(c) {
  const g = c.grp; if (!g) return; c.grp = null; g.m.delete(c.id); c.envoyer({ t: 'groupe', chef: 0, m: [] });
  if (g.m.size < 2) {
    for (const id of g.m) { const o = joueurs.get(id); if (o) { o.grp = null; o.envoyer({ t: 'groupe', chef: 0, m: [] }); sys(o, 'Le groupe est dissous'); } }
    g.m.clear(); groupes.delete(g);
  } else { if (g.chef === c.id) g.chef = [...g.m][0]; diffGroupe(g); }
}
function rejoindre(chef, c) {
  if (c.grp) return; let g = chef.grp;
  if (!g) { g = { chef: chef.id, m: new Set([chef.id]) }; chef.grp = g; groupes.add(g); }
  if (g.m.size >= 4) return sys(c, 'Groupe complet (4 joueurs maximum)');
  g.m.add(c.id); c.grp = g; diffGroupe(g);
  for (const id of g.m) sys(joueurs.get(id), c.nom + ' a rejoint le groupe');
}
function lancerDuel(a, b) {
  if (a.duel || b.duel || !a.etat || !b.etat) return; const t = Date.now();
  a.duel = { adv: b.id, hp: a.etat.hm, hm: a.etat.hm, start: t + 3000, fin: t + 300000 };
  b.duel = { adv: a.id, hp: b.etat.hm, hm: b.etat.hm, start: t + 3000, fin: t + 300000 };
  for (const [x, y] of [[a, b], [b, a]]) x.envoyer({ t: 'duel', e: 'debut', adv: y.id, n: y.nom, hp: x.duel.hp, hm: x.duel.hm, ahp: y.duel.hp, ahm: y.duel.hm });
  diffuser({ t: 'sys', m: a.nom + ' et ' + b.nom + ' commencent un duel !' });
}
function majDuel(c) { const d = c.duel, o = d && joueurs.get(d.adv); if (!o || !o.duel) return; c.envoyer({ t: 'duel', e: 'hp', hp: d.hp, ahp: o.duel.hp }); o.envoyer({ t: 'duel', e: 'hp', hp: o.duel.hp, ahp: d.hp }); }
function finDuel(g, p) {
  for (const x of [g, p]) if (x) { x.duel = null; x.envoyer({ t: 'duel', e: 'fin', g: g.id }); }
  diffuser({ t: 'sys', m: g.nom + ' a battu ' + p.nom + ' en duel !' });
}
function abandonDuel(c) {
  const d = c.duel; if (!d) return; const o = joueurs.get(d.adv); c.duel = null;
  if (o && o.duel) { o.duel = null; o.envoyer({ t: 'duel', e: 'fin', g: o.id }); diffuser({ t: 'sys', m: o.nom + ' gagne le duel : ' + c.nom + ' a abandonné' }); }
}
function inviter(c, m) {
  const o = joueurs.get(m.c | 0), k = m.a, t = Date.now();
  if (!o || o === c || !['ami', 'grp', 'duel'].includes(k)) return;
  c.invT = (c.invT || []).filter(x => t - x < 10000); if (c.invT.length >= 5) return sys(c, 'Doucement : trop d\'invitations.'); c.invT.push(t);
  if (k === 'ami' && amisDe(c).some(f => f.k === o.cle)) return sys(c, o.nom + ' est déjà ton ami.');
  if (k === 'grp') { if (o.grp) return sys(c, o.nom + ' est déjà dans un groupe.'); if (c.grp && c.grp.m.size >= 4) return sys(c, 'Ton groupe est complet.'); }
  if (k === 'duel') {
    if (c.duel || o.duel) return sys(c, 'Un duel est déjà en cours.');
    if (!c.etat || !o.etat || c.etat.s !== o.etat.s || Math.hypot(c.etat.x - o.etat.x, c.etat.y - o.etat.y) > 2500) return sys(c, o.nom + ' est trop loin pour un duel.');
  }
  inv.set(k + '|' + c.id + '|' + o.id, t + 60000);
  o.envoyer({ t: 'inv', k, de: c.id, n: c.nom, lv: c.etat ? c.etat.lv : 1 }); sys(c, 'Invitation envoyée à ' + o.nom);
}
async function repondre(c, m) {
  const key = m.k + '|' + (m.de | 0) + '|' + c.id, exp = inv.get(key); inv.delete(key);
  if (!exp || exp < Date.now()) return; const de = joueurs.get(m.de | 0); if (!de) return;
  if (!m.ok) return sys(de, c.nom + ' a refusé.');
  if (m.k === 'ami') {
    const ua = users[de.cle], ub = users[c.cle]; if (!ua || !ub) return;
    ua.amis = ua.amis || []; ub.amis = ub.amis || [];
    if (!ua.amis.some(f => f.k === c.cle)) ua.amis.push({ k: c.cle, n: c.nom });
    if (!ub.amis.some(f => f.k === de.cle)) ub.amis.push({ k: de.cle, n: de.nom });
    sales.add(de.cle); sales.add(c.cle); sys(de, c.nom + ' est maintenant ton ami.'); sys(c, de.nom + ' est maintenant ton ami.'); envoyerAmis(de); envoyerAmis(c);
  } else if (m.k === 'grp') rejoindre(de, c);
  else if (m.k === 'duel') lancerDuel(de, c);
}
async function retirerAmi(c, k) {
  const u = users[c.cle]; if (!u || typeof k !== 'string') return; u.amis = (u.amis || []).filter(f => f.k !== k); sales.add(c.cle);
  try { const v = await lire(k); if (v) { v.amis = (v.amis || []).filter(f => f.k !== c.cle); sales.add(k); } } catch (e) {}
  envoyerAmis(c); const o = enLigne(k); if (o) envoyerAmis(o);
}
function pvp(c, m) {
  const d = c.duel, t = Date.now(); if (!d || d.adv !== (m.c | 0) || t < d.start) return;
  const o = joueurs.get(d.adv); if (!o || !o.duel || !c.etat || !o.etat || c.etat.s !== o.etat.s) return;
  if (Math.hypot(c.etat.x - o.etat.x, c.etat.y - o.etat.y) > 500) return;
  c.coupsP = (c.coupsP || []).filter(x => t - x < 1000); if (c.coupsP.length >= 15) return; c.coupsP.push(t);
  const dmg = Math.max(1, Math.round(Math.min(m.d | 0, Math.max(60, c.etat.lv * 12)) * .7));
  o.duel.hp = Math.max(0, o.duel.hp - dmg); majDuel(c);
  if (o.duel.hp <= 0) finDuel(c, o);
}
setInterval(() => {
  const t = Date.now();
  for (const g of groupes) diffGroupe(g);
  for (const c of joueurs.values()) if (c.duel && t > c.duel.fin) { const o = joueurs.get(c.duel.adv); c.duel = null; c.envoyer({ t: 'duel', e: 'fin', g: 0 }); if (o) { o.duel = null; o.envoyer({ t: 'duel', e: 'fin', g: 0 }); } sys(c, 'Duel terminé : égalité.'); }
  for (const [k, e] of inv) if (e < t) inv.delete(k);
}, 1000);

// ------------------------------------------------------------------ messages du jeu
const nb = (v, a, b) => (typeof v === 'number' && isFinite(v)) ? Math.max(a, Math.min(b, v)) : a;
function message(c, m) {
  if (m.t === 'auth') return auth(c, m);
  if (!c.id) return;
  const t = Date.now();
  if (m.t === 'pos') {
    const sc = m.s === 'zone' || m.s === 'out' || m.s === 'in' ? m.s : 'out';
    c.etat = { s: sc, x: nb(m.x, 0, 20000), y: nb(m.y, 0, 20000), d: nb(m.d, 0, 3) | 0, mv: m.mv ? 1 : 0, at: m.at ? 1 : 0,
      ar: m.ar ? 1 : 0, w: m.w === 2 ? 2 : 1, wt: nb(m.wt, 0, 7) | 0, lv: nb(m.lv, 1, 999) | 0, hp: nb(m.hp, 0, 100) | 0, hm: nb(m.hm, 1, 99999) | 0 };
  } else if (m.t === 'chat') {
    c.msgs = c.msgs.filter(x => t - x < 8000);
    if (c.msgs.length >= 4 || typeof m.m !== 'string') return;
    c.msgs.push(t);
    const txt = m.m.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 120);
    if (txt && /^\/g\s/i.test(txt)) { if (!c.grp) return sys(c, 'Tu n\'es dans aucun groupe.'); const s = { t: 'chat', n: c.nom, m: txt.slice(3).trim(), g: 1 }; for (const id of c.grp.m) { const o = joueurs.get(id); if (o) o.envoyer(s); } }
    else if (txt) diffuser({ t: 'chat', n: c.nom, m: txt });
  } else if (m.t === 'world') {
    c.mp = !!(W && m.v === WCS); c.envoyer({ t: 'mp', ok: c.mp });
  } else if (m.t === 'hit') { if (c.mp) frapper(c, m);
  } else if (m.t === 'wake') { if (c.mp) reveiller(c, m);
  } else if (m.t === 'soc') { inviter(c, m);
  } else if (m.t === 'rep') { repondre(c, m);
  } else if (m.t === 'quit') { quitterGroupe(c);
  } else if (m.t === 'amis') { envoyerAmis(c);
  } else if (m.t === 'retireami') { retirerAmi(c, m.k);
  } else if (m.t === 'pvp') { pvp(c, m);
  } else if (m.t === 'save') {
    if (typeof m.d !== 'string' || m.d.length > 120000) return;
    const u = users[c.cle]; if (u) { u.save = m.d; u.maj = t; sales.add(c.cle); }
  }
}
async function auth(c, m) {
  const n = typeof m.n === 'string' ? m.n.trim() : '', p = typeof m.p === 'string' ? m.p : '';
  const refus = e => { c.envoyer({ t: 'auth', ok: false, e }); };
  if (c.id || c.enCours) return;
  if (limite(c.ip)) return refus('Trop d\'essais, réessaie dans une minute.');
  if (!/^[\p{L}\p{N}_.@+-]{3,40}$/u.test(n)) return refus('Identifiant : 3 à 40 caractères (lettres, chiffres, _ . @ -).');
  if (p.length < 6 || p.length > 100) return refus('Mot de passe : au moins 6 caractères.');
  if (joueurs.size >= MAX) return refus('Le serveur est plein (' + MAX + ' joueurs).');
  c.enCours = true;
  try {
    const k = cle(n); let u = await lire(k), neuf = false;
    if (!u) {
      const sel = crypto.randomBytes(16).toString('hex');
      const nouveau = { sel, h: hash(p, sel), nom: nomAffiche(n), save: '', cree: Date.now(), maj: 0 };
      if (DISTANT) {
        const r = await redis([['SET', KP + k, JSON.stringify(nouveau), 'NX']]);
        if (r[0] && r[0].result === 'OK') { users[k] = nouveau; u = nouveau; neuf = true; }
        else u = await lire(k);          // créé entre-temps par quelqu'un d'autre
      } else { users[k] = nouveau; u = nouveau; neuf = true; sales.add(k); }
    }
    if (!neuf) {
      const a = Buffer.from(hash(p, u.sel), 'hex'), b = Buffer.from(u.h, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return refus('Mot de passe incorrect.');
    }
    for (const o of joueurs.values()) if (o.cle === k) { o.envoyer({ t: 'kick', m: 'Connecté ailleurs.' }); o.couper(); }
    if (!c.vivant) return;
    c.id = prochainId++; c.cle = k; c.nom = u.nom; joueurs.set(c.id, c);
    c.envoyer({ t: 'auth', ok: true, id: c.id, n: u.nom, neuf, save: u.save || '', en: joueurs.size });
    diffuser({ t: 'sys', m: u.nom + ' est arrivé dans le monde' });
    u.amis = u.amis || []; envoyerAmis(c); for (const f of u.amis) { const o = enLigne(f.k); if (o) { sys(o, 'Ton ami ' + u.nom + ' est en ligne'); envoyerAmis(o); } }
  } catch (e) {
    console.log('Connexion impossible :', e.message);
    refus('Base de données indisponible, réessaie dans un instant.');
  } finally { c.enCours = false; }
}

// ------------------------------------------------------------------ diffusion 10 fois par seconde
setInterval(() => {
  const L = [...joueurs.values()].filter(c => c.etat);
  for (const c of joueurs.values()) {
    const e = c.etat, liste = [], fk = new Set(amisDe(c).map(f => f.k));
    if (e) for (const o of L) {
      if (o === c) continue; const f = o.etat;
      if (f.s !== e.s) continue;
      if (e.s === 'zone' && (Math.abs(f.x - e.x) > RAYON || Math.abs(f.y - e.y) > RAYON)) continue;
      liste.push([o.id, o.nom, f.s, f.x, f.y, f.d, f.mv, f.at, f.ar, f.w, f.wt, f.lv, (fk.has(o.cle) ? 1 : 0) | (c.grp && c.grp === o.grp ? 2 : 0) | (c.duel && c.duel.adv === o.id ? 4 : 0)]);
    }
    c.envoyer({ t: 'pl', l: liste, en: joueurs.size });
  }
}, 100);
// ping toutes les 20 s, coupe les connexions muettes depuis 70 s
setInterval(() => {
  const t = Date.now();
  for (const c of joueurs.values()) { if (t - c.derniere > 70000) c.couper(); else c.trame(9, Buffer.alloc(0)); }
}, 20000);

async function arret() {
  console.log('Arrêt demandé : sauvegarde des comptes…');
  await Promise.race([vider(), new Promise(r => setTimeout(r, 4000))]);
  process.exit(0);
}
process.on('SIGINT', arret); process.on('SIGTERM', arret);
serveur.listen(PORT, () => console.log('Vyro Quest en ligne sur http://localhost:' + PORT + '  (max ' + MAX + ' joueurs, comptes : ' + (DISTANT ? 'base Upstash Redis' : 'fichier ' + FILE) + ')'));
