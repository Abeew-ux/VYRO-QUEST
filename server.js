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

// ------------------------------------------------------------------ messages du jeu
const nb = (v, a, b) => (typeof v === 'number' && isFinite(v)) ? Math.max(a, Math.min(b, v)) : a;
function message(c, m) {
  if (m.t === 'auth') return auth(c, m);
  if (!c.id) return;
  const t = Date.now();
  if (m.t === 'pos') {
    const sc = m.s === 'zone' || m.s === 'out' || m.s === 'in' ? m.s : 'out';
    c.etat = { s: sc, x: nb(m.x, 0, 20000), y: nb(m.y, 0, 20000), d: nb(m.d, 0, 3) | 0, mv: m.mv ? 1 : 0, at: m.at ? 1 : 0,
      ar: m.ar ? 1 : 0, w: m.w === 2 ? 2 : 1, wt: nb(m.wt, 0, 7) | 0, lv: nb(m.lv, 1, 999) | 0 };
  } else if (m.t === 'chat') {
    c.msgs = c.msgs.filter(x => t - x < 8000);
    if (c.msgs.length >= 4 || typeof m.m !== 'string') return;
    c.msgs.push(t);
    const txt = m.m.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 120);
    if (txt) diffuser({ t: 'chat', n: c.nom, m: txt });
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
    c.envoyer({ t: 'auth', ok: true, n: u.nom, neuf, save: u.save || '', en: joueurs.size });
    diffuser({ t: 'sys', m: u.nom + ' est arrivé dans le monde' });
  } catch (e) {
    console.log('Connexion impossible :', e.message);
    refus('Base de données indisponible, réessaie dans un instant.');
  } finally { c.enCours = false; }
}

// ------------------------------------------------------------------ diffusion 10 fois par seconde
setInterval(() => {
  const L = [...joueurs.values()].filter(c => c.etat);
  for (const c of joueurs.values()) {
    const e = c.etat, liste = [];
    if (e) for (const o of L) {
      if (o === c) continue; const f = o.etat;
      if (f.s !== e.s) continue;
      if (e.s === 'zone' && (Math.abs(f.x - e.x) > RAYON || Math.abs(f.y - e.y) > RAYON)) continue;
      liste.push([o.id, o.nom, f.s, f.x, f.y, f.d, f.mv, f.at, f.ar, f.w, f.wt, f.lv]);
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
