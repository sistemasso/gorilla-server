// Servidor próprio do Gorilla Rush: roda a mesma "room" do Websim (room.js) sem depender do Websim.
// Zero dependências. Requer Node >= 22.13 (usa node:sqlite e WebSocket nativo).
//
//   PORT=8080  ADMIN_TOKEN=segredo  DB_PATH=./data.sqlite  TRUST_PROXY=1  node --no-warnings index.js
//
// WebSocket em  ws(s)://HOST/ws     API (loja/cosméticos) em  http(s)://HOST/api/...
import http from 'node:http';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import api, { room, schema } from './room.js';

const PORT = Number(process.env.PORT || 8080);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const DB_PATH = process.env.DB_PATH || './data.sqlite';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const MAX_CONN = Number(process.env.MAX_CONN || 300);
const MAX_PER_IP = Number(process.env.MAX_PER_IP || 12);
const MAX_FRAME = 64 * 1024;

/* ---------- Banco (compatível com a API do D1 que o room.js usa) ---------- */
const sqlite = new DatabaseSync(DB_PATH);
sqlite.exec('PRAGMA journal_mode=WAL;');
sqlite.exec(schema);
const stmt = (sql, args = []) => ({
  bind: (...a) => stmt(sql, a),
  first: async () => sqlite.prepare(sql).get(...args) ?? null,
  all: async () => ({ results: sqlite.prepare(sql).all(...args) }),
  run: async () => ({ meta: { changes: Number(sqlite.prepare(sql).run(...args).changes) } }),
  _run: () => ({ meta: { changes: Number(sqlite.prepare(sql).run(...args).changes) } }),
});
const DB = {
  prepare: sql => stmt(sql),
  batch: async list => {
    sqlite.exec('BEGIN');
    try { const out = list.map(s => s._run()); sqlite.exec('COMMIT'); return out; }
    catch (e) { sqlite.exec('ROLLBACK'); throw e; }
  },
};

/* ---------- WebSocket mínimo (RFC 6455) ---------- */
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function frame(op, payload) {
  const n = payload.length;
  const head = n < 126 ? Buffer.from([0x80 | op, n])
    : n < 65536 ? Buffer.from([0x80 | op, 126, n >> 8, n & 255])
    : (() => { const b = Buffer.alloc(10); b[0] = 0x80 | op; b[1] = 127; b.writeBigUInt64BE(BigInt(n), 2); return b; })();
  return Buffer.concat([head, payload]);
}
class Peer {
  constructor(socket, onText, onClose) {
    this.socket = socket; this.buf = Buffer.alloc(0); this.frag = null; this.alive = true; this.closed = false;
    this.onText = onText; this.onClose = onClose;
    socket.setNoDelay(true);
    socket.on('data', c => this.data(c));
    socket.on('close', () => this.end());
    socket.on('error', () => this.end());
  }
  end() { if (this.closed) return; this.closed = true; this.onClose(); }
  send(str) { this.raw(0x1, Buffer.from(str)); }
  sendBin(buf) { this.raw(0x2, buf); }
  raw(op, buf) {
    if (this.closed || this.socket.destroyed) return;
    if (this.socket.writableLength > 1 << 20) { this.socket.destroy(); return; } // cliente lento demais
    this.socket.write(frame(op, buf));
  }
  close(code = 1000) { if (this.closed) return; const b = Buffer.alloc(2); b.writeUInt16BE(code); this.socket.end(frame(0x8, b)); }
  data(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      const b = this.buf; if (b.length < 2) return;
      const op = b[0] & 15, fin = !!(b[0] & 0x80), masked = !!(b[1] & 0x80);
      if (b[0] & 0x70 || !masked) return this.close(1002);
      let len = b[1] & 127, off = 2;
      if (len === 126) { if (b.length < 4) return; len = b.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (b.length < 10) return; const big = b.readBigUInt64BE(2); if (big > BigInt(MAX_FRAME)) return this.close(1009); len = Number(big); off = 10; }
      if (len > MAX_FRAME) return this.close(1009);
      if (b.length < off + 4 + len) return;
      const mask = b.subarray(off, off + 4), p = Buffer.from(b.subarray(off + 4, off + 4 + len));
      for (let i = 0; i < len; i++) p[i] ^= mask[i & 3];
      this.buf = b.subarray(off + 4 + len);
      if (op === 0x8) { this.close(1000); return; }
      if (op === 0x9) { this.socket.write(frame(0xA, p)); continue; }
      if (op === 0xA) { this.alive = true; continue; }
      if (op === 0x1 || op === 0x2) this.frag = { op, parts: [p], size: len };
      else if (op === 0x0 && this.frag) { this.frag.parts.push(p); this.frag.size += len; }
      else continue;
      if (this.frag.size > MAX_FRAME) return this.close(1009);
      if (fin) { const f = this.frag; this.frag = null; if (f.op === 0x1) this.onText(Buffer.concat(f.parts).toString('utf8')); }
    }
  }
}

/* ---------- Conexões ---------- */
const roomApi = { censor: s => String(s).replace(/[^\x20-\x7E]/g, '') };
const perIp = new Map();
let total = 0;
// Medidor de banda de saída (só o que o servidor manda via WebSocket; o Render conta um pouco a mais por causa de TLS/TCP)
const stats = { since: Date.now(), out: 0, byType: {} };
const mb = n => Math.round(n / 1048576 * 100) / 100;
function statsJson() {
  const hours = (Date.now() - stats.since) / 3600000 || 1e-9;
  return {
    conexoes: total, horas_medidas: Math.round(hours * 100) / 100,
    saida_MB: mb(stats.out), MB_por_hora: mb(stats.out / hours), previsao_GB_por_dia: Math.round(stats.out / hours * 24 / 1073741824 * 100) / 100,
    por_tipo_MB: Object.fromEntries(Object.entries(stats.byType).sort((a, b) => b[1] - a[1]).map(([k, v]) => [k, mb(v)])),
  };
}
setInterval(() => console.log('[banda]', JSON.stringify(statsJson())), 10 * 60_000);
const hdr = n => 2 + (n < 126 ? 0 : n < 65536 ? 2 : 8);
const ipOf = req => (TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';
const safeEq = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };

const server = http.createServer(async (req, res) => {
  const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type,x-websim-user-id', 'access-control-allow-methods': 'GET,POST,OPTIONS' };
  try {
    if (req.method === 'OPTIONS') { res.writeHead(204, cors).end(); return; }
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/stats') {
      if (ADMIN_TOKEN && !safeEq(url.searchParams.get('token') || '', ADMIN_TOKEN)) { res.writeHead(403, cors).end(); return; }
      res.writeHead(200, { ...cors, 'content-type': 'application/json' }).end(JSON.stringify(statsJson(), null, 2)); return;
    }
    if (url.pathname === '/' || url.pathname === '/health') { res.writeHead(200, { ...cors, 'content-type': 'text/plain' }).end('gorilla server ok'); return; }
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
    const init = { method: req.method, headers };
    if (req.method === 'POST') {
      const parts = []; let size = 0;
      for await (const c of req) { size += c.length; if (size > 10_000) { res.writeHead(413, cors).end(); return; } parts.push(c); }
      init.body = Buffer.concat(parts);
    }
    const r = await api.fetch(new Request(url, init), { DB });
    res.writeHead(r.status, { ...cors, 'content-type': r.headers.get('content-type') || 'application/json' });
    res.end(Buffer.from(await r.arrayBuffer()));
  } catch (e) { console.error('http', e); res.writeHead(500, cors).end('{"error":"server"}'); }
});

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://x'), key = req.headers['sec-websocket-key'];
  const ip = ipOf(req);
  if (url.pathname !== '/ws' || !key || total >= MAX_CONN || (perIp.get(ip) || 0) >= MAX_PER_IP) { socket.destroy(); return; }
  const token = url.searchParams.get('token') || '';
  const username = ADMIN_TOKEN && token && safeEq(token, ADMIN_TOKEN) ? 'coolbean' : undefined;
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + crypto.createHash('sha1').update(key + GUID).digest('base64') + '\r\n\r\n');
  total++; perIp.set(ip, (perIp.get(ip) || 0) + 1);
  const conn = { id: crypto.randomBytes(6).toString('hex'), username, send: obj => {
    const s = JSON.stringify(obj), n = Buffer.byteLength(s), type = obj?.type || '?';
    stats.out += n + hdr(n); stats.byType[type] = (stats.byType[type] || 0) + n + hdr(n);
    peer.send(s);
  },
  sendBin: buf => {
    stats.out += buf.length + hdr(buf.length); stats.byType['snapshot-bin'] = (stats.byType['snapshot-bin'] || 0) + buf.length + hdr(buf.length);
    peer.sendBin(buf);
  } };
  const peer = new Peer(socket,
    text => { try { room.onMessage(conn, text, roomApi); } catch (e) { console.error('msg', e); } },
    () => { total--; perIp.set(ip, (perIp.get(ip) || 1) - 1); try { room.onClose(conn); } catch (e) { console.error('close', e); } });
  conn.peer = peer; peers.add(peer);
  peer.socket.on('close', () => peers.delete(peer));
  room.onConnect(conn);
});

const peers = new Set();
setInterval(() => { try { room.onTick(); } catch (e) { console.error('tick', e); } }, room.tickMs || 50);
setInterval(() => { // heartbeat: derruba conexões mortas (proxies fecham conexão ociosa)
  for (const p of peers) { if (!p.alive) { p.socket.destroy(); continue; } p.alive = false; p.socket.write(frame(0x9, Buffer.alloc(0))); }
}, 25_000);

server.listen(PORT, () => console.log(`gorilla server em :${PORT}  (ws /ws, api /api)${ADMIN_TOKEN ? '  [admin ativo]' : ''}`));
