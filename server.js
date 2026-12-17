'use strict';

const http = require('http');
const net = require('net');
const tls = require('tls');
const { WebSocketServer } = require('ws');

const PORT = parseInt(process.env.PORT || '8080', 10);
const UUID = (process.env.UUID || '').toLowerCase();
// Optional upstream HTTPS proxy (e.g. URnetwork residential exit).
// When set, VLESS TCP connections egress through it instead of directly.
const UPSTREAM = process.env.UPSTREAM_PROXY || '';

// Open a TCP connection to host:port, via UPSTREAM CONNECT if configured.
// Calls cb(err, socket); any bytes the target sent early are unshifted.
function connectOut(host, port, cb) {
  if (!UPSTREAM) {
    const s = net.connect(port, host);
    s.once('connect', () => cb(null, s));
    s.once('error', cb);
    return;
  }
  let up;
  try { up = new URL(UPSTREAM); } catch (e) { cb(e); return; }
  const upPort = parseInt(up.port || '443', 10);
  const raw = net.connect(upPort, up.hostname);
  raw.once('error', cb);
  raw.once('connect', () => {
    const sock = up.protocol === 'https:'
      ? tls.connect({ socket: raw, servername: up.hostname })
      : raw;
    const readyEvent = up.protocol === 'https:' ? 'secureConnect' : 'connect';
    const onReady = () => {
      sock.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`);
      let buf = Buffer.alloc(0);
      const onData = (d) => {
        buf = Buffer.concat([buf, d]);
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) {
          if (buf.length > 16384) { sock.destroy(); cb(new Error('upstream header too big')); }
          return;
        }
        sock.removeListener('data', onData);
        const status = buf.subarray(0, idx).toString('latin1').split('\r\n')[0];
        if (!/ 200\b/.test(status)) {
          sock.destroy();
          cb(new Error(`upstream CONNECT failed: ${status}`));
          return;
        }
        const leftover = buf.subarray(idx + 4);
        if (leftover.length) sock.unshift(leftover);
        cb(null, sock);
      };
      sock.on('data', onData);
    };
    if (up.protocol === 'https:') sock.once(readyEvent, onReady);
    else onReady();
    sock.once('error', cb);
  });
}

// Nodes served by /sub (Render free services, verified 2026-12-15).
const NODES = [
  { remark: '美国俄勒冈机房', domain: 'node-ws-oregon.onrender.com' },
  { remark: '新加坡机房', domain: 'node-ws-singapore.onrender.com' },
  { remark: '美国随机出口', domain: 'node-ws-home.onrender.com' },
];

function buildSubscription() {
  const links = NODES.map(({ remark, domain }) => {
    const name = encodeURIComponent(remark);
    return (
      `vless://${UUID}@${domain}:443` +
      `?encryption=none&security=tls&type=ws&host=${domain}&path=%2Fws#${name}`
    );
  });
  return Buffer.from(links.join('\n'), 'utf8').toString('base64');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ok');
  } else if (url.pathname === '/sub') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(buildSubscription());
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found');
  }
});

const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/ws') {
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req);
    });
  } else {
    socket.destroy();
  }
});

// Parse a VLESS request header from `buf`.
// Returns { host, port, payload } or null if more bytes are needed.
// Throws on an invalid header.
function parseVlessHeader(buf) {
  if (buf.length < 18) return null;
  if (buf[0] !== 0) throw new Error('bad version');
  const uuid = [
    buf.subarray(1, 5).toString('hex'),
    buf.subarray(5, 7).toString('hex'),
    buf.subarray(7, 9).toString('hex'),
    buf.subarray(9, 11).toString('hex'),
    buf.subarray(11, 17).toString('hex'),
  ].join('-');
  if (!UUID || uuid !== UUID) throw new Error('uuid mismatch');
  const addonLen = buf[17];
  let off = 18 + addonLen;
  if (buf.length < off + 4) return null;
  const command = buf[off];
  if (command !== 1) throw new Error('only TCP is supported');
  const port = buf.readUInt16BE(off + 1);
  const addrType = buf[off + 3];
  off += 4;
  let host;
  if (addrType === 1) {
    if (buf.length < off + 4) return null;
    host = Array.from(buf.subarray(off, off + 4)).join('.');
    off += 4;
  } else if (addrType === 2) {
    if (buf.length < off + 1) return null;
    const len = buf[off];
    if (buf.length < off + 1 + len) return null;
    host = buf.subarray(off + 1, off + 1 + len).toString('utf8');
    off += 1 + len;
  } else if (addrType === 3) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':');
    off += 16;
  } else {
    throw new Error('bad address type');
  }
  return { host, port, payload: buf.subarray(off) };
}

wss.on('connection', (ws) => {
  let tcp = null;
  let headerBuf = Buffer.alloc(0);
  let established = false;

  const closeAll = () => {
    try { ws.close(); } catch (_) {}
    if (tcp) { try { tcp.destroy(); } catch (_) {} }
  };

  ws.on('message', (data) => {
    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (established) {
      if (tcp && !tcp.destroyed) tcp.write(chunk);
      return;
    }
    headerBuf = Buffer.concat([headerBuf, chunk]);
    if (headerBuf.length > 8192) { closeAll(); return; }
    let parsed;
    try {
      parsed = parseVlessHeader(headerBuf);
    } catch (e) {
      closeAll();
      return;
    }
    if (!parsed) return; // wait for more bytes
    established = true;
    headerBuf = Buffer.alloc(0);

    const pending = [];
    let connected = false;
    ws.on('message', (data) => {
      if (!connected) pending.push(Buffer.isBuffer(data) ? data : Buffer.from(data));
    });
    connectOut(parsed.host, parsed.port, (err, sock) => {
      if (err) { closeAll(); return; }
      tcp = sock;
      connected = true;
      tcp.setKeepAlive(true);
      // VLESS response header: version 0, no addons.
      ws.send(Buffer.from([0, 0]));
      if (parsed.payload.length) tcp.write(parsed.payload);
      for (const p of pending) tcp.write(p);
      pending.length = 0;
      tcp.on('data', (d) => {
        if (ws.readyState === ws.OPEN) ws.send(d);
      });
      tcp.on('error', closeAll);
      tcp.on('close', closeAll);
    });
  });

  ws.on('close', closeAll);
  ws.on('error', closeAll);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`listening on ${PORT}`);
  if (!UUID) console.warn('WARNING: UUID env var is not set; /ws will reject all connections');
});
