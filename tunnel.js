'use strict';

const net    = require('net');
const dns    = require('dns');
const http   = require('http');
const crypto = require('crypto');

// ============================================================
// 配置
// ============================================================
const PORT = parseInt(process.env.PORT || '8080', 10);
const TUNNEL_SECRET = process.env.RELAY_SECRET;
if (!TUNNEL_SECRET) {
  console.error('[fatal] RELAY_SECRET env var is required');
  process.exit(1);
}

// 调优参数
const UPSTREAM_CONNECT_TIMEOUT_MS = 10000;    // upstream 建连超时
const TCP_KEEPALIVE_MS            = 30000;    // TCP keepalive 间隔
const DNS_CACHE_TTL_MS            = 60000;    // DNS 缓存
const MAX_HEAD_BYTES              = 64 * 1024; // upgrade 前置数据上限

// [关键调优] HIGH_WATER 恢复到 512KB
// 原因：RTT 约 280ms 时，单条流要维持 1~2 MB/s 需要 ~300~560 KB 在途数据。
// 之前为了削锯齿调到 64KB，导致单流一旦丢包 cwnd 塌缩就再也起不来（30KB/s 锁死）。
// 内存核算：100 并发 × 2 socket × 512KB × ~1.5 = ~150MB
//          + Node 基础 ~60MB = ~210MB，在 256MB 预算内。
// 如需进一步压缩内存：Railway 环境变量设 HIGH_WATER=393216（384KB）。
const HIGH_WATER = parseInt(process.env.HIGH_WATER || (512 * 1024), 10);

// ============================================================
// DNS 缓存
// ============================================================
const dnsCache = new Map(); // host -> { addrs, expire }

function resolveHost(host) {
  const now = Date.now();
  const c = dnsCache.get(host);
  if (c && c.expire > now) return Promise.resolve(c.addrs);
  return new Promise((resolve, reject) => {
    dns.lookup(host, { all: true }, (err, addrs) => {
      if (err) return reject(err);
      dnsCache.set(host, { addrs, expire: now + DNS_CACHE_TTL_MS });
      if (dnsCache.size > 1024) {
        const t = Date.now();
        for (const [k, v] of dnsCache) if (v.expire <= t) dnsCache.delete(k);
      }
      resolve(addrs);
    });
  });
}

// ============================================================
// 工具
// ============================================================
function isPrivateIP(ip) {
  if (!ip) return true;
  const v4 = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const a = +v4[1], b = +v4[2];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
    return false;
  }
  const l = ip.toLowerCase();
  if (l === '::1' || l === '::') return true;
  if (l.startsWith('fc') || l.startsWith('fd')) return true;
  if (l.startsWith('fe80')) return true;
  if (l.startsWith('::ffff:')) return isPrivateIP(l.slice(7)); // IPv4-mapped
  return false;
}

function safeEq(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  try { return crypto.timingSafeEqual(ba, bb); } catch { return false; }
}

function log(...args) {
  console.log(Date.now(), ...args);
}

// ============================================================
// /speedtest：产生指定字节数的下行数据
//   GET /speedtest?bytes=50000000
// ============================================================
const SPEEDTEST_CHUNK   = 64 * 1024;
const SPEEDTEST_DEFAULT = 50 * 1024 * 1024;
const SPEEDTEST_MAX     = 1024 * 1024 * 1024;
const SPEEDTEST_BUF     = Buffer.alloc(SPEEDTEST_CHUNK, 0x41);

function handleSpeedtest(req, res, u) {
  let bytes = parseInt(u.searchParams.get('bytes') || '0', 10);
  if (!Number.isFinite(bytes) || bytes <= 0) bytes = SPEEDTEST_DEFAULT;
  if (bytes > SPEEDTEST_MAX) bytes = SPEEDTEST_MAX;

  res.writeHead(200, {
    'Content-Type':   'application/octet-stream',
    'Content-Length': bytes,
    'Cache-Control':  'no-store',
    'Connection':     'close',
  });

  if (req.method === 'HEAD') { res.end(); return; }

  let remaining = bytes;
  const start = Date.now();

  function writeNext() {
    while (remaining > 0) {
      const n = remaining >= SPEEDTEST_CHUNK ? SPEEDTEST_CHUNK : remaining;
      remaining -= n;
      const ok = (n === SPEEDTEST_CHUNK)
        ? res.write(SPEEDTEST_BUF)
        : res.write(SPEEDTEST_BUF.subarray(0, n));
      if (!ok) { res.once('drain', writeNext); return; }
    }
    res.end(() => {
      const ms   = Date.now() - start;
      const mbps = (bytes * 8 / 1e6) / (ms / 1000);
      log(`[speedtest] ${bytes} bytes in ${ms}ms = ${mbps.toFixed(2)} Mbps`);
    });
  }
  writeNext();
}

// ============================================================
// HTTP server
// ============================================================
const server = http.createServer({ highWaterMark: HIGH_WATER }, (req, res) => {
  let u;
  try { u = new URL(req.url, 'http://x'); }
  catch { res.writeHead(400); return res.end(); }

  if (u.pathname === '/speedtest') {
    return handleSpeedtest(req, res, u);
  }

  res.writeHead(404, { 'Content-Type': 'text/plain', 'Connection': 'close' });
  res.end('relay: only /tunnel and /speedtest are supported\n');
});

// 每个 TCP 连接：低延迟 + keepalive
server.on('connection', (sock) => {
  sock.setNoDelay(true);
  sock.setKeepAlive(true, TCP_KEEPALIVE_MS);
});

function fail(sock, code, msg) {
  try {
    sock.write(
      `HTTP/1.1 ${code} ${msg}\r\n` +
      `Connection: close\r\n` +
      `Content-Length: 0\r\n` +
      `\r\n`
    );
  } catch {}
  try { sock.destroy(); } catch {}
}

// ============================================================
// /tunnel 并发队列
// ============================================================
let activeTunnels = 0;
const MAX_TUNNELS = 100;
const tunnelQueue = [];

// ============================================================
// /tunnel upgrade
// ============================================================
server.on('upgrade', (req, socket, head) => {
  socket.setNoDelay(true);
  socket.setKeepAlive(true, TCP_KEEPALIVE_MS);

  let u;
  try { u = new URL(req.url, 'http://x'); }
  catch { return fail(socket, 400, 'Bad Request'); }

  if (!u.pathname.startsWith('/tunnel')) {
    return fail(socket, 400, 'Bad Request');
  }

  const sign    = req.headers['x-relay-sign'] || '';
  const host    = (u.searchParams.get('host') || '').trim();
  const portStr = u.searchParams.get('port') || '443';
  const port    = parseInt(portStr, 10);

  if (!safeEq(sign, TUNNEL_SECRET)) {
    log('[tunnel] reject sign');
    return fail(socket, 403, 'Forbidden');
  }
  if (!host || !/^[A-Za-z0-9_.\-]+$/.test(host) || host.length > 253) {
    log('[tunnel] reject host', JSON.stringify(host));
    return fail(socket, 400, 'Bad Request');
  }
  if (!Number.isFinite(port) || port < 1 || port > 65535) {
    log('[tunnel] reject port', portStr);
    return fail(socket, 400, 'Bad Request');
  }
  if (head.length > MAX_HEAD_BYTES) {
    return fail(socket, 413, 'Payload Too Large');
  }

  function processTunnel() {
    activeTunnels++;
    let slotReleased = false;

    function releaseSlot() {
      if (slotReleased) return;
      slotReleased = true;
      activeTunnels--;
      if (tunnelQueue.length > 0) {
        setImmediate(tunnelQueue.shift());
      }
    }

    resolveHost(host).then((addrs) => {
      const good = addrs.filter(a => !isPrivateIP(a.address));
      if (!good.length) {
        releaseSlot();
        log('[tunnel] reject private', host);
        return fail(socket, 403, 'Forbidden');
      }

      const upstream = net.connect({
        host: good[0].address,
        port,
        family: good[0].family,
        highWaterMark: HIGH_WATER,
      });
      upstream.setNoDelay(true);
      upstream.setKeepAlive(true, TCP_KEEPALIVE_MS);

      let connected = false;
      let done      = false;
      const start   = Date.now();

      const connectTimer = setTimeout(() => {
        if (connected) return;
        log('[tunnel] connect timeout', `${host}:${port}`);
        fail(socket, 504, 'Gateway Timeout');
        cleanup('connect_timeout');
      }, UPSTREAM_CONNECT_TIMEOUT_MS);

      function cleanup(reason) {
        if (done) return;
        done = true;
        clearTimeout(connectTimer);
        releaseSlot();

        if (connected) {
          log('[tunnel] close',
            `${host}:${port}`,
            `up=${upstream.bytesWritten}`,
            `down=${upstream.bytesRead}`,
            `ms=${Date.now() - start}`,
            `reason=${reason}`);
          // 已建连：优雅关闭，把剩余数据发出去后再断
          try { socket.destroySoon(); } catch {}
          try { upstream.destroySoon(); } catch {}
        } else {
          // 建连阶段：直接销毁
          try { upstream.destroy(); } catch {}
          try { socket.destroy(); } catch {}
        }
      }

      socket.on('error', (e) => cleanup('client_error:' + (e.code || '')));
      socket.on('close', ()   => cleanup('client_close'));
      upstream.on('close', () => cleanup('upstream_close'));
      upstream.on('error', (e) => {
        if (!connected) {
          fail(socket, 502, 'Bad Gateway');
          cleanup('connect_error:' + (e.code || ''));
        } else {
          cleanup('upstream_error:' + (e.code || ''));
        }
      });

      upstream.once('connect', () => {
        if (done) return;
        connected = true;
        clearTimeout(connectTimer);

        socket.write(
          'HTTP/1.1 101 Switching Protocols\r\n' +
          'Upgrade: websocket\r\n' +
          'Connection: Upgrade\r\n' +
          '\r\n'
        );

        if (head && head.length) upstream.write(head);

        socket.pipe(upstream);
        upstream.pipe(socket);

        log('[tunnel] open',
          `${host}:${port}`,
          '->', good[0].address,
          'ms=' + (Date.now() - start));
      });
    }).catch((e) => {
      releaseSlot();
      log('[tunnel] dns error', host, e.code || '');
      fail(socket, 502, 'Bad Gateway');
    });
  }

  if (activeTunnels >= MAX_TUNNELS) {
    tunnelQueue.push(processTunnel);
  } else {
    processTunnel();
  }
});

// ============================================================
// 优雅退出
// ============================================================
const activeSockets = new Set();
server.on('connection', (s) => {
  activeSockets.add(s);
  s.on('close', () => activeSockets.delete(s));
});

function shutdown(sig) {
  log(`[shutdown] ${sig}, active=${activeSockets.size}`);
  server.close(() => process.exit(0));
  for (const s of activeSockets) { try { s.destroy(); } catch {} }
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT',  () => shutdown('SIGINT'));

// ============================================================
// 启动
// ============================================================
server.listen(PORT, '0.0.0.0', () => {
  log(`[relay] listening on :${PORT}, highWater=${HIGH_WATER}`);
  log(`[relay] speedtest: GET /speedtest?bytes=50000000`);
});
