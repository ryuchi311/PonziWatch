'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { MonitorDB } = require('./src/db');
const { MonitorScheduler } = require('./src/scheduler');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_COOKIE = 'psl_session';
const MAX_JSON_BODY = 256 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.txt': 'text/plain; charset=utf-8',
  '.ico': 'image/x-icon'
};

const db = new MonitorDB();
const sseClients = new Set();

function broadcast(eventName, data) {
  const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(payload);
    } catch {
      sseClients.delete(res);
    }
  }
}

const scheduler = new MonitorScheduler(db, (eventName, payload) => {
  broadcast(eventName, payload);
});

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) cookies[key] = decodeURIComponent(val);
  }
  return cookies;
}

function getAuthSession(req) {
  const cookies = parseCookies(req);
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  return db.getSession(token);
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_JSON_BODY) {
        const err = new Error('Request payload too large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error('Invalid JSON payload');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function requireAdmin(req, res) {
  const session = getAuthSession(req);
  if (!session) {
    sendJson(res, 401, { error: 'Admin authentication required' });
    return null;
  }
  return session;
}

function extractUrlsFromBulkInput(input) {
  if (Array.isArray(input)) {
    return input.map((v) => String(v || '').trim()).filter(Boolean);
  }
  const text = String(input || '');
  const results = [];
  const lines = text.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    // Extract explicit http(s) URLs if a line contains surrounding text or multiple URLs
    const matches = line.match(/https?:\/\/[^\s"'<>]+/gi);
    if (matches && matches.length > 0) {
      for (const m of matches) {
        results.push(m.replace(/[),.;]+$/, ''));
      }
    } else if (/^[a-z0-9.-]+\.[a-z]{2,}(\/\S*)?$/i.test(line)) {
      results.push(line);
    }
  }
  return results;
}

function csvEscape(value) {
  const str = value === null || value === undefined ? '' : String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function serveStaticFile(req, res, pathname) {
  let cleanPath = pathname;
  if (cleanPath === '/' || cleanPath === '') {
    cleanPath = '/index.html';
  } else if (cleanPath === '/admin' || cleanPath === '/admin/') {
    cleanPath = '/admin.html';
  }
  const resolvedPath = path.normalize(path.join(PUBLIC_DIR, cleanPath));
  if (!resolvedPath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.stat(resolvedPath, (err, stats) => {
    if (err || !stats.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }
    const ext = path.extname(resolvedPath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer'
    });
    fs.createReadStream(resolvedPath).pipe(res);
  });
}

async function handleApi(req, res, urlObj) {
  const { pathname, searchParams } = urlObj;
  const method = req.method;

  // Server-Sent Events stream
  if (method === 'GET' && pathname === '/api/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, scheduler: scheduler.getState() })}\n\n`);
    sseClients.add(res);
    req.on('close', () => {
      sseClients.delete(res);
    });
    return;
  }

function sha256(str) {
  return crypto.createHash('sha256').update(String(str)).digest('hex');
}

function getClientVoteHashes(req, bodyDeviceId = '') {
  const ip = (req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown')
    .toString()
    .split(',')[0]
    .trim();
  const cookies = parseCookies(req);
  let deviceId = String(bodyDeviceId || req.headers['x-device-id'] || cookies.psl_device || '').trim();
  if (!deviceId || deviceId.length < 8) {
    deviceId = crypto.randomBytes(16).toString('hex');
  }
  return {
    deviceId,
    ipHash: sha256(`ip:${ip}`),
    deviceHash: sha256(`dev:${deviceId}`)
  };
}

  // Dashboard snapshot
  if (method === 'GET' && pathname === '/api/dashboard') {
    const session = getAuthSession(req);
    const { ipHash, deviceHash } = getClientVoteHashes(req);
    return sendJson(res, 200, {
      sites: db.getAllSites(ipHash, deviceHash),
      summary: db.getSummaryStats(),
      incidents: db.getRecentIncidents(40),
      settings: db.getPublicSettings(),
      scheduler: scheduler.getState(),
      auth: {
        authenticated: Boolean(session),
        username: session ? session.username : null
      }
    });
  }

  // Auth status
  if (method === 'GET' && pathname === '/api/auth/me') {
    const session = getAuthSession(req);
    return sendJson(res, 200, {
      authenticated: Boolean(session),
      username: session ? session.username : null
    });
  }

  // Admin login
  if (method === 'POST' && pathname === '/api/auth/login') {
    const body = await readJsonBody(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    if (!db.verifyAdminCredentials(username, password)) {
      return sendJson(res, 401, { error: 'Invalid username or password' });
    }
    const session = db.createSession(username);
    const cookie = `${SESSION_COOKIE}=${encodeURIComponent(session.token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${7 * 24 * 60 * 60}`;
    return sendJson(
      res,
      200,
      { authenticated: true, username: session.username },
      { 'Set-Cookie': cookie }
    );
  }

  // Admin logout
  if (method === 'POST' && pathname === '/api/auth/logout') {
    const cookies = parseCookies(req);
    if (cookies[SESSION_COOKIE]) {
      db.deleteSession(cookies[SESSION_COOKIE]);
    }
    const clearCookie = `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
    return sendJson(res, 200, { authenticated: false }, { 'Set-Cookie': clearCookie });
  }

  // List sites
  if (method === 'GET' && pathname === '/api/sites') {
    return sendJson(res, 200, {
      sites: db.getAllSites(),
      summary: db.getSummaryStats()
    });
  }

  // Export report (JSON or CSV)
  if (method === 'GET' && pathname === '/api/export') {
    const format = (searchParams.get('format') || 'json').toLowerCase();
    const sites = db.getAllSites();
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');

    if (format === 'csv') {
      const headers = [
        'ID',
        'Name',
        'URL',
        'Category',
        'Status',
        'Active',
        'HTTP Status',
        'Response Time (ms)',
        'Resolved IP',
        'SSL Valid',
        'Issues',
        'Last Checked',
        'Notes'
      ];
      const rows = sites.map((s) => [
        s.id,
        s.name,
        s.url,
        s.category,
        s.status,
        s.isActive === null ? 'pending' : (s.isActive ? 'active' : 'not_active'),
        s.httpStatus ?? '',
        s.responseTimeMs ?? '',
        s.resolvedIp ?? '',
        s.sslValid === null ? 'n/a' : (s.sslValid ? 'valid' : 'invalid'),
        (s.issues || []).map((i) => i.title).join('; '),
        s.lastCheckedAt ?? '',
        s.notes ?? ''
      ]);
      const csv = [headers, ...rows].map((row) => row.map(csvEscape).join(',')).join('\r\n');
      res.writeHead(200, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="ponzi-monitor-${stamp}.csv"`,
        'X-Content-Type-Options': 'nosniff'
      });
      res.end(csv);
      return;
    }

    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': `attachment; filename="ponzi-monitor-${stamp}.json"`,
      'X-Content-Type-Options': 'nosniff'
    });
    res.end(
      JSON.stringify(
        {
          exportedAt: new Date().toISOString(),
          summary: db.getSummaryStats(),
          sites
        },
        null,
        2
      )
    );
    return;
  }

  // List incidents
  if (method === 'GET' && pathname === '/api/incidents') {
    const limit = Math.min(200, Math.max(1, Number(searchParams.get('limit') || 50)));
    return sendJson(res, 200, { incidents: db.getRecentIncidents(limit) });
  }

  // Add single site (Admin)
  if (method === 'POST' && pathname === '/api/sites') {
    if (!requireAdmin(req, res)) return;
    const body = await readJsonBody(req);
    try {
      const site = db.addSite({
        url: body.url,
        name: body.name,
        category: body.category,
        notes: body.notes
      });
      broadcast('site_added', { site, summary: db.getSummaryStats() });
      // Kick off immediate live check in background
      scheduler.checkSiteById(site.id, 'added').catch(() => {});
      return sendJson(res, 201, { site, summary: db.getSummaryStats() });
    } catch (err) {
      const code = err.code === 'DUPLICATE_URL' ? 409 : 400;
      return sendJson(res, code, { error: err.message });
    }
  }

  // Bulk add sites (Admin)
  if (method === 'POST' && pathname === '/api/sites/bulk') {
    if (!requireAdmin(req, res)) return;
    const body = await readJsonBody(req);
    const candidates = extractUrlsFromBulkInput(body.urls ?? body.text ?? '');
    if (candidates.length === 0) {
      return sendJson(res, 400, { error: 'No valid URLs found in input' });
    }
    if (candidates.length > 100) {
      return sendJson(res, 400, { error: 'Maximum 100 URLs can be added per batch' });
    }

    const added = [];
    const skipped = [];
    const errors = [];

    for (const rawUrl of candidates) {
      try {
        const site = db.addSite({
          url: rawUrl,
          category: body.category || 'Suspected Ponzi',
          notes: body.notes || ''
        });
        added.push(site);
        broadcast('site_added', { site, summary: db.getSummaryStats() });
      } catch (err) {
        if (err.code === 'DUPLICATE_URL') {
          skipped.push({ url: rawUrl, reason: 'Already monitored' });
        } else {
          errors.push({ url: rawUrl, reason: err.message });
        }
      }
    }

    // Trigger immediate live scans for newly added sites in parallel batches
    if (added.length > 0) {
      (async () => {
        const queue = [...added];
        const runWorker = async () => {
          while (queue.length > 0) {
            const item = queue.shift();
            if (item) await scheduler.checkSiteById(item.id, 'bulk_added');
          }
        };
        await Promise.all(Array.from({ length: Math.min(5, added.length) }, runWorker));
      })().catch(() => {});
    }

    return sendJson(res, 201, {
      added,
      skipped,
      errors,
      summary: db.getSummaryStats()
    });
  }

  // Trigger global scan (Admin)
  if (method === 'POST' && pathname === '/api/scan-all') {
    if (!requireAdmin(req, res)) return;
    scheduler.scanAll('manual_all').catch(() => {});
    return sendJson(res, 202, { started: true, scheduler: scheduler.getState() });
  }

  // Update settings / change password (Admin)
  if (method === 'PATCH' && pathname === '/api/settings') {
    if (!requireAdmin(req, res)) return;
    const body = await readJsonBody(req);

    if (body.checkIntervalSec !== undefined) {
      const sec = Math.round(Number(body.checkIntervalSec));
      if (!Number.isFinite(sec) || sec < 15 || sec > 3600) {
        return sendJson(res, 400, { error: 'Check interval must be between 15 and 3600 seconds' });
      }
      db.setSetting('check_interval_sec', String(sec));
      scheduler.reschedule();
    }

    if (body.requestTimeoutMs !== undefined) {
      const ms = Math.round(Number(body.requestTimeoutMs));
      if (!Number.isFinite(ms) || ms < 3000 || ms > 25000) {
        return sendJson(res, 400, { error: 'Timeout must be between 3000 and 25000 ms' });
      }
      db.setSetting('request_timeout_ms', String(ms));
    }

    if (body.retentionDays !== undefined) {
      const days = Math.round(Number(body.retentionDays));
      if (!Number.isFinite(days) || days < 7 || days > 3650) {
        return sendJson(res, 400, { error: 'Retention must be between 7 and 3650 days' });
      }
      db.setSetting('retention_days', String(days));
      db.pruneOldData();
    }

    if (body.newPassword !== undefined && String(body.newPassword).length > 0) {
      const username = db.getSetting('admin_username', 'admin');
      if (!db.verifyAdminCredentials(username, body.currentPassword || '')) {
        return sendJson(res, 400, { error: 'Current password is incorrect' });
      }
      try {
        db.updateAdminPassword(body.newPassword);
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    return sendJson(res, 200, {
      settings: db.getPublicSettings(),
      scheduler: scheduler.getState()
    });
  }

  // Single site routes: /api/sites/:id, /api/sites/:id/check, /api/sites/:id/logo, /api/sites/:id/vote, /api/sites/:id/report
  const siteMatch = pathname.match(/^\/api\/sites\/(\d+)(\/check|\/logo|\/vote|\/report)?$/);
  if (siteMatch) {
    const siteId = Number(siteMatch[1]);
    const subAction = siteMatch[2] || '';
    const isCheckAction = subAction === '/check';

    if (subAction === '/report' && method === 'POST') {
      const allowed = new Set(['paying', 'withdrawal_error', 'maintenance', 'slow', 'scam']);
      const body = await readJsonBody(req);
      const reason = String(body.reason || '').trim();
      if (!allowed.has(reason)) return sendJson(res, 400, { error: 'Invalid report option' });
      const { deviceId, ipHash, deviceHash } = getClientVoteHashes(req, body.deviceId);
      const result = db.toggleReport(siteId, reason, ipHash, deviceHash);
      const cookie = `psl_device=${encodeURIComponent(deviceId)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${365 * 24 * 60 * 60}`;
      return sendJson(res, 200, { ok: true, siteId, reason, ...result }, { 'Set-Cookie': cookie });
    }

    if (subAction === '/vote' && method === 'POST') {
      const body = await readJsonBody(req);
      const vote = body.vote === 'up' || body.vote === 'down' ? body.vote : null;
      if (!vote) return sendJson(res, 400, { error: 'Vote must be "up" or "down"' });
      const { deviceId, ipHash, deviceHash } = getClientVoteHashes(req, body.deviceId);
      try {
        const votes = db.castVote(siteId, vote, ipHash, deviceHash);
        const cookie = `psl_device=${encodeURIComponent(deviceId)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${365 * 24 * 60 * 60}`;
        return sendJson(res, 200, { ok: true, siteId, votes }, { 'Set-Cookie': cookie });
      } catch (err) {
        if (err.code === 'ALREADY_VOTED') {
          const votes = db.getVoteMap(ipHash, deviceHash)[siteId] || { up: 0, down: 0, userVote: err.existingVote };
          return sendJson(res, 409, { error: err.message, votes });
        }
        return sendJson(res, 400, { error: err.message });
      }
    }

    if (subAction === '/logo' && method === 'GET') {
      const row = db.db.prepare('SELECT hostname, logo_url, custom_logo FROM sites WHERE id = ?').get(siteId);
      if (!row) {
        res.writeHead(404);
        res.end();
        return;
      }
      if (row.custom_logo && row.custom_logo.startsWith('data:image/')) {
        const match = row.custom_logo.match(/^data:(image\/[a-z0-9.+-]+);base64,(.+)$/i);
        if (match) {
          const buf = Buffer.from(match[2], 'base64');
          res.writeHead(200, {
            'Content-Type': match[1],
            'Cache-Control': 'public, max-age=86400',
            'X-Content-Type-Options': 'nosniff'
          });
          res.end(buf);
          return;
        }
      }
      const fallbackUrl = `https://www.google.com/s2/favicons?domain=${encodeURIComponent(row.hostname)}&sz=64`;
      res.writeHead(302, { Location: row.logo_url || fallbackUrl, 'Cache-Control': 'public, max-age=3600' });
      res.end();
      return;
    }

    if (isCheckAction && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const site = db.getSiteById(siteId);
      if (!site) return sendJson(res, 404, { error: 'Site not found' });
      const updated = await scheduler.checkSiteById(siteId, 'manual');
      return sendJson(res, 200, { site: updated, summary: db.getSummaryStats() });
    }

    if (!isCheckAction && method === 'GET') {
      const site = db.getSiteById(siteId);
      if (!site) return sendJson(res, 404, { error: 'Site not found' });
      return sendJson(res, 200, {
        site,
        history: db.getSiteHistory(siteId, 40),
        incidents: db.getSiteIncidents(siteId, 25)
      });
    }

    if (!isCheckAction && method === 'PATCH') {
      if (!requireAdmin(req, res)) return;
      const body = await readJsonBody(req);
      const prev = db.getSiteById(siteId);
      if (!prev) return sendJson(res, 404, { error: 'Site not found' });
      try {
        const updated = db.updateSite(siteId, {
          name: body.name,
          url: body.url,
          category: body.category,
          notes: body.notes,
          paused: body.paused,
          customLogo: body.customLogo
        });
        broadcast('site_updated', { site: updated, summary: db.getSummaryStats() });
        const urlChanged = body.url !== undefined && updated.url !== prev.url;
        const resumed = prev.paused && !updated.paused;
        if ((urlChanged && !updated.paused) || resumed) {
          scheduler.checkSiteById(siteId, 'updated').catch(() => {});
        }
        return sendJson(res, 200, { site: updated, summary: db.getSummaryStats() });
      } catch (err) {
        const code = err.code === 'DUPLICATE_URL' ? 409 : 400;
        return sendJson(res, code, { error: err.message });
      }
    }

    if (!isCheckAction && method === 'DELETE') {
      if (!requireAdmin(req, res)) return;
      const deleted = db.deleteSite(siteId);
      if (!deleted) return sendJson(res, 404, { error: 'Site not found' });
      broadcast('site_deleted', { siteId, summary: db.getSummaryStats() });
      return sendJson(res, 200, { deleted: true, siteId, summary: db.getSummaryStats() });
    }
  }

  return sendJson(res, 404, { error: 'API endpoint not found' });
}

const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (urlObj.pathname.startsWith('/api/')) {
      await handleApi(req, res, urlObj);
      return;
    }
    serveStaticFile(req, res, urlObj.pathname);
  } catch (err) {
    console.error('[Server] Request error:', err);
    if (!res.headersSent) {
      sendJson(res, err.statusCode || 500, { error: err.message || 'Internal Server Error' });
    }
  }
});

// Keep SSE connections alive with periodic comment heartbeats
const sseKeepAlive = setInterval(() => {
  for (const res of sseClients) {
    try {
      res.write(': ping\n\n');
    } catch {
      sseClients.delete(res);
    }
  }
}, 20000);

server.listen(PORT, HOST, () => {
  const defaultPassNotice = process.env.ADMIN_PASSWORD ? '(from ADMIN_PASSWORD env)' : 'admin123';
  console.log(`\n=============================================================`);
  console.log(`  PonziWatch — Live Website Status & Issue Monitor`);
  console.log(`  Dashboard : http://${HOST}:${PORT}`);
  console.log(`  Admin     : ${db.getSetting('admin_username', 'admin')} / ${defaultPassNotice}`);
  console.log(`=============================================================\n`);
  scheduler.start();
});

process.on('SIGINT', () => {
  clearInterval(sseKeepAlive);
  scheduler.stop();
  server.close(() => process.exit(0));
});
