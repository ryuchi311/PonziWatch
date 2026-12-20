// Cloudflare Workers entrypoint for PonziWatch (D1 + Static Assets + Cron Triggers)

const SESSION_COOKIE = 'psl_session';
const MAX_BODY_BYTES = 96 * 1024;
const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const INITIAL_SEED_SITES = [
  { name: 'Paqnora', url: 'https://www.paqnora.wang/#/register?refid=Q7o8y2H1', category: 'Suspected Ponzi', notes: '' },
  { name: 'BetaBot', url: 'https://betabot.one/pages/register?ref=61DFC0DF', category: 'Suspected Ponzi', notes: '' },
  { name: 'Phdydo', url: 'https://phdydo.com/register?code=GE7BJN', category: 'Suspected Ponzi', notes: '' },
  { name: 'Nvidia 519', url: 'http://nvidia.519.rest/login/?ref=9067960', category: 'Impersonation / Ponzi', notes: '' },
  { name: 'Grid-Earn', url: 'https://grid-earn.com/register?code=BD829X', category: 'Suspected Ponzi', notes: '' }
];

// --- Crypto helpers (Web Crypto API) ---
function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function hashPassword(password, saltHex) {
  const salt = saltHex ? fromHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(password)),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return `pbkdf2:${toHex(salt)}:${toHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  if (!stored || !stored.startsWith('pbkdf2:')) return false;
  const parts = stored.split(':');
  if (parts.length !== 3) return false;
  const computed = await hashPassword(password, parts[1]);
  const a = new TextEncoder().encode(computed);
  const b = new TextEncoder().encode(stored);
  return constantTimeEqual(a, b);
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str)));
  return toHex(new Uint8Array(buf));
}

function randomTokenHex(len = 32) {
  return toHex(crypto.getRandomValues(new Uint8Array(len)));
}

// --- URL & parsing helpers ---
function normalizeUrlInput(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) throw new Error('URL is required');
  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid URL: ${trimmed}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are supported');
  }
  if (!parsed.hostname || !parsed.hostname.includes('.')) {
    throw new Error(`Invalid hostname in URL: ${trimmed}`);
  }
  return { url: parsed.href, hostname: parsed.hostname.toLowerCase(), protocol: parsed.protocol };
}

function deriveNameFromHost(hostname) {
  const clean = hostname.replace(/^www\./i, '');
  const parts = clean.split('.');
  const label = parts.length >= 2 ? parts[0] : clean;
  return label
    .split(/[-_]+/)
    .filter(Boolean)
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join(' ') || clean;
}

function extractRootDomain(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^www\./, '');
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  const secondLast = parts[parts.length - 2];
  const last = parts[parts.length - 1];
  if (last.length === 2 && ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac'].includes(secondLast) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function extractLogoUrl(html, baseUrl) {
  let origin;
  try {
    origin = new URL(baseUrl).origin;
  } catch {
    return null;
  }
  if (html) {
    const clean = html.replace(/<!--[\s\S]*?-->/g, '');
    // Match <link ... rel="...icon..." ... href="..."> in either attribute order
    const linkMatches = clean.match(/<link\b[^>]*>/gi) || [];
    const candidates = [];
    for (const tag of linkMatches) {
      const relMatch = tag.match(/\brel\s*=\s*["']([^"']+)["']/i);
      const hrefMatch = tag.match(/\bhref\s*=\s*["']([^"']+)["']/i);
      if (!relMatch || !hrefMatch) continue;
      const rel = relMatch[1].toLowerCase();
      const href = hrefMatch[1].trim();
      if (!href || href.startsWith('data:')) continue;
      if (rel.includes('apple-touch-icon')) {
        candidates.push({ priority: 1, href });
      } else if (rel.includes('icon')) {
        candidates.push({ priority: 2, href });
      }
    }
    candidates.sort((a, b) => a.priority - b.priority);
    for (const c of candidates) {
      try {
        const resolved = new URL(c.href, baseUrl);
        if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
          return resolved.href;
        }
      } catch {}
    }
  }
  return `${origin}/favicon.ico`;
}

function extractHtmlTitle(html) {
  if (!html) return null;
  const withoutComments = html.replace(/<!--[\s\S]*?-->/g, '');
  const match = withoutComments.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!match) return null;
  const decoded = match[1]
    .replace(/\s+/g, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .trim();
  return decoded ? decoded.slice(0, 140) : null;
}

function extractUrlsFromBulkInput(input) {
  if (Array.isArray(input)) return input.map((v) => String(v || '').trim()).filter(Boolean);
  const results = [];
  for (const rawLine of String(input || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    const matches = line.match(/https?:\/\/[^\s"'<>]+/gi);
    if (matches && matches.length > 0) {
      for (const m of matches) results.push(m.replace(/[),.;]+$/, ''));
    } else if (/^[a-z0-9.-]+\.[a-z]{2,}(\/\S*)?$/i.test(line)) {
      results.push(line);
    }
  }
  return results;
}

function csvEscape(value) {
  const str = value === null || value === undefined ? '' : String(value);
  return /[",\n\r]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

// --- Bounded response text reader ---
async function readBoundedText(response, maxBytes = MAX_BODY_BYTES) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let total = 0;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done) break;
      const chunk = value.byteLength > maxBytes - total ? value.subarray(0, maxBytes - total) : value;
      text += decoder.decode(chunk, { stream: true });
      total += chunk.byteLength;
    }
  } finally {
    try { await reader.cancel(); } catch {}
  }
  return text;
}

// --- DNS-over-HTTPS IP Lookup (for Cloudflare Workers) ---
async function lookupResolvedIp(hostname) {
  if (!hostname) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) return hostname;
  try {
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`, {
      headers: { Accept: 'application/dns-json' },
      signal: AbortSignal.timeout(4000)
    });
    if (!res.ok) return null;
    const json = await res.json();
    const ans = (Array.isArray(json.Answer) ? json.Answer : []).find((a) => a && a.type === 1 && a.data);
    return ans ? String(ans.data) : null;
  } catch {
    return null;
  }
}

// --- Website & RDAP Checker ---
async function lookupDomainRegistration(hostname) {
  const rootDomain = extractRootDomain(hostname);
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(rootDomain)}`, {
      headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'PonziWatch/1.0' },
      redirect: 'follow',
      signal: AbortSignal.timeout(7000)
    });
    if (!res.ok) return null;
    const json = await res.json();
    const reg = (Array.isArray(json.events) ? json.events : []).find(
      (e) => e && e.eventAction === 'registration' && e.eventDate
    );
    if (!reg) return null;
    const d = new Date(reg.eventDate);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  } catch {
    return null;
  }
}

async function checkWebsite(url, timeoutMs = 10000) {
  const checkedAt = new Date().toISOString();
  const startedAt = Date.now();
  const issues = [];
  const initialParsed = new URL(url);
  const initialRoot = extractRootDomain(initialParsed.hostname);

  if (initialParsed.protocol === 'http:') {
    issues.push({
      code: 'NO_HTTPS',
      severity: 'warning',
      title: 'Unencrypted HTTP (No SSL)',
      message: 'Monitored URL uses plain HTTP without TLS encryption.'
    });
  }

  let res;
  try {
    res = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
      },
      signal: AbortSignal.timeout(timeoutMs)
    });
  } catch (err) {
    const isTimeout = err.name === 'TimeoutError' || /timeout|aborted/i.test(err.message || '');
    issues.push({
      code: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR',
      severity: 'critical',
      title: isTimeout ? 'Connection Timed Out' : 'Site Unreachable',
      message: isTimeout
        ? `Target server did not respond within ${timeoutMs}ms.`
        : `Failed to connect to target (${err.message || 'Network/DNS/TLS error'}).`
    });
    return {
      status: 'inactive',
      isActive: false,
      httpStatus: null,
      responseTimeMs: Date.now() - startedAt,
      resolvedIp: null,
      finalUrl: url,
      pageTitle: null,
      serverHeader: null,
      sslValid: initialParsed.protocol === 'https:' ? false : null,
      issues,
      errorSummary: isTimeout ? 'Connection Timed Out' : 'Site Unreachable',
      checkedAt
    };
  }

  const responseTimeMs = Date.now() - startedAt;
  const statusCode = res.status;
  const finalUrl = res.url || url;
  const serverHeader = res.headers.get('server') ? res.headers.get('server').slice(0, 80) : null;
  const body = await readBoundedText(res);
  const pageTitle = extractHtmlTitle(body);
  const logoUrl = extractLogoUrl(body, finalUrl);
  const finalParsed = new URL(finalUrl);

  if (initialParsed.protocol === 'http:' && finalParsed.protocol === 'https:') {
    const httpIssue = issues.find((i) => i.code === 'NO_HTTPS');
    if (httpIssue) {
      httpIssue.title = 'HTTP Link (Redirects to HTTPS)';
      httpIssue.message = 'Monitored URL starts with unencrypted http://, though the server redirected to HTTPS.';
    }
  }

  if (extractRootDomain(finalParsed.hostname) !== initialRoot) {
    issues.push({
      code: 'CROSS_DOMAIN_REDIRECT',
      severity: 'warning',
      title: 'External Domain Redirect',
      message: `Redirected from ${initialParsed.hostname} to ${finalParsed.hostname}.`
    });
  }

  if (responseTimeMs > 3500) {
    issues.push({
      code: 'SLOW_RESPONSE',
      severity: 'warning',
      title: `Slow Response (${responseTimeMs}ms)`,
      message: 'Server took longer than 3.5 seconds to respond.'
    });
  }

  const lowerTitle = String(pageTitle || '').toLowerCase();
  const lowerBody = body.slice(0, 24000).toLowerCase();
  const lowerServer = String(serverHeader || '').toLowerCase();

  let isActive = true;
  let errorSummary = null;

  if (statusCode >= 520 && statusCode <= 530) {
    isActive = false;
    errorSummary = `Cloudflare Error ${statusCode}`;
    issues.push({ code: 'CLOUDFLARE_ORIGIN_ERROR', severity: 'critical', title: errorSummary, message: `Cloudflare gateway reported HTTP ${statusCode}.` });
  } else if (/account\s+suspended|website\s+has\s+been\s+suspended|cgi-sys\/suspendedpage/i.test(lowerTitle + ' ' + lowerBody)) {
    isActive = false;
    errorSummary = 'Hosting Account Suspended';
    issues.push({ code: 'ACCOUNT_SUSPENDED', severity: 'critical', title: errorSummary, message: 'Page displays a hosting suspension notice.' });
  } else if (/domain\s+(name\s+)?is\s+for\s+sale|buy\s+this\s+domain|domain\s+is\s+parked|sedoparking|afternic\.com/i.test(lowerTitle + ' ' + lowerBody)) {
    isActive = false;
    errorSummary = 'Domain Parked / For Sale';
    issues.push({ code: 'DOMAIN_PARKED', severity: 'critical', title: errorSummary, message: 'Domain resolves to a parking or domain-for-sale page.' });
  } else if ((statusCode === 403 || statusCode === 429 || statusCode === 503) && (lowerTitle.includes('just a moment') || lowerServer.includes('cloudflare'))) {
    isActive = false;
    errorSummary = `Website Down / Blocked (HTTP ${statusCode})`;
    issues.push({ code: 'WAF_CHALLENGE', severity: 'critical', title: errorSummary, message: 'Website is inaccessible behind a WAF / anti-bot challenge.' });
  } else if (statusCode >= 500) {
    isActive = false;
    errorSummary = `HTTP ${statusCode} Server Error`;
    issues.push({ code: 'HTTP_SERVER_ERROR', severity: 'critical', title: errorSummary, message: `Server returned HTTP ${statusCode}.` });
  } else if (statusCode === 404 || statusCode === 410) {
    isActive = false;
    errorSummary = `HTTP ${statusCode} Not Found`;
    issues.push({ code: 'HTTP_NOT_FOUND', severity: 'critical', title: errorSummary, message: 'Target endpoint no longer exists.' });
  } else if (statusCode === 403 || statusCode === 429) {
    isActive = false;
    errorSummary = `Website Down / Restricted (HTTP ${statusCode})`;
    issues.push({ code: 'HTTP_RESTRICTED', severity: 'critical', title: errorSummary, message: `Server returned HTTP ${statusCode} — website is not accessible.` });
  } else if (statusCode >= 400) {
    isActive = false;
    errorSummary = `HTTP ${statusCode} Error`;
    issues.push({ code: 'HTTP_CLIENT_ERROR', severity: 'critical', title: errorSummary, message: `Server returned HTTP ${statusCode}.` });
  }

  const status = !isActive ? 'inactive' : issues.length > 0 ? 'degraded' : 'active';
  return {
    status,
    isActive,
    httpStatus: statusCode,
    responseTimeMs,
    resolvedIp: null,
    finalUrl,
    pageTitle,
    logoUrl,
    serverHeader,
    sslValid: finalParsed.protocol === 'https:' ? true : null,
    issues,
    errorSummary,
    checkedAt
  };
}

// --- D1 Database Layer ---
async function ensureSchema(env) {
  const db = env.DB;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, username TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sites (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'Suspected Ponzi', notes TEXT NOT NULL DEFAULT '', paused INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending', is_active INTEGER, http_status INTEGER, response_time_ms INTEGER,
      resolved_ip TEXT, final_url TEXT, page_title TEXT, server_header TEXT, ssl_valid INTEGER, ssl_issuer TEXT,
      ssl_expires_at TEXT, ssl_days_remaining INTEGER, domain_registered_at TEXT, logo_url TEXT, issues_json TEXT NOT NULL DEFAULT '[]',
      last_error TEXT, last_checked_at TEXT, last_status_change_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, status TEXT NOT NULL, is_active INTEGER NOT NULL,
      http_status INTEGER, response_time_ms INTEGER, resolved_ip TEXT, final_url TEXT, page_title TEXT, ssl_valid INTEGER,
      issues_json TEXT NOT NULL DEFAULT '[]', error_summary TEXT, checked_at TEXT NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS incidents (
      id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, site_name TEXT NOT NULL, site_url TEXT NOT NULL,
      event_type TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL, details TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS votes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      site_id INTEGER NOT NULL,
      vote TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      device_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE(site_id, ip_hash),
      UNIQUE(site_id, device_hash)
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS site_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      site_id INTEGER NOT NULL,
      reason TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      device_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE(site_id, reason, ip_hash),
      UNIQUE(site_id, reason, device_hash)
    )`)
  ]);

  // Safe migration for existing D1 databases
  try {
    await db.prepare('ALTER TABLE sites ADD COLUMN logo_url TEXT').run();
  } catch {}
  try {
    await db.prepare('ALTER TABLE sites ADD COLUMN custom_logo TEXT').run();
  } catch {}
  try {
    await db.prepare('ALTER TABLE sites ADD COLUMN ai_analysis TEXT').run();
  } catch {}
  try {
    await db.prepare('ALTER TABLE sites ADD COLUMN ai_risk_level TEXT').run();
  } catch {}
  try {
    await db.prepare('ALTER TABLE sites ADD COLUMN ai_analyzed_at TEXT').run();
  } catch {}
  try {
    await db.prepare('ALTER TABLE sites ADD COLUMN scammed INTEGER NOT NULL DEFAULT 0').run();
  } catch {}

  const seeded = await db.prepare('SELECT value FROM settings WHERE key = ?').bind('seeded').first();
  if (!seeded) {
    const defaultUser = env.ADMIN_USER || 'admin';
    const defaultPass = env.ADMIN_PASSWORD || 'admin123';
    const passHash = await hashPassword(defaultPass);
    await db.batch([
      db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)').bind('admin_username', defaultUser),
      db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)').bind('admin_password_hash', passHash),
      db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)').bind('check_interval_sec', '300'),
      db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)').bind('request_timeout_ms', '10000'),
      db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)').bind('retention_days', '180'),
      db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)').bind('seeded', '1')
    ]);

    const now = new Date().toISOString();
    for (const item of INITIAL_SEED_SITES) {
      const norm = normalizeUrlInput(item.url);
      await db.prepare(
        `INSERT OR IGNORE INTO sites (name, url, hostname, category, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
      ).bind(item.name, norm.url, norm.hostname, item.category, item.notes, now, now).run();
    }
  }
}

function hydrateSite(row, recentChecks = []) {
  if (!row) return null;
  let issues = [];
  try { issues = JSON.parse(row.issues_json || '[]'); } catch {}
  const total = recentChecks.length;
  const activeCount = recentChecks.filter((c) => c.is_active === 1).length;
  return {
    id: row.id,
    name: row.name,
    url: row.url,
    hostname: row.hostname,
    category: row.category,
    notes: row.notes,
    paused: Boolean(row.paused),
    scammed: Boolean(row.scammed),
    status: row.paused ? 'paused' : row.status,
    rawStatus: row.status,
    isActive: row.is_active === null ? null : Boolean(row.is_active),
    httpStatus: row.http_status,
    responseTimeMs: row.response_time_ms,
    resolvedIp: row.resolved_ip,
    finalUrl: row.final_url,
    pageTitle: row.page_title,
    serverHeader: row.server_header,
    sslValid: row.ssl_valid === null ? null : Boolean(row.ssl_valid),
    sslIssuer: row.ssl_issuer,
    sslExpiresAt: row.ssl_expires_at,
    sslDaysRemaining: row.ssl_days_remaining,
    domainRegisteredAt: row.domain_registered_at,
    logoUrl: row.logo_url || null,
    hasCustomLogo: Boolean(row.custom_logo),
    aiAnalysis: row.ai_analysis || null,
    aiRiskLevel: row.ai_risk_level || null,
    aiAnalyzedAt: row.ai_analyzed_at || null,
    issues,
    lastError: row.last_error,
    lastCheckedAt: row.last_checked_at,
    lastStatusChangeAt: row.last_status_change_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    uptimePct: total > 0 ? Math.round((activeCount / total) * 100) : null,
    recentChecks: recentChecks.slice(0, 20).reverse().map((c) => ({
      id: c.id,
      status: c.status,
      isActive: Boolean(c.is_active),
      httpStatus: c.http_status,
      responseTimeMs: c.response_time_ms,
      errorSummary: c.error_summary,
      checkedAt: c.checked_at
    }))
  };
}

async function getVoteMap(db, ipHash, deviceHash) {
  const { results: counts } = await db
    .prepare(`SELECT site_id, SUM(CASE WHEN vote = 'up' THEN 1 ELSE 0 END) AS up_cnt, SUM(CASE WHEN vote = 'down' THEN 1 ELSE 0 END) AS down_cnt FROM votes GROUP BY site_id`)
    .all();
  const map = {};
  for (const r of counts) {
    map[r.site_id] = { up: Number(r.up_cnt || 0), down: Number(r.down_cnt || 0), userVote: null };
  }
  if (ipHash || deviceHash) {
    const { results: mine } = await db
      .prepare('SELECT site_id, vote FROM votes WHERE ip_hash = ? OR device_hash = ?')
      .bind(ipHash || '', deviceHash || '')
      .all();
    for (const r of mine) {
      if (!map[r.site_id]) map[r.site_id] = { up: 0, down: 0, userVote: null };
      map[r.site_id].userVote = r.vote;
    }
  }
  return map;
}

const ALLOWED_REPORT_REASONS = new Set(['paying', 'withdrawal_error', 'maintenance', 'slow', 'scam']);

async function getReportMap(db, ipHash, deviceHash) {
  const { results: counts } = await db
    .prepare('SELECT site_id, reason, COUNT(*) AS cnt FROM site_reports GROUP BY site_id, reason')
    .all();
  const map = {};
  for (const r of counts) {
    if (!map[r.site_id]) map[r.site_id] = { counts: {}, userReports: [] };
    map[r.site_id].counts[r.reason] = Number(r.cnt || 0);
  }
  if (ipHash || deviceHash) {
    const { results: mine } = await db
      .prepare('SELECT DISTINCT site_id, reason FROM site_reports WHERE ip_hash = ? OR device_hash = ?')
      .bind(ipHash || '', deviceHash || '')
      .all();
    for (const r of mine) {
      if (!map[r.site_id]) map[r.site_id] = { counts: {}, userReports: [] };
      if (!map[r.site_id].userReports.includes(r.reason)) {
        map[r.site_id].userReports.push(r.reason);
      }
    }
  }
  return map;
}

async function getAllSites(db, voteMap = {}, reportMap = {}) {
  const { results: rows } = await db.prepare('SELECT * FROM sites ORDER BY id ASC').all();
  const sites = [];
  for (const row of rows) {
    const { results: checks } = await db
      .prepare('SELECT id, status, is_active, http_status, response_time_ms, error_summary, checked_at FROM checks WHERE site_id = ? ORDER BY id DESC LIMIT 25')
      .bind(row.id)
      .all();
    const hydrated = hydrateSite(row, checks);
    const v = voteMap[row.id] || { up: 0, down: 0, userVote: null };
    hydrated.votes = v;
    hydrated.reports = reportMap[row.id] || { counts: {}, userReports: [] };
    sites.push(hydrated);
  }
  return sites;
}

async function getSiteById(db, id) {
  const row = await db.prepare('SELECT * FROM sites WHERE id = ?').bind(id).first();
  if (!row) return null;
  const { results: checks } = await db
    .prepare('SELECT * FROM checks WHERE site_id = ? ORDER BY id DESC LIMIT 40')
    .bind(id)
    .all();
  return hydrateSite(row, checks);
}

async function getPublicSettings(db) {
  const { results } = await db.prepare('SELECT key, value FROM settings').all();
  const map = Object.fromEntries(results.map((r) => [r.key, r.value]));
  return {
    checkIntervalSec: Number(map.check_interval_sec || 300),
    requestTimeoutMs: Number(map.request_timeout_ms || 10000),
    retentionDays: Number(map.retention_days || 180),
    adminUsername: map.admin_username || 'admin'
  };
}

async function checkAndRecordSite(db, site) {
  const settings = await getPublicSettings(db);
  const [result, regDate, resolvedIp] = await Promise.all([
    checkWebsite(site.url, settings.requestTimeoutMs),
    site.domainRegisteredAt ? Promise.resolve(null) : lookupDomainRegistration(site.hostname),
    lookupResolvedIp(site.hostname)
  ]);

  const now = result.checkedAt;
  const issuesJson = JSON.stringify(result.issues || []);
  const statusChanged = site.rawStatus !== 'pending' && site.rawStatus !== result.status;
  const nextChangeAt = statusChanged || site.rawStatus === 'pending' ? now : site.lastStatusChangeAt;

  await db.batch([
    db.prepare(`
      UPDATE sites SET status = ?, is_active = ?, http_status = ?, response_time_ms = ?, resolved_ip = COALESCE(?, resolved_ip), final_url = ?,
      page_title = ?, server_header = ?, ssl_valid = ?, domain_registered_at = COALESCE(?, domain_registered_at),
      logo_url = COALESCE(?, logo_url),
      issues_json = ?, last_error = ?, last_checked_at = ?, last_status_change_at = ?, updated_at = ?
      WHERE id = ?
    `).bind(
      result.status, result.isActive ? 1 : 0, result.httpStatus, result.responseTimeMs, resolvedIp, result.finalUrl,
      result.pageTitle, result.serverHeader, result.sslValid === null ? null : (result.sslValid ? 1 : 0),
      regDate, result.logoUrl ?? null, issuesJson, result.errorSummary, now, nextChangeAt, now, site.id
    ),
    db.prepare(`
      INSERT INTO checks (site_id, status, is_active, http_status, response_time_ms, resolved_ip, final_url, page_title, ssl_valid, issues_json, error_summary, checked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      site.id, result.status, result.isActive ? 1 : 0, result.httpStatus, result.responseTimeMs, resolvedIp,
      result.finalUrl, result.pageTitle, result.sslValid === null ? null : (result.sslValid ? 1 : 0),
      issuesJson, result.errorSummary, now
    )
  ]);

  if (statusChanged || (site.rawStatus === 'pending' && result.issues.length > 0)) {
    const severity = result.status === 'inactive' ? 'critical' : result.status === 'degraded' ? 'warning' : 'info';
    const summary = result.status === 'inactive'
      ? `Site went NOT ACTIVE (${result.errorSummary || 'Unreachable'})`
      : result.status === 'degraded'
        ? `Site active with issues detected`
        : `Site is ACTIVE (HTTP ${result.httpStatus ?? 200})`;
    const details = result.issues.map((i) => i.message).join(' | ');
    await db.prepare(
      'INSERT INTO incidents (site_id, site_name, site_url, event_type, severity, summary, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).bind(site.id, site.name, site.url, result.status, severity, summary, details, now).run();
  }

  return getSiteById(db, site.id);
}

async function pruneOldData(db) {
  const settings = await getPublicSettings(db);
  const days = Math.max(1, settings.retentionDays || 180);
  const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
  await db.batch([
    db.prepare('DELETE FROM checks WHERE checked_at < ?').bind(cutoff),
    db.prepare('DELETE FROM incidents WHERE created_at < ?').bind(cutoff),
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(new Date().toISOString())
  ]);
}

async function scanAllSites(db) {
  const sites = (await getAllSites(db)).filter((s) => !s.paused);
  for (const site of sites) {
    try {
      await checkAndRecordSite(db, site);
    } catch (err) {
      console.error(`Scan failed for site #${site.id}:`, err);
    }
  }
  await pruneOldData(db);
}

// --- HTTP helpers ---
function jsonRes(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      ...extraHeaders
    }
  });
}

function getCookie(req, name) {
  const header = req.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return null;
}

async function getAuthSession(req, db) {
  const token = getCookie(req, SESSION_COOKIE);
  if (!token) return null;
  const row = await db.prepare('SELECT token, username, expires_at FROM sessions WHERE token = ?').bind(token).first();
  if (!row) return null;
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    await db.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
    return null;
  }
  return row;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname, searchParams } = url;

    if (!pathname.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    if (!env.DB) {
      return jsonRes({ error: 'D1 database binding (DB) is not configured yet in Cloudflare.' }, 503);
    }

    await ensureSchema(env);
    const db = env.DB;
    const method = request.method;

    // SSE endpoint: gracefully indicate polling mode on Workers
    if (method === 'GET' && pathname === '/api/events') {
      return new Response(null, { status: 204 });
    }

    if (method === 'GET' && pathname === '/api/dashboard') {
      const clientIp = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || 'unknown';
      const clientDevice = request.headers.get('X-Device-Id') || getCookie(request, 'psl_device') || '';
      const ipHash = await sha256Hex(`ip:${clientIp}`);
      const deviceHash = clientDevice ? await sha256Hex(`dev:${clientDevice}`) : '';
      const [voteMap, reportMap] = await Promise.all([
        getVoteMap(db, ipHash, deviceHash),
        getReportMap(db, ipHash, deviceHash)
      ]);

      const [sites, settings, session, incRes] = await Promise.all([
        getAllSites(db, voteMap, reportMap),
        getPublicSettings(db),
        getAuthSession(request, db),
        db.prepare('SELECT * FROM incidents ORDER BY id DESC LIMIT 40').all()
      ]);
      // Kick off first scan automatically if all sites are still pending
      if (sites.length > 0 && sites.every((s) => s.status === 'pending')) {
        ctx.waitUntil(scanAllSites(db));
      }
      const incidents = incRes.results.map((r) => ({
        id: r.id, siteId: r.site_id, siteName: r.site_name, siteUrl: r.site_url,
        eventType: r.event_type, severity: r.severity, summary: r.summary, details: r.details, createdAt: r.created_at
      }));
      return jsonRes({
        sites,
        incidents,
        settings,
        scheduler: { isScanningAll: false, checkingSiteIds: [], intervalSec: settings.checkIntervalSec, nextScanAt: null },
        auth: { authenticated: Boolean(session), username: session ? session.username : null }
      });
    }

    if (method === 'POST' && pathname === '/api/auth/login') {
      const body = await request.json().catch(() => ({}));
      const username = String(body.username || '').trim();
      const password = String(body.password || '');

      const envSuperUser = env.SUPER_ADMIN_USER || env.ADMIN_USER || '';
      const envSuperPass = env.SUPER_ADMIN_PASSWORD || env.ADMIN_PASSWORD || '';

      let authOk = false;
      let role = 'admin';

      if (envSuperPass) {
        // Strict Super Admin authentication via Cloudflare Environment Variables / Secrets
        const expectedUser = envSuperUser || 'admin';
        const a = new TextEncoder().encode(password);
        const b = new TextEncoder().encode(String(envSuperPass));
        if (username === expectedUser && constantTimeEqual(a, b)) {
          authOk = true;
          role = 'superadmin';
        }
      } else {
        // Local / unconfigured fallback using D1 stored password hash
        const uRow = await db.prepare('SELECT value FROM settings WHERE key = ?').bind('admin_username').first();
        const pRow = await db.prepare('SELECT value FROM settings WHERE key = ?').bind('admin_password_hash').first();
        const expectedUser = uRow?.value || 'admin';
        if (username === expectedUser && (await verifyPassword(password, pRow?.value || ''))) {
          authOk = true;
        }
      }

      if (!authOk) {
        return jsonRes({ error: 'Invalid Super Admin credentials' }, 401);
      }

      const token = randomTokenHex(32);
      const now = new Date();
      const expires = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
      await db.prepare('INSERT INTO sessions (token, username, created_at, expires_at) VALUES (?, ?, ?, ?)')
        .bind(token, username, now.toISOString(), expires.toISOString()).run();
      const cookie = `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${7 * 24 * 60 * 60}`;
      return jsonRes({ authenticated: true, username, role }, 200, { 'Set-Cookie': cookie });
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
      const token = getCookie(request, SESSION_COOKIE);
      if (token) await db.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
      return jsonRes({ authenticated: false }, 200, {
        'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`
      });
    }

    if (method === 'GET' && pathname === '/api/export') {
      const format = (searchParams.get('format') || 'json').toLowerCase();
      const sites = await getAllSites(db);
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      if (format === 'csv') {
        const headers = ['ID', 'Name', 'URL', 'Category', 'Status', 'HTTP Status', 'Latency (ms)', 'Domain Registered', 'Issues', 'Last Checked'];
        const rows = sites.map((s) => [
          s.id, s.name, s.url, s.category, s.status, s.httpStatus ?? '', s.responseTimeMs ?? '',
          s.domainRegisteredAt ?? '', (s.issues || []).map((i) => i.title).join('; '), s.lastCheckedAt ?? ''
        ]);
        const csv = [headers, ...rows].map((r) => r.map(csvEscape).join(',')).join('\r\n');
        return new Response(csv, {
          headers: { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="ponziwatch-${stamp}.csv"` }
        });
      }
      return new Response(JSON.stringify({ exportedAt: new Date().toISOString(), sites }, null, 2), {
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Content-Disposition': `attachment; filename="ponziwatch-${stamp}.json"` }
      });
    }

    // Admin-protected write routes
    const requireAuth = async () => {
      const session = await getAuthSession(request, db);
      if (!session) return null;
      return session;
    };

    if (method === 'POST' && pathname === '/api/sites') {
      if (!(await requireAuth())) return jsonRes({ error: 'Admin authentication required' }, 401);
      const body = await request.json().catch(() => ({}));
      try {
        const norm = normalizeUrlInput(body.url);
        const now = new Date().toISOString();
        const name = (body.name && String(body.name).trim()) || deriveNameFromHost(norm.hostname);
        const res = await db.prepare(
          'INSERT INTO sites (name, url, hostname, category, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
        ).bind(name, norm.url, norm.hostname, body.category || 'Suspected Ponzi', String(body.notes || '').trim(), now, now).run();
        const site = await getSiteById(db, res.meta.last_row_id);
        ctx.waitUntil(checkAndRecordSite(db, site));
        return jsonRes({ site }, 201);
      } catch (err) {
        return jsonRes({ error: /UNIQUE/i.test(err.message) ? 'URL is already monitored' : err.message }, 400);
      }
    }

    if (method === 'POST' && pathname === '/api/sites/bulk') {
      if (!(await requireAuth())) return jsonRes({ error: 'Admin authentication required' }, 401);
      const body = await request.json().catch(() => ({}));
      const candidates = extractUrlsFromBulkInput(body.urls ?? body.text ?? '');
      if (candidates.length === 0) return jsonRes({ error: 'No valid URLs found' }, 400);
      const added = [];
      const skipped = [];
      const errors = [];
      const now = new Date().toISOString();
      for (const rawUrl of candidates.slice(0, 100)) {
        try {
          const norm = normalizeUrlInput(rawUrl);
          const name = deriveNameFromHost(norm.hostname);
          const res = await db.prepare(
            'INSERT INTO sites (name, url, hostname, category, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
          ).bind(name, norm.url, norm.hostname, body.category || 'Suspected Ponzi', String(body.notes || '').trim(), now, now).run();
          added.push(await getSiteById(db, res.meta.last_row_id));
        } catch (err) {
          if (/UNIQUE/i.test(err.message)) skipped.push({ url: rawUrl, reason: 'Already monitored' });
          else errors.push({ url: rawUrl, reason: err.message });
        }
      }
      if (added.length > 0) {
        ctx.waitUntil((async () => {
          for (const s of added) await checkAndRecordSite(db, s);
        })());
      }
      return jsonRes({ added, skipped, errors }, 201);
    }

    if (method === 'POST' && pathname === '/api/scan-all') {
      if (!(await requireAuth())) return jsonRes({ error: 'Admin authentication required' }, 401);
      ctx.waitUntil(scanAllSites(db));
      return jsonRes({ started: true }, 202);
    }

    if (method === 'PATCH' && pathname === '/api/settings') {
      if (!(await requireAuth())) return jsonRes({ error: 'Admin authentication required' }, 401);
      const body = await request.json().catch(() => ({}));
      if (body.checkIntervalSec !== undefined) {
        await db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
          .bind('check_interval_sec', String(Math.max(15, Math.min(3600, Number(body.checkIntervalSec) || 300)))).run();
      }
      if (body.requestTimeoutMs !== undefined) {
        await db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
          .bind('request_timeout_ms', String(Math.max(3000, Math.min(25000, Number(body.requestTimeoutMs) || 10000)))).run();
      }
      if (body.retentionDays !== undefined) {
        await db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
          .bind('retention_days', String(Math.max(7, Math.min(3650, Number(body.retentionDays) || 180)))).run();
        await pruneOldData(db);
      }
      if (body.newPassword) {
        const pRow = await db.prepare('SELECT value FROM settings WHERE key = ?').bind('admin_password_hash').first();
        if (!(await verifyPassword(body.currentPassword || '', pRow?.value || ''))) {
          return jsonRes({ error: 'Current password is incorrect' }, 400);
        }
        const nextHash = await hashPassword(body.newPassword);
        await db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
          .bind('admin_password_hash', nextHash).run();
      }
      const settings = await getPublicSettings(db);
      return jsonRes({ settings, scheduler: { isScanningAll: false, checkingSiteIds: [], intervalSec: settings.checkIntervalSec, nextScanAt: null } });
    }

    const siteMatch = pathname.match(/^\/api\/sites\/(\d+)(\/check|\/logo|\/vote|\/report|\/analyze)?$/);
    if (siteMatch) {
      const siteId = Number(siteMatch[1]);
      const subAction = siteMatch[2] || '';
      const isCheck = subAction === '/check';

      if (subAction === '/analyze' && method === 'POST') {
        const apiKey = env['AI-APIKEY'] || env.AI_APIKEY || env.DEEPSEEK_API_KEY || '';
        if (!apiKey) {
          return jsonRes({ error: 'AI-APIKEY secret is not configured in Cloudflare Settings.' }, 503);
        }

        const site = await getSiteById(db, siteId);
        if (!site) return jsonRes({ error: 'Site not found' }, 404);

        const force = searchParams.get('force') === '1';
        const cacheAgeMs = site.aiAnalyzedAt ? Date.now() - new Date(site.aiAnalyzedAt).getTime() : Infinity;
        if (!force && site.aiAnalysis && cacheAgeMs < 30 * 60 * 1000) {
          return jsonRes({
            cached: true,
            riskLevel: site.aiRiskLevel || 'HIGH',
            analysis: site.aiAnalysis,
            analyzedAt: site.aiAnalyzedAt
          });
        }

        // Gather votes, user reports, and shared-IP peers for context
        const [voteMap, reportMap, peersRes] = await Promise.all([
          getVoteMap(db, '', ''),
          getReportMap(db, '', ''),
          site.resolvedIp
            ? db.prepare('SELECT name, hostname FROM sites WHERE resolved_ip = ? AND id != ?').bind(site.resolvedIp, siteId).all()
            : Promise.resolve({ results: [] })
        ]);

        const votes = voteMap[siteId] || { up: 0, down: 0 };
        const reports = reportMap[siteId]?.counts || {};
        const peers = (peersRes.results || []).map((p) => `${p.name} (${p.hostname})`);

        const regAgeDays = site.domainRegisteredAt
          ? Math.max(0, Math.floor((Date.now() - new Date(site.domainRegisteredAt).getTime()) / (1000 * 60 * 60 * 24)))
          : null;

        const telemetry = {
          name: site.name,
          hostname: site.hostname,
          category: site.category,
          liveStatus: site.status,
          httpStatus: site.httpStatus,
          latencyMs: site.responseTimeMs,
          uptimePct: site.uptimePct,
          serverIp: site.resolvedIp || 'unknown',
          sharedIpWithOtherWatchlistSites: peers,
          domainRegisteredAt: site.domainRegisteredAt || 'unknown',
          domainAgeDays: regAgeDays,
          sslValid: site.sslValid,
          detectedIssues: (site.issues || []).map((i) => `${i.title}: ${i.message}`),
          communityVotes: { paying: votes.up, scam: votes.down },
          userReports: reports
        };

        try {
          const aiRes = await fetch('https://api.deepseek.com/chat/completions', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${apiKey}`
            },
            body: JSON.stringify({
              model: 'deepseek-chat',
              temperature: 0.3,
              max_tokens: 340,
              messages: [
                {
                  role: 'system',
                  content:
                    'You are a concise, objective cybersecurity & fraud risk analyst for PonziWatch. Given live website telemetry, domain age, server IP, technical issues, and community reports, give visitors a clear, helpful risk summary. Start your very first line with exactly one of: RISK: CRITICAL, RISK: HIGH, RISK: MEDIUM, or RISK: LOW. Then provide 3 to 4 short bullet points (- ...) explaining the key facts and one practical safety tip. Be direct, neutral, and under 140 words.'
                },
                {
                  role: 'user',
                  content: `Analyze this monitored website:\n${JSON.stringify(telemetry, null, 2)}`
                }
              ]
            }),
            signal: AbortSignal.timeout(18000)
          });

          if (!aiRes.ok) {
            const errText = await aiRes.text().catch(() => '');
            return jsonRes({ error: `DeepSeek API error (${aiRes.status}): ${errText.slice(0, 140)}` }, 502);
          }

          const aiJson = await aiRes.json();
          const rawText = String(aiJson.choices?.[0]?.message?.content || '').trim();
          if (!rawText) {
            return jsonRes({ error: 'DeepSeek returned an empty analysis.' }, 502);
          }

          let riskLevel = 'HIGH';
          let cleanAnalysis = rawText;
          const riskMatch = rawText.match(/^RISK:\s*(CRITICAL|HIGH|MEDIUM|LOW)\s*\n?/i);
          if (riskMatch) {
            riskLevel = riskMatch[1].toUpperCase();
            cleanAnalysis = rawText.slice(riskMatch[0].length).trim();
          }

          const now = new Date().toISOString();
          await db
            .prepare('UPDATE sites SET ai_analysis = ?, ai_risk_level = ?, ai_analyzed_at = ? WHERE id = ?')
            .bind(cleanAnalysis, riskLevel, now, siteId)
            .run();

          return jsonRes({ cached: false, riskLevel, analysis: cleanAnalysis, analyzedAt: now });
        } catch (err) {
          return jsonRes({ error: `AI analysis failed: ${err.message}` }, 502);
        }
      }

      if (subAction === '/report' && method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const reason = String(body.reason || '').trim();
        if (!ALLOWED_REPORT_REASONS.has(reason)) {
          return jsonRes({ error: 'Invalid report option' }, 400);
        }

        const clientIp = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || 'unknown';
        let deviceId = String(body.deviceId || request.headers.get('X-Device-Id') || getCookie(request, 'psl_device') || '').trim();
        if (!deviceId || deviceId.length < 8) deviceId = randomTokenHex(16);

        const ipHash = await sha256Hex(`ip:${clientIp}`);
        const deviceHash = await sha256Hex(`dev:${deviceId}`);

        const existing = await db
          .prepare('SELECT id FROM site_reports WHERE site_id = ? AND reason = ? AND (ip_hash = ? OR device_hash = ?)')
          .bind(siteId, reason, ipHash, deviceHash)
          .first();

        let active = false;
        if (existing) {
          await db
            .prepare('DELETE FROM site_reports WHERE site_id = ? AND reason = ? AND (ip_hash = ? OR device_hash = ?)')
            .bind(siteId, reason, ipHash, deviceHash)
            .run();
          active = false;
        } else {
          await db
            .prepare('INSERT INTO site_reports (site_id, reason, ip_hash, device_hash, created_at) VALUES (?, ?, ?, ?, ?)')
            .bind(siteId, reason, ipHash, deviceHash, new Date().toISOString())
            .run();
          active = true;
        }

        const rMap = await getReportMap(db, ipHash, deviceHash);
        const cookie = `psl_device=${encodeURIComponent(deviceId)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${365 * 24 * 60 * 60}`;
        return jsonRes({ ok: true, siteId, reason, active, reports: rMap[siteId] || { counts: {}, userReports: [] } }, 200, { 'Set-Cookie': cookie });
      }

      if (subAction === '/vote' && method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const vote = body.vote === 'up' || body.vote === 'down' ? body.vote : null;
        if (!vote) return jsonRes({ error: 'Vote must be "up" or "down"' }, 400);

        const clientIp = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || 'unknown';
        let deviceId = String(body.deviceId || request.headers.get('X-Device-Id') || getCookie(request, 'psl_device') || '').trim();
        if (!deviceId || deviceId.length < 8) {
          deviceId = randomTokenHex(16);
        }
        const ipHash = await sha256Hex(`ip:${clientIp}`);
        const deviceHash = await sha256Hex(`dev:${deviceId}`);

        const existing = await db
          .prepare('SELECT id, vote FROM votes WHERE site_id = ? AND (ip_hash = ? OR device_hash = ?)')
          .bind(siteId, ipHash, deviceHash)
          .first();

        if (existing) {
          const vMap = await getVoteMap(db, ipHash, deviceHash);
          return jsonRes(
            { error: 'You already voted on this site from this device or IP', votes: vMap[siteId] || { up: 0, down: 0, userVote: existing.vote } },
            409
          );
        }

        try {
          await db.prepare('INSERT INTO votes (site_id, vote, ip_hash, device_hash, created_at) VALUES (?, ?, ?, ?, ?)')
            .bind(siteId, vote, ipHash, deviceHash, new Date().toISOString())
            .run();
        } catch {
          return jsonRes({ error: 'You already voted on this site from this device or IP' }, 409);
        }

        const vMap = await getVoteMap(db, ipHash, deviceHash);
        const cookie = `psl_device=${encodeURIComponent(deviceId)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${365 * 24 * 60 * 60}`;
        return jsonRes({ ok: true, siteId, votes: vMap[siteId] || { up: 0, down: 0, userVote: vote } }, 200, { 'Set-Cookie': cookie });
      }

      if (subAction === '/logo' && method === 'GET') {
        const rawRow = await db.prepare('SELECT url, final_url, logo_url, custom_logo FROM sites WHERE id = ?').bind(siteId).first();
        if (!rawRow) return new Response(null, { status: 404 });

        // Serve admin-uploaded custom logo first if present
        if (rawRow.custom_logo && rawRow.custom_logo.startsWith('data:image/')) {
          const match = rawRow.custom_logo.match(/^data:(image\/[a-z0-9.+-]+);base64,(.+)$/i);
          if (match) {
            const binary = atob(match[2]);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
            return new Response(bytes, {
              status: 200,
              headers: {
                'Content-Type': match[1],
                'Cache-Control': 'public, max-age=86400',
                'X-Content-Type-Options': 'nosniff'
              }
            });
          }
        }

        const candidates = [];
        if (rawRow.logo_url) candidates.push(rawRow.logo_url);
        try {
          const origin = new URL(rawRow.final_url || rawRow.url).origin;
          const fav = `${origin}/favicon.ico`;
          if (!candidates.includes(fav)) candidates.push(fav);
        } catch {}
        for (const iconUrl of candidates) {
          try {
            const imgRes = await fetch(iconUrl, {
              redirect: 'follow',
              headers: { 'User-Agent': USER_AGENT, Accept: 'image/*,*/*;q=0.8' },
              signal: AbortSignal.timeout(5000)
            });
            const ct = (imgRes.headers.get('content-type') || '').toLowerCase();
            if (imgRes.ok && (ct.startsWith('image/') || ct.includes('icon') || iconUrl.endsWith('.ico'))) {
              return new Response(imgRes.body, {
                status: 200,
                headers: {
                  'Content-Type': ct || 'image/x-icon',
                  'Cache-Control': 'public, max-age=86400',
                  'X-Content-Type-Options': 'nosniff'
                }
              });
            }
          } catch {}
        }
        return new Response(null, { status: 404, headers: { 'Cache-Control': 'public, max-age=3600' } });
      }

      if (isCheck && method === 'POST') {
        if (!(await requireAuth())) return jsonRes({ error: 'Admin authentication required' }, 401);
        const site = await getSiteById(db, siteId);
        if (!site) return jsonRes({ error: 'Site not found' }, 404);
        const updated = await checkAndRecordSite(db, site);
        return jsonRes({ site: updated });
      }

      if (!isCheck && method === 'GET') {
        const site = await getSiteById(db, siteId);
        if (!site) return jsonRes({ error: 'Site not found' }, 404);
        const [histRes, incRes] = await Promise.all([
          db.prepare('SELECT * FROM checks WHERE site_id = ? ORDER BY id DESC LIMIT 40').bind(siteId).all(),
          db.prepare('SELECT * FROM incidents WHERE site_id = ? ORDER BY id DESC LIMIT 25').bind(siteId).all()
        ]);
        return jsonRes({
          site,
          history: histRes.results.map((r) => ({
            id: r.id, siteId: r.site_id, status: r.status, isActive: Boolean(r.is_active),
            httpStatus: r.http_status, responseTimeMs: r.response_time_ms, finalUrl: r.final_url,
            pageTitle: r.page_title, issues: (() => { try { return JSON.parse(r.issues_json || '[]'); } catch { return []; } })(),
            errorSummary: r.error_summary, checkedAt: r.checked_at
          })),
          incidents: incRes.results.map((r) => ({
            id: r.id, siteId: r.site_id, siteName: r.site_name, siteUrl: r.site_url,
            eventType: r.event_type, severity: r.severity, summary: r.summary, details: r.details, createdAt: r.created_at
          }))
        });
      }

      if (!isCheck && method === 'PATCH') {
        if (!(await requireAuth())) return jsonRes({ error: 'Admin authentication required' }, 401);
        const prev = await getSiteById(db, siteId);
        if (!prev) return jsonRes({ error: 'Site not found' }, 404);
        const body = await request.json().catch(() => ({}));
        const norm = body.url !== undefined ? normalizeUrlInput(body.url) : { url: prev.url, hostname: prev.hostname };
        let customLogoSql = '';
        const params = [
          body.name !== undefined ? String(body.name).trim() || deriveNameFromHost(norm.hostname) : prev.name,
          norm.url, norm.hostname,
          body.category !== undefined ? String(body.category).trim() : prev.category,
          body.notes !== undefined ? String(body.notes).trim() : prev.notes,
          body.paused !== undefined ? (body.paused ? 1 : 0) : (prev.paused ? 1 : 0),
          body.scammed !== undefined ? (body.scammed ? 1 : 0) : (prev.scammed ? 1 : 0),
          new Date().toISOString()
        ];
        if (body.customLogo !== undefined) {
          if (body.customLogo === null || body.customLogo === '') {
            customLogoSql = ', custom_logo = NULL';
          } else if (typeof body.customLogo === 'string' && body.customLogo.startsWith('data:image/') && body.customLogo.length <= 200000) {
            customLogoSql = ', custom_logo = ?';
            params.push(body.customLogo);
          } else {
            return jsonRes({ error: 'Invalid logo image (must be an image under 150 KB)' }, 400);
          }
        }
        params.push(siteId);
        await db.prepare(
          `UPDATE sites SET name = ?, url = ?, hostname = ?, category = ?, notes = ?, paused = ?, scammed = ?, updated_at = ?${customLogoSql} WHERE id = ?`
        ).bind(...params).run();
        const updated = await getSiteById(db, siteId);
        return jsonRes({ site: updated });
      }

      if (!isCheck && method === 'DELETE') {
        if (!(await requireAuth())) return jsonRes({ error: 'Admin authentication required' }, 401);
        await db.prepare('DELETE FROM sites WHERE id = ?').bind(siteId).run();
        return jsonRes({ deleted: true, siteId });
      }
    }

    return jsonRes({ error: 'API endpoint not found' }, 404);
  },

  async scheduled(_event, env, ctx) {
    if (!env.DB) return;
    await ensureSchema(env);
    ctx.waitUntil(scanAllSites(env.DB));
  }
};
