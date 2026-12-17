'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'monitor.db');

const INITIAL_SEED_SITES = [
  {
    name: 'Paqnora',
    url: 'https://www.paqnora.wang/#/register?refid=Q7o8y2H1',
    category: 'Suspected Ponzi',
    notes: ''
  },
  {
    name: 'BetaBot',
    url: 'https://betabot.one/pages/register?ref=61DFC0DF',
    category: 'Suspected Ponzi',
    notes: ''
  },
  {
    name: 'Phdydo',
    url: 'https://phdydo.com/register?code=GE7BJN',
    category: 'Suspected Ponzi',
    notes: ''
  },
  {
    name: 'Nvidia 519',
    url: 'http://nvidia.519.rest/login/?ref=9067960',
    category: 'Impersonation / Ponzi',
    notes: ''
  },
  {
    name: 'Grid-Earn',
    url: 'https://grid-earn.com/register?code=BD829X',
    category: 'Suspected Ponzi',
    notes: ''
  }
];

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function normalizeUrlInput(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) throw new Error('URL is required');
  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }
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
  return {
    url: parsed.href,
    hostname: parsed.hostname.toLowerCase(),
    protocol: parsed.protocol
  };
}

function deriveNameFromHost(hostname) {
  const clean = hostname.replace(/^www\./i, '');
  const parts = clean.split('.');
  const label = parts.length >= 2 ? parts[0] : clean;
  return label
    .split(/[-_]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ') || clean;
}

class MonitorDB {
  constructor() {
    fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
    this.db = new DatabaseSync(DB_PATH);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this._initSchema();
    this._initDefaults();
  }

  _initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sites (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        url TEXT NOT NULL UNIQUE,
        hostname TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'Suspected Ponzi',
        notes TEXT NOT NULL DEFAULT '',
        paused INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'pending',
        is_active INTEGER,
        http_status INTEGER,
        response_time_ms INTEGER,
        resolved_ip TEXT,
        final_url TEXT,
        page_title TEXT,
        server_header TEXT,
        ssl_valid INTEGER,
        ssl_issuer TEXT,
        ssl_expires_at TEXT,
        ssl_days_remaining INTEGER,
        domain_registered_at TEXT,
        issues_json TEXT NOT NULL DEFAULT '[]',
        last_error TEXT,
        last_checked_at TEXT,
        last_status_change_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        site_id INTEGER NOT NULL,
        status TEXT NOT NULL,
        is_active INTEGER NOT NULL,
        http_status INTEGER,
        response_time_ms INTEGER,
        resolved_ip TEXT,
        final_url TEXT,
        page_title TEXT,
        ssl_valid INTEGER,
        issues_json TEXT NOT NULL DEFAULT '[]',
        error_summary TEXT,
        checked_at TEXT NOT NULL,
        FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_checks_site_time ON checks(site_id, id DESC);

      CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        site_id INTEGER NOT NULL,
        site_name TEXT NOT NULL,
        site_url TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        summary TEXT NOT NULL,
        details TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(id DESC);

      CREATE TABLE IF NOT EXISTS votes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        site_id INTEGER NOT NULL,
        vote TEXT NOT NULL,
        ip_hash TEXT NOT NULL,
        device_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(site_id, ip_hash),
        UNIQUE(site_id, device_hash),
        FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS site_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        site_id INTEGER NOT NULL,
        reason TEXT NOT NULL,
        ip_hash TEXT NOT NULL,
        device_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(site_id, reason, ip_hash),
        UNIQUE(site_id, reason, device_hash),
        FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
      );
    `);

    // Safe migration for existing databases
    try {
      this.db.exec('ALTER TABLE sites ADD COLUMN domain_registered_at TEXT;');
    } catch {}
    try {
      this.db.exec('ALTER TABLE sites ADD COLUMN logo_url TEXT;');
    } catch {}
    try {
      this.db.exec('ALTER TABLE sites ADD COLUMN custom_logo TEXT;');
    } catch {}
  }

  _initDefaults() {
    const defaultUser = process.env.ADMIN_USER || 'admin';
    const defaultPass = process.env.ADMIN_PASSWORD || 'admin123';

    this._setSettingIfMissing('admin_username', defaultUser);
    this._setSettingIfMissing('admin_password_hash', hashPassword(defaultPass));
    this._setSettingIfMissing('check_interval_sec', '300');
    this._setSettingIfMissing('request_timeout_ms', '10000');
    this._setSettingIfMissing('retention_days', '180');
    this._setSettingIfMissing('seeded', '0');

    const seeded = this.getSetting('seeded');
    const countRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM sites').get();
    if (seeded !== '1' && countRow.cnt === 0) {
      for (const item of INITIAL_SEED_SITES) {
        try {
          this.addSite(item);
        } catch {
          // ignore duplicate seed
        }
      }
      this.setSetting('seeded', '1');
    }
  }

  _setSettingIfMissing(key, value) {
    const stmt = this.db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
    stmt.run(key, String(value));
  }

  getSetting(key, fallback = null) {
    const row = this.db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
    return row ? row.value : fallback;
  }

  setSetting(key, value) {
    this.db.prepare(`
      INSERT INTO settings (key, value) VALUES (?, ?)
      ON CONFLICT(key) DO UPDATE SET value = excluded.value
    `).run(key, String(value));
  }

  getPublicSettings() {
    return {
      checkIntervalSec: Number(this.getSetting('check_interval_sec', '300')),
      requestTimeoutMs: Number(this.getSetting('request_timeout_ms', '10000')),
      retentionDays: Number(this.getSetting('retention_days', '180')),
      adminUsername: this.getSetting('admin_username', 'admin')
    };
  }

  verifyAdminCredentials(username, password) {
    const expectedUser = this.getSetting('admin_username', 'admin');
    const storedHash = this.getSetting('admin_password_hash', '');
    if (String(username || '').trim() !== expectedUser) return false;
    return verifyPassword(String(password || ''), storedHash);
  }

  updateAdminPassword(newPassword) {
    if (!newPassword || String(newPassword).length < 6) {
      throw new Error('Password must be at least 6 characters');
    }
    this.setSetting('admin_password_hash', hashPassword(String(newPassword)));
  }

  createSession(username) {
    const token = crypto.randomBytes(32).toString('hex');
    const now = new Date();
    const expires = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
    this.db.prepare(
      'INSERT INTO sessions (token, username, created_at, expires_at) VALUES (?, ?, ?, ?)'
    ).run(token, username, now.toISOString(), expires.toISOString());
    return { token, username, expiresAt: expires.toISOString() };
  }

  getSession(token) {
    if (!token) return null;
    const row = this.db.prepare('SELECT token, username, expires_at FROM sessions WHERE token = ?').get(token);
    if (!row) return null;
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      this.deleteSession(token);
      return null;
    }
    return row;
  }

  deleteSession(token) {
    if (!token) return;
    this.db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  }

  pruneOldData() {
    const days = Math.max(1, Number(this.getSetting('retention_days', '180')) || 180);
    const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
    this.db.prepare('DELETE FROM checks WHERE checked_at < ?').run(cutoff);
    this.db.prepare('DELETE FROM incidents WHERE created_at < ?').run(cutoff);
  }

  pruneExpiredSessions() {
    this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(new Date().toISOString());
  }

  addSite({ url, name, category, notes }) {
    const normalized = normalizeUrlInput(url);
    const now = new Date().toISOString();
    const displayName = (name && String(name).trim()) || deriveNameFromHost(normalized.hostname);
    const cleanCategory = (category && String(category).trim()) || 'Suspected Ponzi';
    const cleanNotes = String(notes || '').trim();

    const existing = this.db.prepare('SELECT id FROM sites WHERE url = ?').get(normalized.url);
    if (existing) {
      const err = new Error(`URL already monitored: ${normalized.url}`);
      err.code = 'DUPLICATE_URL';
      throw err;
    }

    const res = this.db.prepare(`
      INSERT INTO sites (name, url, hostname, category, notes, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(displayName, normalized.url, normalized.hostname, cleanCategory, cleanNotes, now, now);

    return this.getSiteById(Number(res.lastInsertRowid));
  }

  updateSite(id, { name, url, category, notes, paused, customLogo }) {
    const existing = this.getSiteById(id);
    if (!existing) return null;

    let nextUrl = existing.url;
    let nextHostname = existing.hostname;
    if (url !== undefined && String(url).trim() !== existing.url) {
      const normalized = normalizeUrlInput(url);
      const dup = this.db.prepare('SELECT id FROM sites WHERE url = ? AND id != ?').get(normalized.url, id);
      if (dup) {
        const err = new Error(`Another monitored entry already uses ${normalized.url}`);
        err.code = 'DUPLICATE_URL';
        throw err;
      }
      nextUrl = normalized.url;
      nextHostname = normalized.hostname;
    }

    const nextName = name !== undefined ? (String(name).trim() || deriveNameFromHost(nextHostname)) : existing.name;
    const nextCategory = category !== undefined ? (String(category).trim() || 'Suspected Ponzi') : existing.category;
    const nextNotes = notes !== undefined ? String(notes).trim() : existing.notes;
    const nextPaused = paused !== undefined ? (paused ? 1 : 0) : (existing.paused ? 1 : 0);
    const now = new Date().toISOString();

    if (customLogo !== undefined) {
      const val = (customLogo === null || customLogo === '') ? null : String(customLogo);
      this.db.prepare(`
        UPDATE sites
        SET name = ?, url = ?, hostname = ?, category = ?, notes = ?, paused = ?, custom_logo = ?, updated_at = ?
        WHERE id = ?
      `).run(nextName, nextUrl, nextHostname, nextCategory, nextNotes, nextPaused, val, now, id);
    } else {
      this.db.prepare(`
        UPDATE sites
        SET name = ?, url = ?, hostname = ?, category = ?, notes = ?, paused = ?, updated_at = ?
        WHERE id = ?
      `).run(nextName, nextUrl, nextHostname, nextCategory, nextNotes, nextPaused, now, id);
    }

    return this.getSiteById(id);
  }

  deleteSite(id) {
    const existing = this.getSiteById(id);
    if (!existing) return false;
    this.db.prepare('DELETE FROM sites WHERE id = ?').run(id);
    return true;
  }

  _hydrateSite(row, recentChecks = []) {
    if (!row) return null;
    let issues = [];
    try {
      issues = JSON.parse(row.issues_json || '[]');
    } catch {
      issues = [];
    }

    const totalChecks = recentChecks.length;
    const activeChecks = recentChecks.filter((c) => c.is_active === 1).length;
    const uptimePct = totalChecks > 0 ? Math.round((activeChecks / totalChecks) * 100) : null;

    return {
      id: row.id,
      name: row.name,
      url: row.url,
      hostname: row.hostname,
      category: row.category,
      notes: row.notes,
      paused: Boolean(row.paused),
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
      issues,
      lastError: row.last_error,
      lastCheckedAt: row.last_checked_at,
      lastStatusChangeAt: row.last_status_change_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      uptimePct,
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

  getSiteById(id) {
    const row = this.db.prepare('SELECT * FROM sites WHERE id = ?').get(id);
    if (!row) return null;
    const checks = this.db.prepare(
      'SELECT * FROM checks WHERE site_id = ? ORDER BY id DESC LIMIT 40'
    ).all(id);
    return this._hydrateSite(row, checks);
  }

  getVoteMap(ipHash = '', deviceHash = '') {
    const counts = this.db.prepare(
      `SELECT site_id, SUM(CASE WHEN vote = 'up' THEN 1 ELSE 0 END) AS up_cnt, SUM(CASE WHEN vote = 'down' THEN 1 ELSE 0 END) AS down_cnt FROM votes GROUP BY site_id`
    ).all();
    const map = {};
    for (const r of counts) {
      map[r.site_id] = { up: Number(r.up_cnt || 0), down: Number(r.down_cnt || 0), userVote: null };
    }
    if (ipHash || deviceHash) {
      const mine = this.db.prepare('SELECT site_id, vote FROM votes WHERE ip_hash = ? OR device_hash = ?').all(ipHash, deviceHash);
      for (const r of mine) {
        if (!map[r.site_id]) map[r.site_id] = { up: 0, down: 0, userVote: null };
        map[r.site_id].userVote = r.vote;
      }
    }
    return map;
  }

  castVote(siteId, vote, ipHash, deviceHash) {
    const existing = this.db.prepare(
      'SELECT id, vote FROM votes WHERE site_id = ? AND (ip_hash = ? OR device_hash = ?)'
    ).get(siteId, ipHash, deviceHash);
    if (existing) {
      const err = new Error('You already voted on this site from this device or IP');
      err.code = 'ALREADY_VOTED';
      err.existingVote = existing.vote;
      throw err;
    }
    this.db.prepare(
      'INSERT INTO votes (site_id, vote, ip_hash, device_hash, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(siteId, vote, ipHash, deviceHash, new Date().toISOString());
    return this.getVoteMap(ipHash, deviceHash)[siteId] || { up: 0, down: 0, userVote: vote };
  }

  getReportMap(ipHash = '', deviceHash = '') {
    const counts = this.db.prepare(
      'SELECT site_id, reason, COUNT(*) AS cnt FROM site_reports GROUP BY site_id, reason'
    ).all();
    const map = {};
    for (const r of counts) {
      if (!map[r.site_id]) map[r.site_id] = { counts: {}, userReports: [] };
      map[r.site_id].counts[r.reason] = Number(r.cnt || 0);
    }
    if (ipHash || deviceHash) {
      const mine = this.db.prepare('SELECT DISTINCT site_id, reason FROM site_reports WHERE ip_hash = ? OR device_hash = ?').all(ipHash, deviceHash);
      for (const r of mine) {
        if (!map[r.site_id]) map[r.site_id] = { counts: {}, userReports: [] };
        if (!map[r.site_id].userReports.includes(r.reason)) {
          map[r.site_id].userReports.push(r.reason);
        }
      }
    }
    return map;
  }

  toggleReport(siteId, reason, ipHash, deviceHash) {
    const existing = this.db.prepare(
      'SELECT id FROM site_reports WHERE site_id = ? AND reason = ? AND (ip_hash = ? OR device_hash = ?)'
    ).get(siteId, reason, ipHash, deviceHash);
    let active = false;
    if (existing) {
      this.db.prepare(
        'DELETE FROM site_reports WHERE site_id = ? AND reason = ? AND (ip_hash = ? OR device_hash = ?)'
      ).run(siteId, reason, ipHash, deviceHash);
      active = false;
    } else {
      this.db.prepare(
        'INSERT INTO site_reports (site_id, reason, ip_hash, device_hash, created_at) VALUES (?, ?, ?, ?, ?)'
      ).run(siteId, reason, ipHash, deviceHash, new Date().toISOString());
      active = true;
    }
    return { active, reports: this.getReportMap(ipHash, deviceHash)[siteId] || { counts: {}, userReports: [] } };
  }

  getAllSites(ipHash = '', deviceHash = '') {
    const rows = this.db.prepare('SELECT * FROM sites ORDER BY id ASC').all();
    const voteMap = this.getVoteMap(ipHash, deviceHash);
    const reportMap = this.getReportMap(ipHash, deviceHash);
    const checksStmt = this.db.prepare(
      'SELECT id, status, is_active, http_status, response_time_ms, error_summary, checked_at FROM checks WHERE site_id = ? ORDER BY id DESC LIMIT 25'
    );
    return rows.map((row) => {
      const checks = checksStmt.all(row.id);
      const hydrated = this._hydrateSite(row, checks);
      hydrated.votes = voteMap[row.id] || { up: 0, down: 0, userVote: null };
      hydrated.reports = reportMap[row.id] || { counts: {}, userReports: [] };
      return hydrated;
    });
  }

  getSiteHistory(siteId, limit = 40) {
    const rows = this.db.prepare(
      'SELECT * FROM checks WHERE site_id = ? ORDER BY id DESC LIMIT ?'
    ).all(siteId, limit);
    return rows.map((r) => ({
      id: r.id,
      siteId: r.site_id,
      status: r.status,
      isActive: Boolean(r.is_active),
      httpStatus: r.http_status,
      responseTimeMs: r.response_time_ms,
      resolvedIp: r.resolved_ip,
      finalUrl: r.final_url,
      pageTitle: r.page_title,
      sslValid: r.ssl_valid === null ? null : Boolean(r.ssl_valid),
      issues: (() => {
        try { return JSON.parse(r.issues_json || '[]'); } catch { return []; }
      })(),
      errorSummary: r.error_summary,
      checkedAt: r.checked_at
    }));
  }

  getSiteIncidents(siteId, limit = 25) {
    return this.db.prepare(
      'SELECT * FROM incidents WHERE site_id = ? ORDER BY id DESC LIMIT ?'
    ).all(siteId, limit).map((r) => ({
      id: r.id,
      siteId: r.site_id,
      siteName: r.site_name,
      siteUrl: r.site_url,
      eventType: r.event_type,
      severity: r.severity,
      summary: r.summary,
      details: r.details,
      createdAt: r.created_at
    }));
  }

  getRecentIncidents(limit = 50) {
    return this.db.prepare(
      'SELECT * FROM incidents ORDER BY id DESC LIMIT ?'
    ).all(limit).map((r) => ({
      id: r.id,
      siteId: r.site_id,
      siteName: r.site_name,
      siteUrl: r.site_url,
      eventType: r.event_type,
      severity: r.severity,
      summary: r.summary,
      details: r.details,
      createdAt: r.created_at
    }));
  }

  recordCheckResult(siteId, result) {
    const prev = this.db.prepare('SELECT * FROM sites WHERE id = ?').get(siteId);
    if (!prev) return null;

    const now = result.checkedAt || new Date().toISOString();
    const issuesJson = JSON.stringify(result.issues || []);
    const statusChanged = prev.status !== 'pending' && prev.status !== result.status;
    const isFirstCheck = prev.status === 'pending';
    const nextStatusChangeAt = (statusChanged || isFirstCheck) ? now : prev.last_status_change_at;

    this.db.prepare(`
      UPDATE sites
      SET
        status = ?,
        is_active = ?,
        http_status = ?,
        response_time_ms = ?,
        resolved_ip = ?,
        final_url = ?,
        page_title = ?,
        server_header = ?,
        ssl_valid = ?,
        ssl_issuer = ?,
        ssl_expires_at = ?,
        ssl_days_remaining = ?,
        domain_registered_at = COALESCE(?, domain_registered_at),
        logo_url = COALESCE(?, logo_url),
        issues_json = ?,
        last_error = ?,
        last_checked_at = ?,
        last_status_change_at = ?,
        updated_at = ?
      WHERE id = ?
    `).run(
      result.status,
      result.isActive ? 1 : 0,
      result.httpStatus ?? null,
      result.responseTimeMs ?? null,
      result.resolvedIp ?? null,
      result.finalUrl ?? null,
      result.pageTitle ?? null,
      result.serverHeader ?? null,
      result.sslValid === null || result.sslValid === undefined ? null : (result.sslValid ? 1 : 0),
      result.sslIssuer ?? null,
      result.sslExpiresAt ?? null,
      result.sslDaysRemaining ?? null,
      result.domainRegisteredAt ?? null,
      result.logoUrl ?? null,
      issuesJson,
      result.errorSummary ?? null,
      now,
      nextStatusChangeAt,
      now,
      siteId
    );

    this.db.prepare(`
      INSERT INTO checks (
        site_id, status, is_active, http_status, response_time_ms,
        resolved_ip, final_url, page_title, ssl_valid, issues_json, error_summary, checked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      siteId,
      result.status,
      result.isActive ? 1 : 0,
      result.httpStatus ?? null,
      result.responseTimeMs ?? null,
      result.resolvedIp ?? null,
      result.finalUrl ?? null,
      result.pageTitle ?? null,
      result.sslValid === null || result.sslValid === undefined ? null : (result.sslValid ? 1 : 0),
      issuesJson,
      result.errorSummary ?? null,
      now
    );

    // Prune check history & incidents older than retention_days (default 180 days / 6 months)
    this.pruneOldData();

    // Log meaningful incident events
    const prevIssues = (() => {
      try { return JSON.parse(prev.issues_json || '[]'); } catch { return []; }
    })();
    const prevIssueCodes = new Set(prevIssues.map((i) => i.code));
    const newIssues = (result.issues || []).filter((i) => !prevIssueCodes.has(i.code));

    if (statusChanged) {
      if (result.status === 'inactive') {
        this._addIncident(
          prev,
          'offline',
          'critical',
          `Site went NOT ACTIVE (${result.errorSummary || 'Unreachable'})`,
          (result.issues || []).map((i) => i.message).join(' | '),
          now
        );
      } else if (prev.status === 'inactive' && result.isActive) {
        this._addIncident(
          prev,
          'recovered',
          'info',
          `Site came back ACTIVE (HTTP ${result.httpStatus ?? 'OK'})`,
          result.issues && result.issues.length
            ? `Active with warnings: ${result.issues.map((i) => i.title).join(', ')}`
            : 'Site is responding normally.',
          now
        );
      } else if (result.status === 'degraded') {
        this._addIncident(
          prev,
          'degraded',
          'warning',
          `Site active with issues detected`,
          (result.issues || []).map((i) => i.message).join(' | '),
          now
        );
      } else if (prev.status === 'degraded' && result.status === 'active') {
        this._addIncident(
          prev,
          'resolved',
          'info',
          `Previous issues cleared — site is ACTIVE`,
          `HTTP ${result.httpStatus ?? 200} in ${result.responseTimeMs ?? 0}ms`,
          now
        );
      }
    } else if (isFirstCheck && result.issues && result.issues.length > 0) {
      this._addIncident(
        prev,
        result.status === 'inactive' ? 'initial_offline' : 'initial_issue',
        result.status === 'inactive' ? 'critical' : 'warning',
        result.status === 'inactive'
          ? `Initial scan: NOT ACTIVE (${result.errorSummary || 'Unreachable'})`
          : `Initial scan: Active with ${result.issues.length} issue(s)`,
        result.issues.map((i) => i.message).join(' | '),
        now
      );
    } else if (!isFirstCheck && newIssues.length > 0) {
      this._addIncident(
        prev,
        'new_issue',
        newIssues.some((i) => i.severity === 'critical') ? 'critical' : 'warning',
        `New issue detected: ${newIssues.map((i) => i.title).join(', ')}`,
        newIssues.map((i) => i.message).join(' | '),
        now
      );
    }

    return this.getSiteById(siteId);
  }

  _addIncident(siteRow, eventType, severity, summary, details, createdAt) {
    this.db.prepare(`
      INSERT INTO incidents (site_id, site_name, site_url, event_type, severity, summary, details, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(siteRow.id, siteRow.name, siteRow.url, eventType, severity, summary, details || '', createdAt);
  }

  getSummaryStats() {
    const sites = this.getAllSites();
    let active = 0;
    let degraded = 0;
    let inactive = 0;
    let pending = 0;
    let paused = 0;
    let withIssues = 0;
    let totalLatency = 0;
    let latencyCount = 0;

    for (const s of sites) {
      if (s.paused) {
        paused++;
      } else if (s.status === 'active') {
        active++;
      } else if (s.status === 'degraded') {
        degraded++;
      } else if (s.status === 'inactive') {
        inactive++;
      } else {
        pending++;
      }
      if (!s.paused && s.issues && s.issues.length > 0) {
        withIssues++;
      }
      if (!s.paused && typeof s.responseTimeMs === 'number' && s.isActive) {
        totalLatency += s.responseTimeMs;
        latencyCount++;
      }
    }

    return {
      total: sites.length,
      active: active + degraded,
      healthyActive: active,
      degraded,
      inactive,
      pending,
      paused,
      withIssues,
      avgResponseTimeMs: latencyCount > 0 ? Math.round(totalLatency / latencyCount) : null
    };
  }
}

module.exports = {
  MonitorDB,
  normalizeUrlInput,
  deriveNameFromHost
};
