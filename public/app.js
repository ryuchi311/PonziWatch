'use strict';

(function () {
  const state = {
    sites: [],
    summary: null,
    incidents: [],
    settings: { checkIntervalSec: 60, requestTimeoutMs: 10000, adminUsername: 'admin' },
    scheduler: { isScanningAll: false, checkingSiteIds: [], intervalSec: 60, nextScanAt: null },
    auth: { authenticated: false, username: null },
    checkingIds: new Set(),
    activeView: 'cards',
    statusFilter: 'all',
    searchQuery: '',
    sortBy: 'ip_asc',
    compactGrid: false,
    openDetailSiteId: null
  };

  const IS_ADMIN_PAGE = document.body.dataset.mode === 'admin';

  // DOM helpers
  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function maskReferralUrl(rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      return `${parsed.protocol}//${parsed.host}/••••••`;
    } catch {
      return '••••••••••••';
    }
  }

  function formatRelativeTime(iso) {
    if (!iso) return 'Never';
    const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
    if (diffSec < 5) return 'Just now';
    if (diffSec < 60) return `${diffSec}s ago`;
    const min = Math.floor(diffSec / 60);
    if (min < 60) return `${min}m ago`;
    const hr = Math.floor(min / 60);
    if (hr < 24) return `${hr}h ago`;
    return `${Math.floor(hr / 24)}d ago`;
  }

  function formatDomainReg(iso) {
    if (!iso) return null;
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return null;
    const dateStr = d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
    const ageDays = Math.max(0, Math.floor((Date.now() - d.getTime()) / (1000 * 60 * 60 * 24)));
    const ageStr = ageDays < 30 ? `${ageDays}d old` : ageDays < 365 ? `${Math.floor(ageDays / 30)}mo old` : `${(ageDays / 365).toFixed(1)}y old`;
    return {
      short: `Reg DNS ${dateStr} (${ageStr})`,
      full: `Reg DNS ${dateStr} (${ageStr})`,
      isNew: ageDays < 30
    };
  }

  function formatDateTime(iso) {
    if (!iso) return '—';
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  }

  function showToast(message, type = 'info') {
    const container = $('toastContainer');
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(6px)';
      el.style.transition = 'all 0.2s ease';
      setTimeout(() => el.remove(), 220);
    }, 3400);
  }

  // Persistent unique device ID for voting
  function getDeviceId() {
    let id = localStorage.getItem('psl_device_id');
    if (!id || id.length < 16) {
      const bytes = new Uint8Array(16);
      crypto.getRandomValues(bytes);
      id = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
      localStorage.setItem('psl_device_id', id);
    }
    return id;
  }

  async function api(url, options = {}) {
    const opts = {
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-Device-Id': getDeviceId(),
        ...(options.headers || {})
      },
      ...options
    };
    const res = await fetch(url, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // Modal helpers
  function openModal(id) {
    const el = $(id);
    if (el) el.classList.remove('hidden');
  }

  function closeModal(id) {
    const el = $(id);
    if (el) el.classList.add('hidden');
    if (id === 'detailModal') {
      state.openDetailSiteId = null;
    }
  }

  // Theme handling
  function initTheme() {
    const saved = localStorage.getItem('psl_theme') || 'dark';
    applyTheme(saved);
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('psl_theme', theme);
    $('themeIconSun').classList.toggle('hidden', theme !== 'dark');
    $('themeIconMoon').classList.toggle('hidden', theme === 'dark');
  }

  function formatIntervalCalm(sec) {
    const s = Number(sec) || 300;
    if (s >= 60 && s % 60 === 0) {
      const m = s / 60;
      return `${m} min`;
    }
    return `${s}s`;
  }

  // Status badge helper
  function getStatusVisual(site, isChecking) {
    if (isChecking && !site.lastCheckedAt) {
      return {
        cardClass: 'status-checking',
        badgeClass: 'checking',
        label: 'Checking',
        dotHtml: '<span class="status-dot"></span>'
      };
    }
    if (site.paused) {
      return {
        cardClass: 'status-paused',
        badgeClass: 'paused',
        label: 'Paused',
        dotHtml: '<span class="status-dot"></span>'
      };
    }
    if (site.status === 'active') {
      return {
        cardClass: 'status-active',
        badgeClass: 'active',
        label: 'Active',
        dotHtml: '<span class="status-dot"></span>'
      };
    }
    if (site.status === 'degraded') {
      return {
        cardClass: 'status-degraded',
        badgeClass: 'degraded',
        label: 'Issue',
        dotHtml: '<span class="status-dot"></span>'
      };
    }
    if (site.status === 'inactive') {
      return {
        cardClass: 'status-inactive',
        badgeClass: 'inactive',
        label: 'Down',
        dotHtml: '<span class="status-dot"></span>'
      };
    }
    return {
      cardClass: 'status-pending',
      badgeClass: 'pending',
      label: 'Pending',
      dotHtml: '<span class="status-dot"></span>'
    };
  }

  function getSslLabel(site) {
    if (site.url.startsWith('http://')) {
      if (site.finalUrl && site.finalUrl.startsWith('https://') && site.sslValid === true) {
        return { text: 'HTTP→SSL', cls: 'warn' };
      }
      return { text: 'No SSL', cls: 'warn' };
    }
    if (site.sslValid === true) {
      if (typeof site.sslDaysRemaining === 'number') {
        if (site.sslDaysRemaining <= 14) {
          return { text: `Exp ${site.sslDaysRemaining}d`, cls: 'warn', title: `SSL certificate expires in ${site.sslDaysRemaining} days` };
        }
        return { text: `OK · ${site.sslDaysRemaining}d`, cls: 'ok', title: `SSL Valid (${site.sslDaysRemaining} days remaining)` };
      }
      return { text: 'Valid', cls: 'ok' };
    }
    if (site.sslValid === false) {
      return { text: 'Invalid', cls: 'err' };
    }
    return { text: '—', cls: '' };
  }

  function getHttpLabel(site) {
    if (site.httpStatus === null || site.httpStatus === undefined) {
      return site.status === 'inactive' ? { text: 'ERR', cls: 'err' } : { text: '—', cls: '' };
    }
    if (site.httpStatus >= 200 && site.httpStatus < 400) {
      return { text: `${site.httpStatus} OK`, cls: 'ok' };
    }
    if (site.httpStatus === 403 || site.httpStatus === 429) {
      return { text: `HTTP ${site.httpStatus}`, cls: 'err' };
    }
    return { text: `HTTP ${site.httpStatus}`, cls: 'err' };
  }

  const REPORT_OPTIONS = [
    { key: 'paying', label: 'Paying', tone: 'ok' },
    { key: 'withdrawal_error', label: 'Withdrawal Error', tone: 'err' },
    { key: 'maintenance', label: 'Maintenance', tone: 'warn' },
    { key: 'slow', label: 'Slow', tone: 'warn' },
    { key: 'scam', label: 'Scam', tone: 'err' }
  ];

  function renderReportPills(site) {
    const counts = site.reports?.counts || {};
    const selected = new Set(site.reports?.userReports || []);
    return REPORT_OPTIONS.map((opt) => {
      const cnt = counts[opt.key] || 0;
      const isSelected = selected.has(opt.key);
      return `
        <button
          class="report-pill tone-${opt.tone}${isSelected ? ' selected' : ''}"
          data-action="report"
          data-reason="${opt.key}"
          data-id="${site.id}"
          type="button"
          title="Click to report or unselect (re-choosable anytime)"
        >
          <span>${opt.label}</span>
          ${cnt > 0 ? `<span class="report-count">${cnt}</span>` : ''}
        </button>
      `;
    }).join('');
  }

  function renderHeartbeatBars(site) {
    const checks = site.recentChecks || [];
    const totalSlots = 20;
    const emptySlots = Math.max(0, totalSlots - checks.length);
    const bars = [];

    for (let i = 0; i < emptySlots; i++) {
      bars.push('<div class="hb-bar" title="No check data yet"></div>');
    }

    for (const c of checks.slice(-totalSlots)) {
      const cls = c.status === 'active' ? 'active' : c.status === 'degraded' ? 'degraded' : 'inactive';
      const label = c.status === 'active' ? 'Active' : c.status === 'degraded' ? 'Active (Issue)' : 'Not Active';
      const code = c.httpStatus ? `HTTP ${c.httpStatus}` : (c.errorSummary || 'Offline');
      const ms = typeof c.responseTimeMs === 'number' ? `${c.responseTimeMs}ms` : '—';
      const tip = `${label} · ${code} · ${ms} · ${formatDateTime(c.checkedAt)}`;
      bars.push(`<div class="hb-bar ${cls}" title="${escapeHtml(tip)}"></div>`);
    }

    return bars.join('');
  }

  function renderIssuesBox(site, isChecking) {
    if (site.paused) {
      return `<div class="issues-box neutral">Paused</div>`;
    }
    if (site.status === 'pending' || (isChecking && !site.lastCheckedAt)) {
      return `<div class="issues-box neutral">Checking status...</div>`;
    }
    const issues = site.issues || [];
    if (issues.length === 0 && site.status === 'active') {
      return `
        <div class="issues-box healthy">
          <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          <span>Healthy</span>
        </div>
      `;
    }

    const hasCritical = site.status === 'inactive' || issues.some((i) => i.severity === 'critical');
    const boxCls = hasCritical ? 'critical' : 'warning';

    const itemsHtml = issues.slice(0, 3).map((issue) => `
      <div class="issue-item">
        <span class="issue-dot ${issue.severity === 'critical' ? 'critical' : 'warning'}"></span>
        <div>
          <span class="issue-title">${escapeHtml(issue.title)}</span>
          <div class="issue-msg">${escapeHtml(issue.message)}</div>
        </div>
      </div>
    `).join('');

    const extraCount = issues.length > 3 ? `<div class="issue-msg">+${issues.length - 3} more issue(s) — click Details</div>` : '';
    return `<div class="issues-box ${boxCls}">${itemsHtml}${extraCount}</div>`;
  }

  function getFilteredSites() {
    const q = state.searchQuery.trim().toLowerCase();
    let list = state.sites.filter((site) => {
      if (state.statusFilter === 'active' && (site.paused || !site.isActive)) return false;
      if (state.statusFilter === 'inactive' && (site.paused || site.status !== 'inactive')) return false;
      if (state.statusFilter === 'issues' && (site.paused || !(site.issues && site.issues.length > 0))) return false;
      if (state.statusFilter === 'paused' && !site.paused) return false;

      if (q) {
        const hay = [
          site.name,
          site.url,
          site.hostname,
          site.category,
          site.notes,
          site.resolvedIp,
          site.pageTitle,
          site.lastError,
          ...(site.issues || []).map((i) => `${i.title} ${i.message}`)
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const rankActive = (s) => (s.paused ? 4 : s.status === 'active' ? 1 : s.status === 'degraded' ? 2 : s.status === 'inactive' ? 3 : 5);
    const rankInactive = (s) => (s.paused ? 4 : s.status === 'inactive' ? 1 : s.status === 'degraded' ? 2 : s.status === 'active' ? 3 : 5);

    const ipToNum = (ip) => {
      if (!ip) return Number.MAX_SAFE_INTEGER;
      const parts = String(ip).split('.').map(Number);
      if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return Number.MAX_SAFE_INTEGER - 1;
      return ((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3];
    };

    if (state.sortBy === 'active_first') {
      list = [...list].sort((a, b) => rankActive(a) - rankActive(b) || a.id - b.id);
    } else if (state.sortBy === 'inactive_first') {
      list = [...list].sort((a, b) => rankInactive(a) - rankInactive(b) || a.id - b.id);
    } else if (state.sortBy === 'issues_first') {
      list = [...list].sort((a, b) => (b.issues?.length || 0) - (a.issues?.length || 0) || rankInactive(a) - rankInactive(b));
    } else if (state.sortBy === 'slowest') {
      list = [...list].sort((a, b) => (b.responseTimeMs || 0) - (a.responseTimeMs || 0));
    } else if (state.sortBy === 'ip_asc') {
      list = [...list].sort((a, b) => ipToNum(a.resolvedIp) - ipToNum(b.resolvedIp) || a.name.localeCompare(b.name));
    } else if (state.sortBy === 'name_asc') {
      list = [...list].sort((a, b) => a.name.localeCompare(b.name));
    }

    return list;
  }

  function renderAuthUI() {
    const loggedIn = state.auth.authenticated;
    if (IS_ADMIN_PAGE) {
      if ($('adminLoginGate')) $('adminLoginGate').classList.toggle('hidden', loggedIn);
      if ($('adminAppShell')) $('adminAppShell').classList.toggle('hidden', !loggedIn);
      if (loggedIn && $('adminUserLabel')) {
        $('adminUserLabel').textContent = state.auth.username || 'admin';
      }
      return;
    }
    if ($('openLoginBtn')) $('openLoginBtn').classList.toggle('hidden', loggedIn);
    if ($('adminToolbar')) $('adminToolbar').classList.toggle('hidden', !loggedIn);
    if ($('adminHintBar')) $('adminHintBar').classList.toggle('hidden', loggedIn);
  }

  function renderSummary() {
    const sites = state.sites;
    let active = 0;
    let degraded = 0;
    let inactive = 0;
    let paused = 0;
    let issues = 0;
    let latencySum = 0;
    let latencyCount = 0;

    for (const s of sites) {
      if (s.paused) {
        paused++;
      } else {
        if (s.status === 'active') active++;
        else if (s.status === 'degraded') degraded++;
        else if (s.status === 'inactive') inactive++;
        if (s.issues && s.issues.length > 0) issues++;
        if (s.isActive && typeof s.responseTimeMs === 'number') {
          latencySum += s.responseTimeMs;
          latencyCount++;
        }
      }
    }

    const totalActive = active + degraded;
    $('statTotal').textContent = String(sites.length);
    $('statActive').textContent = String(totalActive);
    $('statActiveSub').textContent = degraded > 0 ? `${active} ok · ${degraded} warn` : 'Online';
    $('statInactive').textContent = String(inactive);
    $('statIssues').textContent = String(issues);
    $('statLatency').textContent = latencyCount > 0 ? `${Math.round(latencySum / latencyCount)} ms` : '—';
    $('statIntervalSub').textContent = `Every ${formatIntervalCalm(state.settings.checkIntervalSec)}`;

    // Filter pill counts
    $('cntAll').textContent = String(sites.length);
    $('cntActive').textContent = String(totalActive);
    $('cntInactive').textContent = String(inactive);
    $('cntIssues').textContent = String(issues);
    $('cntPaused').textContent = String(paused);
    $('incidentCountBadge').textContent = String(state.incidents.length);
  }

  function renderCards() {
    const grid = $('cardsGrid');
    grid.classList.toggle('compact', state.compactGrid);

    const filtered = getFilteredSites();
    $('emptyState').classList.toggle('hidden', filtered.length > 0);
    if (filtered.length === 0) {
      grid.innerHTML = '';
      return;
    }

    const isAdmin = IS_ADMIN_PAGE && state.auth.authenticated;

    grid.innerHTML = filtered.map((site) => {
      const isChecking = state.checkingIds.has(site.id);
      const vis = getStatusVisual(site, isChecking);
      const httpInfo = getHttpLabel(site);
      const sslInfo = getSslLabel(site);
      const latencyText = typeof site.responseTimeMs === 'number' ? `${site.responseTimeMs} ms` : '—';
      const latencyCls =
        typeof site.responseTimeMs !== 'number' ? '' :
        site.responseTimeMs > 3500 ? 'warn' :
        site.isActive ? 'ok' : '';
      const uptimeText = site.uptimePct === null || site.uptimePct === undefined ? '—' : `${site.uptimePct}%`;
      const uptimeCls =
        site.uptimePct === null || site.uptimePct === undefined ? '' :
        site.uptimePct >= 90 ? 'ok' : site.uptimePct >= 50 ? 'warn' : 'err';
      const monogram = (site.name || site.hostname || '?').slice(0, 2).toUpperCase();
      const logoVer = site.updatedAt ? `?v=${encodeURIComponent(site.updatedAt)}` : '';
      const logoUrl = `/api/sites/${site.id}/logo${logoVer}`;
      const regInfo = formatDomainReg(site.domainRegisteredAt);

      const adminButtons = isAdmin ? `
        <button class="btn btn-ghost btn-icon-sm" data-action="recheck" data-id="${site.id}" type="button" title="Check Now" ${isChecking ? 'disabled' : ''}>
          <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
            <polyline points="23 4 23 10 17 10"></polyline>
            <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
          </svg>
        </button>
        <button class="btn btn-ghost btn-icon-sm" data-action="edit" data-id="${site.id}" type="button" title="Edit Website">
          <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path>
            <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path>
          </svg>
        </button>
        <button class="btn btn-danger-ghost btn-icon-sm" data-action="delete" data-id="${site.id}" type="button" title="Delete Website">
          <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="3 6 5 6 21 6"></polyline>
            <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"></path>
            <path d="M10 11v6M14 11v6"></path>
          </svg>
        </button>
      ` : '';

      return `
        <article class="site-card ${vis.cardClass}${isChecking ? ' is-updating' : ''}${site.scammed ? ' is-scammed' : ''}" data-site-id="${site.id}">
          ${site.scammed ? '<div class="scammed-stamp" aria-label="SCAMMED"><span>SCAMMED</span></div>' : ''}
          <div class="card-body">
            <div class="card-top">
              <div class="site-identity">
                <div class="site-avatar" aria-hidden="true">
                  <img class="site-logo-img" src="${escapeHtml(logoUrl)}" alt="" loading="lazy" referrerpolicy="no-referrer" onerror="this.remove();" />
                  <span class="site-monogram">${escapeHtml(monogram)}</span>
                </div>
                <div class="site-name-wrap">
                  <div class="site-name-row">
                    <h3 class="site-name" title="${escapeHtml(site.name)}">${escapeHtml(site.name)}</h3>
                    <span class="category-tag">${escapeHtml(site.category)}</span>
                  </div>
                  <div class="site-host" title="${escapeHtml(site.hostname)}">${escapeHtml(site.hostname)}</div>
                </div>
              </div>
              <span class="status-badge ${vis.badgeClass}">
                ${vis.dotHtml}
                <span>${vis.label}</span>
              </span>
            </div>

            <div class="url-strip url-strip-masked">
              <div class="url-masked-info">
                <svg class="icon-xs url-lock-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                  <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                  <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                </svg>
                <span class="url-text">${escapeHtml(maskReferralUrl(site.url))}</span>
              </div>
              <div class="url-actions">
                ${isAdmin ? `
                <button class="btn btn-ghost btn-icon-sm" data-action="copy" data-url="${escapeHtml(site.url)}" type="button" title="Copy full monitored URL (Admin)">
                  <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                    <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
                  </svg>
                </button>` : ''}
                <a class="btn btn-secondary btn-sm visit-link-btn" href="${escapeHtml(site.url)}" target="_blank" rel="noopener noreferrer" title="Open website in a new tab">
                  <span>Visit</span>
                  <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>
                    <polyline points="15 3 21 3 21 9"></polyline>
                    <line x1="10" y1="14" x2="21" y2="3"></line>
                  </svg>
                </a>
              </div>
            </div>

            <div class="metrics-grid">
              <div class="metric-box">
                <span class="metric-label">HTTP</span>
                <span class="metric-val ${httpInfo.cls}">${escapeHtml(httpInfo.text)}</span>
              </div>
              <div class="metric-box">
                <span class="metric-label">Latency</span>
                <span class="metric-val ${latencyCls}">${escapeHtml(latencyText)}</span>
              </div>
              <div class="metric-box">
                <span class="metric-label">SSL / TLS</span>
                <span class="metric-val ${sslInfo.cls}" title="${escapeHtml(sslInfo.title || sslInfo.text)}">${escapeHtml(sslInfo.text)}</span>
              </div>
              <div class="metric-box">
                <span class="metric-label">Uptime</span>
                <span class="metric-val ${uptimeCls}">${escapeHtml(uptimeText)}</span>
              </div>
            </div>

            <div class="domain-reg-row${regInfo && regInfo.isNew ? ' is-new' : ''}">
              <div class="domain-reg-left">
                <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                  <rect x="3" y="4" width="18" height="18" rx="2" ry="2"></rect>
                  <line x1="16" y1="2" x2="16" y2="6"></line>
                  <line x1="8" y1="2" x2="8" y2="6"></line>
                  <line x1="3" y1="10" x2="21" y2="10"></line>
                </svg>
                <span class="domain-reg-label">DNS Registration</span>
              </div>
              <span class="domain-reg-value">${regInfo ? escapeHtml(regInfo.short) : 'Checking...'}</span>
            </div>

            <div class="domain-reg-row">
              <div class="domain-reg-left">
                <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                  <rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect>
                  <rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect>
                  <line x1="6" y1="6" x2="6.01" y2="6"></line>
                  <line x1="6" y1="18" x2="6.01" y2="18"></line>
                </svg>
                <span class="domain-reg-label">Server IP</span>
              </div>
              <span class="domain-reg-value">${site.resolvedIp ? escapeHtml(site.resolvedIp) : 'Resolving...'}</span>
            </div>

            <div class="heartbeat-wrap">
              <div class="heartbeat-header">
                <span>History</span>
                <span>${site.recentChecks ? site.recentChecks.length : 0} checks</span>
              </div>
              <div class="heartbeat-bars">
                ${renderHeartbeatBars(site)}
              </div>
            </div>

            ${renderIssuesBox(site, isChecking)}

            <div class="report-strip">
              <div class="report-strip-label">User Reports</div>
              <div class="report-pills">${renderReportPills(site)}</div>
            </div>

            ${site.notes ? `<div class="card-notes" title="${escapeHtml(site.notes)}">${escapeHtml(site.notes)}</div>` : ''}
          </div>

          <div class="card-footer">
            <div class="vote-group">
              <button class="vote-btn vote-up${site.votes?.userVote === 'up' ? ' voted' : ''}" data-action="vote" data-vote="up" data-id="${site.id}" type="button" title="Vote Paying / Legit (1 vote per device & IP)" ${site.votes?.userVote ? 'disabled' : ''}>
                <span>👍</span>
                <span>${site.votes?.up ?? 0}</span>
              </button>
              <button class="vote-btn vote-down${site.votes?.userVote === 'down' ? ' voted' : ''}" data-action="vote" data-vote="down" data-id="${site.id}" type="button" title="Vote Scam / Not Paying (1 vote per device & IP)" ${site.votes?.userVote ? 'disabled' : ''}>
                <span>👎</span>
                <span>${site.votes?.down ?? 0}</span>
              </button>
            </div>
            <div class="card-actions">
              <button class="btn btn-ai btn-sm" data-action="analyze" data-id="${site.id}" type="button" title="Run AI Risk Analyst">AI Analyst</button>
              <button class="btn btn-secondary btn-sm" data-action="inspect" data-id="${site.id}" type="button">Details</button>
              ${adminButtons}
            </div>
          </div>
        </article>
      `;
    }).join('');
  }

  function renderIncidents() {
    const list = $('incidentsList');
    if (!state.incidents || state.incidents.length === 0) {
      list.innerHTML = `<div class="loading-box">No incidents or issues recorded yet.</div>`;
      return;
    }

    list.innerHTML = state.incidents.map((inc) => `
      <div class="incident-row">
        <div class="incident-left">
          <span class="sev-badge ${escapeHtml(inc.severity)}">${escapeHtml(inc.severity)}</span>
          <div>
            <div class="incident-summary">${escapeHtml(inc.siteName)} — ${escapeHtml(inc.summary)}</div>
            <div class="incident-site">${escapeHtml(maskReferralUrl(inc.siteUrl))}</div>
            ${inc.details ? `<div class="incident-details">${escapeHtml(inc.details)}</div>` : ''}
          </div>
        </div>
        <div class="incident-time" title="${escapeHtml(formatDateTime(inc.createdAt))}">
          ${formatRelativeTime(inc.createdAt)}
        </div>
      </div>
    `).join('');
  }

  function renderAll() {
    renderAuthUI();
    renderSummary();
    renderCards();
    renderIncidents();
    updateScanCountdown();
  }

  function updateScanCountdown() {
    const scanBtn = $('scanAllBtn');
    const intervalText = formatIntervalCalm(state.settings.checkIntervalSec);
    if (state.scheduler.isScanningAll) {
      $('nextScanText').textContent = 'Checking...';
      if (scanBtn) scanBtn.disabled = true;
      return;
    }
    if (scanBtn) scanBtn.disabled = false;
    $('nextScanText').textContent = `Every ${intervalText}`;
  }

  // Detail modal with SVG latency sparkline
  function buildSparklineSvg(history) {
    const points = [...history].reverse().filter((h) => typeof h.responseTimeMs === 'number');
    if (points.length < 2) {
      return '<div class="muted" style="padding: 16px 0; text-align:center;">Waiting for at least 2 checks to render latency graph.</div>';
    }
    const width = 760;
    const height = 88;
    const padX = 10;
    const padY = 12;
    const maxVal = Math.max(200, ...points.map((p) => p.responseTimeMs));
    const minVal = 0;

    const coords = points.map((p, idx) => {
      const x = padX + (idx / (points.length - 1)) * (width - padX * 2);
      const y = height - padY - ((p.responseTimeMs - minVal) / (maxVal - minVal)) * (height - padY * 2);
      return { x, y, p };
    });

    const polyline = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
    const areaPath = `M ${coords[0].x.toFixed(1)},${height - padY} ` +
      coords.map((c) => `L ${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ') +
      ` L ${coords[coords.length - 1].x.toFixed(1)},${height - padY} Z`;

    const circles = coords.map((c) => {
      const color = c.p.status === 'active' ? '#10b981' : c.p.status === 'degraded' ? '#f59e0b' : '#f43f5e';
      return `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="3.4" fill="${color}"><title>${c.p.responseTimeMs}ms · ${formatDateTime(c.p.checkedAt)}</title></circle>`;
    }).join('');

    return `
      <svg class="sparkline-svg" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
        <defs>
          <linearGradient id="sparkFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#6366f1" stop-opacity="0.34" />
            <stop offset="100%" stop-color="#6366f1" stop-opacity="0.02" />
          </linearGradient>
        </defs>
        <path d="${areaPath}" fill="url(#sparkFill)" />
        <polyline fill="none" stroke="#818cf8" stroke-width="2" points="${polyline}" />
        ${circles}
      </svg>
    `;
  }

  function formatAiHtml(text) {
    const lines = String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const items = lines.map((line) => {
      const clean = line.replace(/^[-•*]\s*/, '');
      return `<li>${escapeHtml(clean)}</li>`;
    });
    return `<ul class="ai-bullets">${items.join('')}</ul>`;
  }

  async function runAiAnalysis(siteId, force = false) {
    const box = document.getElementById('aiAnalystBox');
    if (!box) return;
    box.innerHTML = '<div class="ai-loading">Analyzing live telemetry, DNS age, IP &amp; community reports...</div>';
    try {
      const res = await api(`/api/sites/${siteId}/analyze${force ? '?force=1' : ''}`, { method: 'POST' });
      const risk = (res.riskLevel || 'HIGH').toUpperCase();
      const riskCls = risk === 'CRITICAL' || risk === 'HIGH' ? 'err' : risk === 'MEDIUM' ? 'warn' : 'ok';
      box.innerHTML = `
        <div class="ai-header">
          <div class="ai-title-row">
            <span class="ai-spark">✦</span>
            <strong>AI Risk Analyst</strong>
            <span class="ai-risk-badge risk-${riskCls}">${escapeHtml(risk)} RISK</span>
          </div>
          <span class="ai-time">${formatRelativeTime(res.analyzedAt)}${res.cached ? ' · cached' : ''}</span>
        </div>
        ${formatAiHtml(res.analysis)}
        <div class="ai-disclaimer">Generated from live telemetry &amp; community reports. Not financial advice.</div>
      `;
    } catch (err) {
      box.innerHTML = `<div class="form-error">${escapeHtml(err.message)}</div>`;
    }
  }

  async function openSiteDetail(siteId, autoAnalyze = false) {
    state.openDetailSiteId = siteId;
    openModal('detailModal');
    $('detailModalBody').innerHTML = '<div class="loading-box">Loading full diagnostics...</div>';

    try {
      const { site, history, incidents } = await api(`/api/sites/${siteId}`);
      const vis = getStatusVisual(site, state.checkingIds.has(site.id));
      $('detailModalTitle').textContent = site.name;
      $('detailStatusBadge').innerHTML = `<span class="status-badge ${vis.badgeClass}">${vis.dotHtml}<span>${vis.label}</span></span>`;

      const sslSummary = site.url.startsWith('http://')
        ? 'Unencrypted HTTP (No SSL)'
        : site.sslValid === true
          ? `Valid · ${site.sslIssuer || 'Trusted CA'} (${site.sslDaysRemaining ?? '?'}d left)`
          : site.sslValid === false
            ? 'Invalid / Unverified Certificate'
            : 'Unavailable';

      const issuesHtml = (site.issues && site.issues.length > 0)
        ? site.issues.map((i) => `
            <div class="issue-item">
              <span class="issue-dot ${i.severity === 'critical' ? 'critical' : 'warning'}"></span>
              <div>
                <span class="issue-title">${escapeHtml(i.title)}</span>
                <span class="badge-muted" style="margin-left:6px;">${escapeHtml(i.code)}</span>
                <div class="issue-msg">${escapeHtml(i.message)}</div>
              </div>
            </div>
          `).join('')
        : '<div class="issues-box healthy">No active issues detected for this website.</div>';

      const historyRows = history.slice(0, 20).map((h) => {
        const badgeCls = h.status === 'active' ? 'active' : h.status === 'degraded' ? 'degraded' : 'inactive';
        const label = h.status === 'active' ? 'Active' : h.status === 'degraded' ? 'Active · Issue' : 'Not Active';
        const summary = h.errorSummary || (h.issues && h.issues.length ? h.issues.map((i) => i.title).join(', ') : 'Healthy');
        return `
          <tr>
            <td>${escapeHtml(formatDateTime(h.checkedAt))}</td>
            <td><span class="status-badge ${badgeCls}">${label}</span></td>
            <td style="font-family:var(--font-mono);">${h.httpStatus ?? '—'}</td>
            <td style="font-family:var(--font-mono);">${typeof h.responseTimeMs === 'number' ? `${h.responseTimeMs} ms` : '—'}</td>
            <td>${escapeHtml(summary)}</td>
          </tr>
        `;
      }).join('');

      const siteIncidentsHtml = incidents.length > 0
        ? incidents.slice(0, 10).map((inc) => `
            <div class="incident-row" style="padding:10px 12px;">
              <div class="incident-left">
                <span class="sev-badge ${escapeHtml(inc.severity)}">${escapeHtml(inc.severity)}</span>
                <div>
                  <div class="incident-summary">${escapeHtml(inc.summary)}</div>
                  ${inc.details ? `<div class="incident-details">${escapeHtml(inc.details)}</div>` : ''}
                </div>
              </div>
              <div class="incident-time">${escapeHtml(formatDateTime(inc.createdAt))}</div>
            </div>
          `).join('')
        : '<div class="muted" style="padding:10px 0;">No status change incidents logged yet for this site.</div>';

      $('detailModalBody').innerHTML = `
        <div id="aiAnalystBox" class="ai-panel">
          ${site.aiAnalysis ? `
            <div class="ai-header">
              <div class="ai-title-row">
                <span class="ai-spark">✦</span>
                <strong>AI Risk Analyst</strong>
                <span class="ai-risk-badge risk-${(site.aiRiskLevel === 'LOW') ? 'ok' : (site.aiRiskLevel === 'MEDIUM') ? 'warn' : 'err'}">${escapeHtml(site.aiRiskLevel || 'HIGH')} RISK</span>
              </div>
              <span class="ai-time">${formatRelativeTime(site.aiAnalyzedAt)}</span>
            </div>
            ${formatAiHtml(site.aiAnalysis)}
            <div class="ai-disclaimer">Generated from live telemetry &amp; community reports. Not financial advice.</div>
          ` : `
            <div class="ai-empty-row">
              <span><strong>✦ AI Risk Analyst</strong> — Get an instant summary of domain age, IP, issues &amp; user reports.</span>
              <button id="triggerAiBtn" class="btn btn-ai btn-sm" type="button">Analyze Now</button>
            </div>
          `}
        </div>

        <div class="detail-grid">
          <div class="detail-stat">
            <div class="detail-stat-label">Monitored Link</div>
            <div class="detail-stat-value">${escapeHtml(maskReferralUrl(site.url))}</div>
          </div>
          <div class="detail-stat">
            <div class="detail-stat-label">Final Resolved Host</div>
            <div class="detail-stat-value">${escapeHtml(site.finalUrl ? maskReferralUrl(site.finalUrl) : '—')}</div>
          </div>
          <div class="detail-stat">
            <div class="detail-stat-label">Resolved IP / Server</div>
            <div class="detail-stat-value">${escapeHtml(site.resolvedIp || '—')}${site.serverHeader ? ` · ${escapeHtml(site.serverHeader)}` : ''}</div>
          </div>
          <div class="detail-stat">
            <div class="detail-stat-label">SSL / TLS Certificate</div>
            <div class="detail-stat-value">${escapeHtml(sslSummary)}</div>
          </div>
          <div class="detail-stat">
            <div class="detail-stat-label">Page Title</div>
            <div class="detail-stat-value">${escapeHtml(site.pageTitle || '—')}</div>
          </div>
          <div class="detail-stat">
            <div class="detail-stat-label">Domain Registered</div>
            <div class="detail-stat-value">${escapeHtml(site.domainRegisteredAt ? formatDomainReg(site.domainRegisteredAt).full : 'Unavailable')}</div>
          </div>
          <div class="detail-stat">
            <div class="detail-stat-label">Last Checked</div>
            <div class="detail-stat-value">${escapeHtml(formatDateTime(site.lastCheckedAt))}</div>
          </div>
        </div>

        <div>
          <div class="section-subhead" style="margin-bottom:8px;">Notes</div>
          ${IS_ADMIN_PAGE && state.auth.authenticated ? `
            <div style="display:flex;flex-direction:column;gap:8px;">
              <textarea id="detailNotesInput" rows="3" placeholder="Add notes about this site..." style="width:100%;background:var(--bg-subtle);border:1px solid var(--border-strong);color:var(--text);border-radius:var(--radius-sm);padding:9px 12px;font-family:inherit;font-size:13px;">${escapeHtml(site.notes || '')}</textarea>
              <div style="display:flex;justify-content:flex-end;">
                <button id="saveDetailNotesBtn" class="btn btn-primary btn-sm" type="button">Save Notes</button>
              </div>
            </div>
          ` : `
            <div class="panel-card" style="padding:12px 14px;font-size:13px;color:var(--text-secondary);white-space:pre-wrap;">
              ${site.notes ? escapeHtml(site.notes) : '<span class="muted">No notes yet.</span>'}
            </div>
          `}
        </div>

        <div>
          <div class="section-subhead" style="margin-bottom:8px;">Detected Issues</div>
          <div class="${site.issues?.length ? (site.status === 'inactive' ? 'issues-box critical' : 'issues-box warning') : ''}">
            ${issuesHtml}
          </div>
        </div>

        <div class="sparkline-card">
          <div class="heartbeat-header" style="margin-bottom:6px;">
            <span class="section-subhead">Response Latency Trend</span>
            <span>Uptime: ${site.uptimePct !== null ? `${site.uptimePct}%` : '—'}</span>
          </div>
          ${buildSparklineSvg(history)}
        </div>

        <div>
          <div class="section-subhead" style="margin-bottom:8px;">Recent Check History</div>
          <div class="history-table-wrap">
            <table class="history-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Status</th>
                  <th>HTTP</th>
                  <th>Latency</th>
                  <th>Notes / Issue</th>
                </tr>
              </thead>
              <tbody>
                ${historyRows || '<tr><td colspan="5" style="text-align:center;">No check history yet.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>

        <div>
          <div class="section-subhead" style="margin-bottom:8px;">Site Incident Log</div>
          <div class="panel-card">${siteIncidentsHtml}</div>
        </div>
      `;

      const triggerBtn = document.getElementById('triggerAiBtn');
      if (triggerBtn) {
        triggerBtn.addEventListener('click', () => runAiAnalysis(siteId, false));
      }
      const saveNotesBtn = document.getElementById('saveDetailNotesBtn');
      if (saveNotesBtn) {
        saveNotesBtn.addEventListener('click', async () => {
          const notesVal = document.getElementById('detailNotesInput')?.value.trim() || '';
          saveNotesBtn.disabled = true;
          try {
            const res = await api(`/api/sites/${siteId}`, {
              method: 'PATCH',
              body: JSON.stringify({ notes: notesVal })
            });
            upsertSite(res.site);
            renderCards();
            showToast('Notes saved', 'success');
          } catch (err) {
            showToast(err.message, 'error');
          } finally {
            saveNotesBtn.disabled = false;
          }
        });
      }
      if (autoAnalyze) {
        runAiAnalysis(siteId, false);
      }
    } catch (err) {
      $('detailModalBody').innerHTML = `<div class="form-error">${escapeHtml(err.message)}</div>`;
    }
  }

  // Upsert site in state
  function upsertSite(site) {
    if (!site) return;
    const idx = state.sites.findIndex((s) => s.id === site.id);
    if (idx === -1) state.sites.push(site);
    else state.sites[idx] = site;
  }

  // Initial load
  async function loadDashboard() {
    try {
      const data = await api('/api/dashboard');
      state.sites = data.sites || [];
      state.summary = data.summary || null;
      state.incidents = data.incidents || [];
      state.settings = data.settings || state.settings;
      state.scheduler = data.scheduler || state.scheduler;
      state.auth = data.auth || state.auth;
      state.checkingIds = new Set(state.scheduler.checkingSiteIds || []);
      renderAll();
    } catch (err) {
      showToast(`Failed to load dashboard: ${err.message}`, 'error');
    }
  }

  // Real-time SSE connection (with calm polling fallback on Cloudflare Workers)
  function connectSSE() {
    const badge = $('liveBadge');
    const badgeText = $('liveBadgeText');

    fetch('/api/events', { method: 'GET', credentials: 'same-origin' })
      .then((res) => {
        if (res.status === 204) {
          // Cloudflare Workers mode: calm 30s background refresh
          if (badge) badge.className = 'live-badge';
          if (badgeText) badgeText.textContent = 'LIVE';
          setInterval(() => {
            if (!document.hidden) loadDashboard();
          }, 30000);
          return;
        }
        // Cancel probe stream and open native EventSource for local Node server
        try { res.body?.cancel(); } catch {}
        startEventSource(badge, badgeText);
      })
      .catch(() => startEventSource(badge, badgeText));
  }

  function startEventSource(badge, badgeText) {
    const es = new EventSource('/api/events');

    es.addEventListener('connected', (e) => {
      badge.className = 'live-badge';
      badgeText.textContent = 'LIVE';
      try {
        const data = JSON.parse(e.data);
        if (data.scheduler) {
          state.scheduler = data.scheduler;
          state.checkingIds = new Set(data.scheduler.checkingSiteIds || []);
          updateScanCountdown();
        }
      } catch {}
    });

    es.addEventListener('site_checking', (e) => {
      try {
        const { siteId } = JSON.parse(e.data);
        state.checkingIds.add(siteId);
        // Calmly mark only that card without re-rendering the entire grid
        const card = document.querySelector(`.site-card[data-site-id="${siteId}"]`);
        if (card) card.classList.add('is-updating');
      } catch {}
    });

    es.addEventListener('site_updated', (e) => {
      try {
        const data = JSON.parse(e.data);
        if (data.site) {
          state.checkingIds.delete(data.site.id);
          upsertSite(data.site);
        }
        if (data.incidents) state.incidents = data.incidents;
        renderAll();
      } catch {}
    });

    es.addEventListener('site_added', (e) => {
      try {
        const data = JSON.parse(e.data);
        if (data.site) upsertSite(data.site);
        renderAll();
      } catch {}
    });

    es.addEventListener('site_deleted', (e) => {
      try {
        const { siteId } = JSON.parse(e.data);
        state.sites = state.sites.filter((s) => s.id !== siteId);
        state.checkingIds.delete(siteId);
        renderAll();
      } catch {}
    });

    es.addEventListener('scan_started', (e) => {
      try {
        const data = JSON.parse(e.data);
        state.scheduler = { ...state.scheduler, ...data, isScanningAll: true };
        updateScanCountdown();
      } catch {}
    });

    es.addEventListener('scan_completed', (e) => {
      try {
        const data = JSON.parse(e.data);
        if (data.scheduler) state.scheduler = data.scheduler;
        state.scheduler.isScanningAll = false;
        state.checkingIds.clear();
        if (data.incidents) state.incidents = data.incidents;
        renderAll();
      } catch {}
    });

    es.addEventListener('scheduler', (e) => {
      try {
        state.scheduler = JSON.parse(e.data);
        updateScanCountdown();
      } catch {}
    });

    es.onerror = () => {
      badge.className = 'live-badge offline';
      badgeText.textContent = 'RECONNECTING';
    };
  }

  // Count URLs in bulk textarea
  function countBulkUrls(text) {
    let count = 0;
    for (const rawLine of String(text || '').split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || line.startsWith('//')) continue;
      const matches = line.match(/https?:\/\/[^\s"'<>]+/gi);
      if (matches && matches.length) count += matches.length;
      else if (/^[a-z0-9.-]+\.[a-z]{2,}(\/\S*)?$/i.test(line)) count += 1;
    }
    return count;
  }

  function setStatusFilter(filter) {
    state.statusFilter = filter;
    state.activeView = 'cards';
    document.querySelectorAll('.view-tab').forEach((btn) => {
      const active = btn.dataset.view === 'cards';
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    $('cardsSection').classList.remove('hidden');
    $('incidentsSection').classList.add('hidden');
    document.querySelectorAll('#statusFilterPills .filter-pill').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.filter === filter);
    });
    renderCards();
  }

  // Wire up events
  function bindEvents() {
    // Theme toggle
    $('themeToggleBtn').addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme') || 'dark';
      applyTheme(current === 'dark' ? 'light' : 'dark');
    });

    // KPI filter shortcuts
    document.querySelectorAll('[data-kpi-filter]').forEach((btn) => {
      btn.addEventListener('click', () => setStatusFilter(btn.dataset.kpiFilter));
    });

    // Filter pills
    document.querySelectorAll('#statusFilterPills .filter-pill').forEach((btn) => {
      btn.addEventListener('click', () => setStatusFilter(btn.dataset.filter));
    });

    // View tabs (Cards vs Incidents)
    document.querySelectorAll('.view-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeView = btn.dataset.view;
        document.querySelectorAll('.view-tab').forEach((b) => {
          const active = b.dataset.view === state.activeView;
          b.classList.toggle('active', active);
          b.setAttribute('aria-selected', String(active));
        });
        $('cardsSection').classList.toggle('hidden', state.activeView !== 'cards');
        $('incidentsSection').classList.toggle('hidden', state.activeView !== 'incidents');
      });
    });

    // Search & Sort & Density
    $('searchInput').addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderCards();
    });

    $('sortSelect').addEventListener('change', (e) => {
      state.sortBy = e.target.value;
      renderCards();
    });

    $('densityToggleBtn').addEventListener('click', () => {
      state.compactGrid = !state.compactGrid;
      renderCards();
    });

    $('resetFiltersBtn').addEventListener('click', () => {
      state.searchQuery = '';
      $('searchInput').value = '';
      setStatusFilter('all');
    });

    // Close modals
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
    });

    document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
      backdrop.addEventListener('click', (e) => {
        if (e.target === backdrop && backdrop.id !== 'warningModal') closeModal(backdrop.id);
      });
    });

    $('acceptWarningBtn')?.addEventListener('click', () => {
      closeModal('warningModal');
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        ['loginModal', 'addModal', 'editModal', 'settingsModal', 'detailModal'].forEach(closeModal);
      }
    });

    // Open Login Modal (legacy/optional)
    const showLogin = () => {
      if ($('loginError')) $('loginError').classList.add('hidden');
      if ($('loginPassword')) $('loginPassword').value = '';
      openModal('loginModal');
      setTimeout(() => $('loginPassword')?.focus(), 40);
    };
    $('openLoginBtn')?.addEventListener('click', showLogin);
    $('bannerLoginBtn')?.addEventListener('click', showLogin);

    // Submit Login
    $('loginForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      $('loginError')?.classList.add('hidden');
      if ($('loginSubmitBtn')) $('loginSubmitBtn').disabled = true;
      try {
        const res = await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            username: $('loginUsername').value.trim(),
            password: $('loginPassword').value
          })
        });
        state.auth = res;
        closeModal('loginModal');
        renderAll();
        showToast(`Signed in as Admin (${res.username})`, 'success');
      } catch (err) {
        if ($('loginError')) {
          $('loginError').textContent = err.message;
          $('loginError').classList.remove('hidden');
        }
      } finally {
        if ($('loginSubmitBtn')) $('loginSubmitBtn').disabled = false;
      }
    });

    // Logout
    $('logoutBtn')?.addEventListener('click', async () => {
      try {
        await api('/api/auth/logout', { method: 'POST' });
        state.auth = { authenticated: false, username: null };
        renderAll();
        showToast('Logged out of Admin mode', 'info');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    // Open Add Modal
    $('openAddModalBtn')?.addEventListener('click', () => {
      $('singleFormError').classList.add('hidden');
      $('bulkFormError').classList.add('hidden');
      $('bulkResultBox').classList.add('hidden');
      $('addSingleForm').reset();
      $('addBulkForm').reset();
      $('bulkUrlCounter').textContent = '0 links detected';
      openModal('addModal');
    });

    // Add modal tabs
    document.querySelectorAll('[data-add-tab]').forEach((tab) => {
      tab.addEventListener('click', () => {
        const mode = tab.dataset.addTab;
        document.querySelectorAll('[data-add-tab]').forEach((t) => t.classList.toggle('active', t.dataset.addTab === mode));
        $('addSingleForm')?.classList.toggle('hidden', mode !== 'single');
        $('addBulkForm')?.classList.toggle('hidden', mode !== 'bulk');
      });
    });

    // Bulk URL live counter
    $('bulkUrls')?.addEventListener('input', (e) => {
      const n = countBulkUrls(e.target.value);
      $('bulkUrlCounter').textContent = `${n} link${n === 1 ? '' : 's'} detected`;
    });

    // Submit Single Site
    $('addSingleForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      $('singleFormError').classList.add('hidden');
      $('singleSubmitBtn').disabled = true;
      try {
        const data = await api('/api/sites', {
          method: 'POST',
          body: JSON.stringify({
            url: $('singleUrl').value.trim(),
            name: $('singleName').value.trim(),
            category: $('singleCategory').value,
            notes: $('singleNotes').value.trim()
          })
        });
        upsertSite(data.site);
        closeModal('addModal');
        renderAll();
        showToast(`Added "${data.site.name}" — live check started`, 'success');
      } catch (err) {
        $('singleFormError').textContent = err.message;
        $('singleFormError').classList.remove('hidden');
      } finally {
        $('singleSubmitBtn').disabled = false;
      }
    });

    // Submit Bulk Sites
    $('addBulkForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      $('bulkFormError').classList.add('hidden');
      $('bulkResultBox').classList.add('hidden');
      $('bulkSubmitBtn').disabled = true;
      try {
        const data = await api('/api/sites/bulk', {
          method: 'POST',
          body: JSON.stringify({
            text: $('bulkUrls').value,
            category: $('bulkCategory').value,
            notes: $('bulkNotes').value.trim()
          })
        });
        for (const site of data.added || []) upsertSite(site);
        renderAll();

        const addedCount = (data.added || []).length;
        const skippedCount = (data.skipped || []).length;
        const errCount = (data.errors || []).length;

        const lines = [
          `<strong class="text-green">Added ${addedCount} new website(s) — live scans running now.</strong>`
        ];
        if (skippedCount > 0) {
          lines.push(`<div class="text-amber">Skipped ${skippedCount} duplicate(s) already monitored.</div>`);
        }
        if (errCount > 0) {
          lines.push(`<div class="text-red">Invalid URLs (${errCount}): ${data.errors.map((x) => escapeHtml(x.url)).join(', ')}</div>`);
        }

        $('bulkResultBox').innerHTML = lines.join('');
        $('bulkResultBox').classList.remove('hidden');

        if (addedCount > 0) {
          $('bulkUrls').value = '';
          $('bulkUrlCounter').textContent = '0 links detected';
          showToast(`Imported ${addedCount} new link(s) to monitor`, 'success');
        }
      } catch (err) {
        $('bulkFormError').textContent = err.message;
        $('bulkFormError').classList.remove('hidden');
      } finally {
        $('bulkSubmitBtn').disabled = false;
      }
    });

    // Scan All
    $('scanAllBtn')?.addEventListener('click', async () => {
      try {
        await api('/api/scan-all', { method: 'POST' });
        showToast('Started live scan across all websites', 'info');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    // Open Settings Modal
    $('openSettingsBtn')?.addEventListener('click', () => {
      $('settingsError').classList.add('hidden');
      $('settingInterval').value = state.settings.checkIntervalSec;
      $('settingTimeout').value = state.settings.requestTimeoutMs;
      if ($('settingRetention')) $('settingRetention').value = state.settings.retentionDays || 180;
      $('settingCurrentPass').value = '';
      $('settingNewPass').value = '';
      openModal('settingsModal');
    });

    // Save Settings
    $('settingsForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      $('settingsError').classList.add('hidden');
      $('settingsSubmitBtn').disabled = true;
      try {
        const payload = {
          checkIntervalSec: Number($('settingInterval').value),
          requestTimeoutMs: Number($('settingTimeout').value),
          retentionDays: $('settingRetention') ? Number($('settingRetention').value) : 180
        };
        const newPass = $('settingNewPass').value;
        if (newPass) {
          payload.currentPassword = $('settingCurrentPass').value;
          payload.newPassword = newPass;
        }
        const res = await api('/api/settings', {
          method: 'PATCH',
          body: JSON.stringify(payload)
        });
        state.settings = res.settings;
        state.scheduler = res.scheduler;
        closeModal('settingsModal');
        renderAll();
        showToast('Monitoring settings updated', 'success');
      } catch (err) {
        $('settingsError').textContent = err.message;
        $('settingsError').classList.remove('hidden');
      } finally {
        $('settingsSubmitBtn').disabled = false;
      }
    });

    // Resize uploaded icon/logo to max 128x128 data URL
    let pendingCustomLogo = undefined; // undefined = unchanged, null = clear, string = new data URL

    function resizeImageToDataUrl(file) {
      return new Promise((resolve, reject) => {
        if (file.type === 'image/svg+xml' || file.type === 'image/x-icon') {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result));
          reader.onerror = () => reject(new Error('Failed to read image'));
          reader.readAsDataURL(file);
          return;
        }
        const img = new Image();
        const objectUrl = URL.createObjectURL(file);
        img.onload = () => {
          URL.revokeObjectURL(objectUrl);
          const maxDim = 128;
          let w = img.width || maxDim;
          let h = img.height || maxDim;
          if (w > maxDim || h > maxDim) {
            const ratio = Math.min(maxDim / w, maxDim / h);
            w = Math.max(1, Math.round(w * ratio));
            h = Math.max(1, Math.round(h * ratio));
          }
          const canvas = document.createElement('canvas');
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext('2d');
          ctx.drawImage(img, 0, 0, w, h);
          resolve(canvas.toDataURL('image/png'));
        };
        img.onerror = () => {
          URL.revokeObjectURL(objectUrl);
          reject(new Error('Unsupported image format'));
        };
        img.src = objectUrl;
      });
    }

    $('editLogoFile')?.addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const dataUrl = await resizeImageToDataUrl(file);
        pendingCustomLogo = dataUrl;
        if ($('editLogoPreview')) {
          $('editLogoPreview').src = dataUrl;
          $('editLogoPreview').classList.remove('hidden');
        }
        $('editLogoClearBtn')?.classList.remove('hidden');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    $('editLogoClearBtn')?.addEventListener('click', () => {
      pendingCustomLogo = null;
      if ($('editLogoFile')) $('editLogoFile').value = '';
      if ($('editLogoPreview')) {
        $('editLogoPreview').src = '';
        $('editLogoPreview').classList.add('hidden');
      }
      $('editLogoClearBtn')?.classList.add('hidden');
    });

    // Submit Edit Site
    $('editSiteForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      $('editFormError').classList.add('hidden');
      $('editSubmitBtn').disabled = true;
      const id = Number($('editSiteId').value);
      try {
        const payload = {
          url: $('editUrl').value.trim(),
          name: $('editName').value.trim(),
          category: $('editCategory').value,
          notes: $('editNotes').value.trim(),
          paused: $('editPaused').checked,
          scammed: $('editScammed') ? $('editScammed').checked : false
        };
        if (pendingCustomLogo !== undefined) {
          payload.customLogo = pendingCustomLogo;
        }
        const res = await api(`/api/sites/${id}`, {
          method: 'PATCH',
          body: JSON.stringify(payload)
        });
        pendingCustomLogo = undefined;
        upsertSite(res.site);
        closeModal('editModal');
        renderAll();
        showToast(`Updated "${res.site.name}"`, 'success');
      } catch (err) {
        $('editFormError').textContent = err.message;
        $('editFormError').classList.remove('hidden');
      } finally {
        $('editSubmitBtn').disabled = false;
      }
    });

    // Card action delegation
    $('cardsGrid').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;
      const id = Number(btn.dataset.id);

      if (action === 'copy') {
        const url = btn.dataset.url || '';
        try {
          await navigator.clipboard.writeText(url);
          showToast('URL copied to clipboard', 'success');
        } catch {
          showToast('Unable to copy URL', 'error');
        }
        return;
      }

      if (action === 'report') {
        const reason = btn.dataset.reason;
        btn.disabled = true;
        try {
          const res = await api(`/api/sites/${id}/report`, {
            method: 'POST',
            body: JSON.stringify({ reason, deviceId: getDeviceId() })
          });
          const site = state.sites.find((s) => s.id === id);
          if (site && res.reports) site.reports = res.reports;
          renderCards();
        } catch (err) {
          showToast(err.message, 'warning');
          btn.disabled = false;
        }
        return;
      }

      if (action === 'vote') {
        const vote = btn.dataset.vote;
        btn.disabled = true;
        try {
          const res = await api(`/api/sites/${id}/vote`, {
            method: 'POST',
            body: JSON.stringify({ vote, deviceId: getDeviceId() })
          });
          const site = state.sites.find((s) => s.id === id);
          if (site && res.votes) site.votes = res.votes;
          renderCards();
          showToast('Vote recorded', 'success');
        } catch (err) {
          showToast(err.message, 'warning');
          loadDashboard();
        }
        return;
      }

      if (action === 'analyze') {
        openSiteDetail(id, true);
        return;
      }

      if (action === 'inspect') {
        openSiteDetail(id, false);
        return;
      }

      if (action === 'recheck') {
        state.checkingIds.add(id);
        renderCards();
        try {
          const res = await api(`/api/sites/${id}/check`, { method: 'POST' });
          state.checkingIds.delete(id);
          upsertSite(res.site);
          renderAll();
          showToast(`Rechecked "${res.site.name}"`, 'info');
        } catch (err) {
          state.checkingIds.delete(id);
          renderCards();
          showToast(err.message, 'error');
        }
        return;
      }

      if (action === 'edit') {
        const site = state.sites.find((s) => s.id === id);
        if (!site) return;
        $('editFormError').classList.add('hidden');
        $('editSiteId').value = String(site.id);
        $('editUrl').value = site.url;
        $('editName').value = site.name;
        const catSelect = $('editCategory');
        if (![...catSelect.options].some((o) => o.value === site.category)) {
          const opt = document.createElement('option');
          opt.value = site.category;
          opt.textContent = site.category;
          catSelect.appendChild(opt);
        }
        catSelect.value = site.category;
        $('editNotes').value = site.notes || '';
        $('editPaused').checked = Boolean(site.paused);
        if ($('editScammed')) $('editScammed').checked = Boolean(site.scammed);
        pendingCustomLogo = undefined;
        if ($('editLogoFile')) $('editLogoFile').value = '';
        if ($('editLogoPreview')) {
          if (site.hasCustomLogo) {
            $('editLogoPreview').src = `/api/sites/${site.id}/logo?v=${encodeURIComponent(site.updatedAt || '')}`;
            $('editLogoPreview').classList.remove('hidden');
            $('editLogoClearBtn')?.classList.remove('hidden');
          } else {
            $('editLogoPreview').src = '';
            $('editLogoPreview').classList.add('hidden');
            $('editLogoClearBtn')?.classList.add('hidden');
          }
        }
        openModal('editModal');
        return;
      }

      if (action === 'delete') {
        const site = state.sites.find((s) => s.id === id);
        if (!site) return;
        if (!window.confirm(`Remove "${site.name}" (${site.url}) from monitoring?`)) return;
        try {
          await api(`/api/sites/${id}`, { method: 'DELETE' });
          state.sites = state.sites.filter((s) => s.id !== id);
          renderAll();
          showToast(`Removed "${site.name}"`, 'info');
        } catch (err) {
          showToast(err.message, 'error');
        }
      }
    });
  }

  // Gentle periodic timer (every 15s) to keep "Xm ago" labels fresh without constant DOM churn
  setInterval(() => {
    if (state.activeView === 'cards' && state.sites.length > 0) {
      document.querySelectorAll('.site-card').forEach((card) => {
        const id = Number(card.dataset.siteId);
        const site = state.sites.find((s) => s.id === id);
        if (!site) return;
        const metaSpan = card.querySelector('.card-meta > span:first-child');
        if (metaSpan) {
          metaSpan.textContent = `Checked ${formatRelativeTime(site.lastCheckedAt)}`;
        }
      });
    }
  }, 15000);

  // Boot
  initTheme();
  bindEvents();
  loadDashboard();
  connectSSE();
})();
