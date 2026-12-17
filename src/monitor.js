'use strict';

const dns = require('node:dns').promises;
const http = require('node:http');
const https = require('node:https');
const tls = require('node:tls');
const net = require('node:net');

const MAX_REDIRECTS = 5;
const MAX_BODY_BYTES = 96 * 1024; // 96 KB cap for safe header/title inspection
const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

// Combine Node's bundled CAs with OS system CAs (Node 22.15+/24+) so Windows/enterprise/AV root CAs verify accurately
const COMBINED_CA_CERTS = (() => {
  try {
    if (typeof tls.getCACertificates === 'function') {
      const defaults = tls.getCACertificates('default') || [];
      const system = tls.getCACertificates('system') || [];
      if (system.length > 0) {
        return [...defaults, ...system];
      }
    }
  } catch {
    // fallback to Node default CAs
  }
  return undefined;
})();

const CERT_ERROR_CODES = new Set([
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_UNTRUSTED',
  'CERT_REJECTED',
  'HOSTNAME_MISMATCH'
]);

function isPrivateOrReservedIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrReservedIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIPv4(mapped)) return isPrivateOrReservedIPv4(mapped);
  }
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA fc00::/7
  if (/^fe[89ab]/.test(lower)) return true; // link-local fe80::/10
  if (lower.startsWith('ff')) return true; // multicast
  return false;
}

function isBlockedIp(ip) {
  const ipType = net.isIP(ip);
  if (ipType === 4) return isPrivateOrReservedIPv4(ip);
  if (ipType === 6) return isPrivateOrReservedIPv6(ip);
  return true;
}

function extractRootDomain(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^www\./, '');
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  // Handle common 2-level TLDs like .co.uk, .com.br, .com.cn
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
    const linkMatches = clean.match(/<link\b[^>]*>/gi) || [];
    const candidates = [];
    for (const tag of linkMatches) {
      const relMatch = tag.match(/\brel\s*=\s*["']([^"']+)["']/i);
      const hrefMatch = tag.match(/\bhref\s*=\s*["']([^"']+)["']/i);
      if (!relMatch || !hrefMatch) continue;
      const rel = relMatch[1].toLowerCase();
      const href = hrefMatch[1].trim();
      if (!href || href.startsWith('data:')) continue;
      if (rel.includes('apple-touch-icon')) candidates.push({ priority: 1, href });
      else if (rel.includes('icon')) candidates.push({ priority: 2, href });
    }
    candidates.sort((a, b) => a.priority - b.priority);
    for (const c of candidates) {
      try {
        const resolved = new URL(c.href, baseUrl);
        if (resolved.protocol === 'http:' || resolved.protocol === 'https:') return resolved.href;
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

async function resolvePublicAddress(hostname) {
  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      const err = new Error('Target IP is private or loopback (blocked for safety)');
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
    return { address: hostname, family: net.isIP(hostname) };
  }

  const records = await dns.lookup(hostname, { all: true, verbatim: false });
  if (!records || records.length === 0) {
    const err = new Error(`DNS lookup returned no addresses for ${hostname}`);
    err.code = 'ENOTFOUND';
    throw err;
  }

  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      const err = new Error(`Resolved IP ${rec.address} is private/reserved (blocked)`);
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  }

  const ipv4 = records.find((r) => r.family === 4);
  return ipv4 || records[0];
}

function inspectTlsCertificate(address, hostname, port, timeoutMs = 6000) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (info) => {
      if (settled) return;
      settled = true;
      resolve(info);
    };

    const socket = tls.connect(
      {
        host: address,
        port: Number(port) || 443,
        servername: net.isIP(hostname) ? undefined : hostname,
        ca: COMBINED_CA_CERTS,
        rejectUnauthorized: false,
        timeout: timeoutMs
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const authorized = socket.authorized;
          const authError = socket.authorizationError || null;
          socket.end();

          if (!cert || !Object.keys(cert).length) {
            return finish({
              checked: true,
              valid: false,
              authError: authError || 'NO_CERTIFICATE',
              issuer: null,
              expiresAt: null,
              daysRemaining: null
            });
          }

          let expiresAt = null;
          let daysRemaining = null;
          if (cert.valid_to) {
            const expDate = new Date(cert.valid_to);
            if (!Number.isNaN(expDate.getTime())) {
              expiresAt = expDate.toISOString();
              daysRemaining = Math.floor((expDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
            }
          }

          const issuer = cert.issuer
            ? (cert.issuer.O || cert.issuer.CN || Object.values(cert.issuer).join(', '))
            : null;

          finish({
            checked: true,
            valid: Boolean(authorized),
            authError: authorized ? null : String(authError || 'CERT_INVALID'),
            issuer: issuer ? String(issuer).slice(0, 120) : null,
            expiresAt,
            daysRemaining
          });
        } catch (err) {
          socket.destroy();
          finish({ checked: false, valid: null, authError: err.code || err.message });
        }
      }
    );

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish({ checked: false, valid: null, authError: 'TLS_TIMEOUT' });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({ checked: false, valid: false, authError: err.code || err.message });
    });
  });
}

function singleHttpRequest(targetUrl, resolved, { timeoutMs, rejectUnauthorized }) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const isHttps = parsed.protocol === 'https:';
    const lib = isHttps ? https : http;
    const port = parsed.port ? Number(parsed.port) : (isHttps ? 443 : 80);

    const options = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port,
      path: `${parsed.pathname || '/'}${parsed.search || ''}`,
      method: 'GET',
      timeout: timeoutMs,
      headers: {
        Host: parsed.host,
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Accept-Encoding': 'identity',
        Connection: 'close'
      },
      lookup: (_host, _opts, cb) => {
        if (typeof _opts === 'function') {
          return _opts(null, resolved.address, resolved.family);
        }
        if (_opts && _opts.all) {
          return cb(null, [{ address: resolved.address, family: resolved.family }]);
        }
        return cb(null, resolved.address, resolved.family);
      }
    };

    if (isHttps) {
      options.servername = net.isIP(parsed.hostname) ? undefined : parsed.hostname;
      options.rejectUnauthorized = rejectUnauthorized;
      if (COMBINED_CA_CERTS) {
        options.ca = COMBINED_CA_CERTS;
      }
    }

    let finished = false;
    const done = (err, val) => {
      if (finished) return;
      finished = true;
      if (err) reject(err);
      else resolve(val);
    };

    const req = lib.request(options, (res) => {
      const chunks = [];
      let totalBytes = 0;

      res.on('data', (chunk) => {
        if (totalBytes < MAX_BODY_BYTES) {
          const remaining = MAX_BODY_BYTES - totalBytes;
          chunks.push(chunk.length > remaining ? chunk.subarray(0, remaining) : chunk);
          totalBytes += Math.min(chunk.length, remaining);
        }
        if (totalBytes >= MAX_BODY_BYTES) {
          res.destroy();
        }
      });

      const finalizeResponse = () => {
        const body = Buffer.concat(chunks).toString('utf8');
        done(null, {
          statusCode: res.statusCode || 0,
          statusMessage: res.statusMessage || '',
          headers: res.headers || {},
          body
        });
      };

      res.on('end', finalizeResponse);
      res.on('close', finalizeResponse);
      res.on('error', (err) => {
        if (totalBytes > 0) finalizeResponse();
        else done(err);
      });
    });

    req.setTimeout(timeoutMs, () => {
      const err = new Error(`Request timed out after ${timeoutMs}ms`);
      err.code = 'ETIMEDOUT';
      req.destroy(err);
    });

    req.on('error', (err) => done(err));
    req.end();
  });
}

function detectContentIssues(statusCode, headers, body, pageTitle) {
  const issues = [];
  const lowerTitle = String(pageTitle || '').toLowerCase();
  const lowerBody = String(body || '').slice(0, 24000).toLowerCase();
  const server = String(headers.server || '').toLowerCase();

  // Check Cloudflare origin / gateway errors
  if (statusCode >= 520 && statusCode <= 530) {
    const cfMap = {
      520: 'Web Server Returned Unknown Error',
      521: 'Web Server Is Down',
      522: 'Connection Timed Out to Origin',
      523: 'Origin Is Unreachable',
      524: 'Origin Timeout Occurred',
      525: 'SSL Handshake Failed',
      526: 'Invalid SSL Certificate on Origin'
    };
    issues.push({
      code: 'CLOUDFLARE_ORIGIN_ERROR',
      severity: 'critical',
      title: `Cloudflare Error ${statusCode}`,
      message: cfMap[statusCode] || `Cloudflare gateway reported HTTP ${statusCode}`
    });
    return { issues, forceInactive: true, errorSummary: `Cloudflare ${statusCode} (${cfMap[statusCode] || 'Origin Down'})` };
  }

  // Hosting account suspended detection
  const suspendedPatterns = [
    /account\s+suspended/i,
    /this\s+account\s+has\s+been\s+suspended/i,
    /website\s+has\s+been\s+suspended/i,
    /cgi-sys\/suspendedpage/i,
    /site\s+suspended\s+by\s+administrator/i
  ];
  if (suspendedPatterns.some((re) => re.test(lowerTitle) || re.test(lowerBody))) {
    issues.push({
      code: 'ACCOUNT_SUSPENDED',
      severity: 'critical',
      title: 'Hosting Account Suspended',
      message: 'Page displays a hosting suspension notice — site is no longer operational.'
    });
    return { issues, forceInactive: true, errorSummary: 'Hosting Account Suspended' };
  }

  // Domain parked or for sale detection
  const parkedPatterns = [
    /this\s+domain\s+(name\s+)?is\s+for\s+sale/i,
    /buy\s+this\s+domain/i,
    /domain\s+is\s+parked/i,
    /sedoparking/i,
    /parkingcrew/i,
    /afternic\.com/i,
    /dan\.com\/buy-domain/i,
    /hugedomains\.com/i,
    /godaddy\.com\/domainsearch/i,
    /domain\s+expired/i
  ];
  if (parkedPatterns.some((re) => re.test(lowerTitle) || re.test(lowerBody))) {
    issues.push({
      code: 'DOMAIN_PARKED',
      severity: 'critical',
      title: 'Domain Parked / Expired / For Sale',
      message: 'Domain resolves to a parking or domain-for-sale page instead of an active platform.'
    });
    return { issues, forceInactive: true, errorSummary: 'Domain Parked / For Sale' };
  }

  // WAF / Cloudflare JS Challenge detection
  const isCfChallenge =
    (statusCode === 403 || statusCode === 429 || statusCode === 503) &&
    (headers['cf-mitigated'] === 'challenge' ||
      lowerTitle.includes('just a moment') ||
      lowerTitle.includes('attention required') ||
      lowerBody.includes('cf-browser-verification') ||
      lowerBody.includes('checking your browser') ||
      server.includes('cloudflare'));

  if (isCfChallenge) {
    issues.push({
      code: 'WAF_CHALLENGE',
      severity: 'warning',
      title: `WAF / Bot Challenge (HTTP ${statusCode})`,
      message: 'Site server is live but protected behind a Cloudflare / WAF anti-bot challenge.'
    });
    return { issues, forceInactive: false, isChallengeAlive: true, errorSummary: `WAF Challenge (HTTP ${statusCode})` };
  }

  return { issues, forceInactive: false, isChallengeAlive: false, errorSummary: null };
}

function mapNetworkError(err) {
  const code = err.code || '';
  const msg = err.message || 'Unknown network error';

  if (code === 'SSRF_BLOCKED') {
    return {
      code: 'SSRF_BLOCKED',
      severity: 'critical',
      title: 'Blocked Private Address',
      message: msg,
      summary: 'Blocked Private/Local IP'
    };
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || code === 'ESERVFAIL' || code === 'ENODATA') {
    return {
      code: 'DNS_FAILED',
      severity: 'critical',
      title: 'DNS Resolution Failed',
      message: `Domain could not be resolved (${code}) — domain may be expired, seized, or deleted.`,
      summary: `DNS Failed (${code})`
    };
  }
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT' || code === 'UND_ERR_CONNECT_TIMEOUT') {
    return {
      code: 'TIMEOUT',
      severity: 'critical',
      title: 'Connection Timed Out',
      message: `Target server did not respond within timeout (${msg}).`,
      summary: 'Connection Timed Out'
    };
  }
  if (code === 'ECONNREFUSED') {
    return {
      code: 'CONN_REFUSED',
      severity: 'critical',
      title: 'Connection Refused',
      message: 'Target host actively refused the connection — web service appears shut down.',
      summary: 'Connection Refused'
    };
  }
  if (code === 'ECONNRESET' || code === 'EPIPE' || code === 'HPE_INVALID_EOF_STATE') {
    return {
      code: 'CONN_RESET',
      severity: 'critical',
      title: 'Connection Reset',
      message: `Remote server abruptly closed the connection (${code}).`,
      summary: `Connection Reset (${code})`
    };
  }
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') {
    return {
      code: 'HOST_UNREACHABLE',
      severity: 'critical',
      title: 'Host Unreachable',
      message: `Network route to server failed (${code}).`,
      summary: `Host Unreachable (${code})`
    };
  }
  if (CERT_ERROR_CODES.has(code) || /certificate|ssl|tls/i.test(msg)) {
    return {
      code: 'TLS_HANDSHAKE_FAILED',
      severity: 'critical',
      title: 'SSL/TLS Handshake Failed',
      message: `TLS negotiation failed (${code || msg}).`,
      summary: `TLS Error (${code || 'Handshake Failed'})`
    };
  }
  return {
    code: 'NETWORK_ERROR',
    severity: 'critical',
    title: 'Network Error',
    message: `${code ? `[${code}] ` : ''}${msg}`,
    summary: code || 'Network Error'
  };
}

async function checkWebsite(url, { timeoutMs = 10000 } = {}) {
  const checkedAt = new Date().toISOString();
  const startedAt = Date.now();
  const issues = [];

  let currentUrl = url;
  const initialParsed = new URL(url);
  const initialRoot = extractRootDomain(initialParsed.hostname);

  let resolvedIp = null;
  let sslInfo = null;
  let finalResponse = null;
  let sslFallbackUsed = false;

  // Step 1: Initial protocol check
  if (initialParsed.protocol === 'http:') {
    issues.push({
      code: 'NO_HTTPS',
      severity: 'warning',
      title: 'Unencrypted HTTP (No SSL)',
      message: 'Monitored URL uses plain HTTP without TLS encryption.'
    });
  }

  // Step 2: Follow redirects manually with SSRF checks
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const hopParsed = new URL(currentUrl);
    let resolved;
    try {
      resolved = await resolvePublicAddress(hopParsed.hostname);
      if (!resolvedIp) resolvedIp = resolved.address;
    } catch (err) {
      const mapped = mapNetworkError(err);
      issues.push({
        code: mapped.code,
        severity: mapped.severity,
        title: mapped.title,
        message: mapped.message
      });
      return {
        status: 'inactive',
        isActive: false,
        httpStatus: null,
        responseTimeMs: Date.now() - startedAt,
        resolvedIp,
        finalUrl: currentUrl,
        pageTitle: null,
        serverHeader: null,
        sslValid: hopParsed.protocol === 'https:' ? false : null,
        sslIssuer: null,
        sslExpiresAt: null,
        sslDaysRemaining: null,
        issues,
        errorSummary: mapped.summary,
        checkedAt
      };
    }

    // Inspect TLS on the first HTTPS hop
    if (hopParsed.protocol === 'https:' && !sslInfo) {
      sslInfo = await inspectTlsCertificate(
        resolved.address,
        hopParsed.hostname,
        hopParsed.port || 443,
        Math.min(6000, timeoutMs)
      );
    }

    let response;
    try {
      response = await singleHttpRequest(currentUrl, resolved, {
        timeoutMs,
        rejectUnauthorized: true
      });
    } catch (err) {
      // If HTTPS failed solely because of invalid/expired cert, probe with rejectUnauthorized: false
      // so we can accurately report whether the scam server is still live behind a broken cert!
      if (
        hopParsed.protocol === 'https:' &&
        (CERT_ERROR_CODES.has(err.code) || /certificate|self[- ]signed|altname/i.test(err.message || ''))
      ) {
        sslFallbackUsed = true;
        issues.push({
          code: 'SSL_INVALID',
          severity: 'warning',
          title: `Invalid SSL Certificate (${err.code || 'TLS'})`,
          message: `HTTPS certificate failed verification: ${err.message || err.code}`
        });
        try {
          response = await singleHttpRequest(currentUrl, resolved, {
            timeoutMs,
            rejectUnauthorized: false
          });
        } catch (fallbackErr) {
          const mapped = mapNetworkError(fallbackErr);
          issues.push({
            code: mapped.code,
            severity: mapped.severity,
            title: mapped.title,
            message: mapped.message
          });
          return {
            status: 'inactive',
            isActive: false,
            httpStatus: null,
            responseTimeMs: Date.now() - startedAt,
            resolvedIp,
            finalUrl: currentUrl,
            pageTitle: null,
            serverHeader: null,
            sslValid: false,
            sslIssuer: sslInfo?.issuer || null,
            sslExpiresAt: sslInfo?.expiresAt || null,
            sslDaysRemaining: sslInfo?.daysRemaining ?? null,
            issues,
            errorSummary: mapped.summary,
            checkedAt
          };
        }
      } else {
        const mapped = mapNetworkError(err);
        issues.push({
          code: mapped.code,
          severity: mapped.severity,
          title: mapped.title,
          message: mapped.message
        });
        return {
          status: 'inactive',
          isActive: false,
          httpStatus: null,
          responseTimeMs: Date.now() - startedAt,
          resolvedIp,
          finalUrl: currentUrl,
          pageTitle: null,
          serverHeader: null,
          sslValid: sslInfo ? sslInfo.valid : null,
          sslIssuer: sslInfo?.issuer || null,
          sslExpiresAt: sslInfo?.expiresAt || null,
          sslDaysRemaining: sslInfo?.daysRemaining ?? null,
          issues,
          errorSummary: mapped.summary,
          checkedAt
        };
      }
    }

    // Handle 3xx redirects
    const statusCode = response.statusCode;
    const location = response.headers.location;
    if (statusCode >= 300 && statusCode < 400 && location) {
      if (hop === MAX_REDIRECTS) {
        issues.push({
          code: 'REDIRECT_LOOP',
          severity: 'critical',
          title: 'Too Many Redirects',
          message: `Exceeded maximum of ${MAX_REDIRECTS} redirects.`
        });
        return {
          status: 'inactive',
          isActive: false,
          httpStatus: statusCode,
          responseTimeMs: Date.now() - startedAt,
          resolvedIp,
          finalUrl: currentUrl,
          pageTitle: null,
          serverHeader: response.headers.server || null,
          sslValid: sslInfo ? sslInfo.valid : null,
          sslIssuer: sslInfo?.issuer || null,
          sslExpiresAt: sslInfo?.expiresAt || null,
          sslDaysRemaining: sslInfo?.daysRemaining ?? null,
          issues,
          errorSummary: 'Too Many Redirects',
          checkedAt
        };
      }
      try {
        const nextUrlObj = new URL(location, currentUrl);
        if (nextUrlObj.protocol !== 'http:' && nextUrlObj.protocol !== 'https:') {
          finalResponse = response;
          break;
        }
        currentUrl = nextUrlObj.href;
        continue;
      } catch {
        finalResponse = response;
        break;
      }
    }

    finalResponse = response;
    break;
  }

  const responseTimeMs = Date.now() - startedAt;
  const statusCode = finalResponse.statusCode;
  const headers = finalResponse.headers || {};
  const serverHeader = headers.server ? String(headers.server).slice(0, 80) : null;
  const pageTitle = extractHtmlTitle(finalResponse.body);
  const logoUrl = extractLogoUrl(finalResponse.body, currentUrl);

  // Check SSL expiry warnings if not already flagged
  if (sslInfo && sslInfo.checked) {
    if (!sslInfo.valid && !sslFallbackUsed) {
      issues.push({
        code: 'SSL_INVALID',
        severity: 'warning',
        title: 'SSL Certificate Issue',
        message: `TLS verification reported: ${sslInfo.authError || 'Invalid certificate'}`
      });
    } else if (typeof sslInfo.daysRemaining === 'number' && sslInfo.daysRemaining < 0) {
      if (!issues.some((i) => i.code === 'SSL_INVALID')) {
        issues.push({
          code: 'SSL_EXPIRED',
          severity: 'warning',
          title: 'SSL Certificate Expired',
          message: `Certificate expired ${Math.abs(sslInfo.daysRemaining)} day(s) ago.`
        });
      }
    } else if (typeof sslInfo.daysRemaining === 'number' && sslInfo.daysRemaining <= 14) {
      issues.push({
        code: 'SSL_EXPIRING_SOON',
        severity: 'warning',
        title: 'SSL Expiring Soon',
        message: `SSL certificate expires in ${sslInfo.daysRemaining} day(s).`
      });
    }
  }

  // Check cross-domain redirect & HTTP->HTTPS upgrade message refinement
  const finalParsed = new URL(currentUrl);
  if (initialParsed.protocol === 'http:' && finalParsed.protocol === 'https:') {
    const httpIssue = issues.find((i) => i.code === 'NO_HTTPS');
    if (httpIssue) {
      httpIssue.title = 'HTTP Link (Redirects to HTTPS)';
      httpIssue.message = 'Monitored URL starts with unencrypted http://, though the server redirected to HTTPS.';
    }
  }
  const finalRoot = extractRootDomain(finalParsed.hostname);
  if (finalRoot !== initialRoot) {
    issues.push({
      code: 'CROSS_DOMAIN_REDIRECT',
      severity: 'warning',
      title: 'External Domain Redirect',
      message: `Redirected from ${initialParsed.hostname} to ${finalParsed.hostname}.`
    });
  }

  // Check response latency
  if (responseTimeMs > 3500) {
    issues.push({
      code: 'SLOW_RESPONSE',
      severity: 'warning',
      title: `Slow Response (${responseTimeMs}ms)`,
      message: 'Server took longer than 3.5 seconds to respond.'
    });
  }

  // Inspect content & HTTP status semantics
  const contentCheck = detectContentIssues(statusCode, headers, finalResponse.body, pageTitle);
  issues.push(...contentCheck.issues);

  let isActive = true;
  let errorSummary = contentCheck.errorSummary || null;

  if (contentCheck.forceInactive) {
    isActive = false;
  } else if (contentCheck.isChallengeAlive) {
    isActive = true;
  } else if (statusCode >= 500) {
    isActive = false;
    errorSummary = `HTTP ${statusCode} Server Error`;
    issues.push({
      code: 'HTTP_SERVER_ERROR',
      severity: 'critical',
      title: `HTTP ${statusCode} Server Error`,
      message: `Server returned status ${statusCode} ${finalResponse.statusMessage || ''}`.trim()
    });
  } else if (statusCode === 404 || statusCode === 410) {
    isActive = false;
    errorSummary = `HTTP ${statusCode} Page Not Found`;
    issues.push({
      code: 'HTTP_NOT_FOUND',
      severity: 'critical',
      title: `HTTP ${statusCode} Not Found`,
      message: 'Target endpoint no longer exists or was taken down.'
    });
  } else if (statusCode === 403 || statusCode === 429) {
    isActive = true;
    errorSummary = `HTTP ${statusCode} Access Restricted`;
    issues.push({
      code: 'HTTP_RESTRICTED',
      severity: 'warning',
      title: `HTTP ${statusCode} Restricted / Blocked`,
      message: 'Server responded but restricted automated access (possible geo-block or WAF).'
    });
  } else if (statusCode >= 400) {
    isActive = false;
    errorSummary = `HTTP ${statusCode} Client Error`;
    issues.push({
      code: 'HTTP_CLIENT_ERROR',
      severity: 'critical',
      title: `HTTP ${statusCode} Error`,
      message: `Server returned unexpected HTTP status ${statusCode}.`
    });
  }

  // Deduplicate issues by code
  const uniqueIssues = [];
  const seenCodes = new Set();
  for (const issue of issues) {
    if (!seenCodes.has(issue.code)) {
      seenCodes.add(issue.code);
      uniqueIssues.push(issue);
    }
  }

  let status;
  if (!isActive) {
    status = 'inactive';
  } else if (uniqueIssues.length > 0) {
    status = 'degraded';
  } else {
    status = 'active';
  }

  return {
    status,
    isActive,
    httpStatus: statusCode,
    responseTimeMs,
    resolvedIp,
    finalUrl: currentUrl,
    pageTitle,
    logoUrl,
    serverHeader,
    sslValid: sslInfo ? sslInfo.valid : null,
    sslIssuer: sslInfo?.issuer || null,
    sslExpiresAt: sslInfo?.expiresAt || null,
    sslDaysRemaining: sslInfo?.daysRemaining ?? null,
    issues: uniqueIssues,
    errorSummary,
    checkedAt
  };
}

function fetchRdapJson(url, hops = 0) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        ca: COMBINED_CA_CERTS,
        timeout: 7000,
        headers: {
          Accept: 'application/rdap+json, application/json',
          'User-Agent': 'PonziWatch/1.0'
        }
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && hops < 4) {
          res.resume();
          try {
            const next = new URL(res.headers.location, url).href;
            return resolve(fetchRdapJson(next, hops + 1));
          } catch (e) {
            return reject(e);
          }
        }
        let body = '';
        res.on('data', (chunk) => {
          if (body.length < 256 * 1024) body += chunk;
        });
        res.on('end', () => {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            try {
              resolve(JSON.parse(body));
            } catch (e) {
              reject(e);
            }
          } else {
            reject(new Error(`RDAP HTTP ${res.statusCode}`));
          }
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('RDAP timeout')));
    req.on('error', reject);
  });
}

async function lookupDomainRegistration(hostname) {
  if (!hostname || net.isIP(hostname)) return null;
  const rootDomain = extractRootDomain(hostname);
  try {
    const json = await fetchRdapJson(`https://rdap.org/domain/${encodeURIComponent(rootDomain)}`);
    const events = Array.isArray(json.events) ? json.events : [];
    const reg = events.find((e) => e && e.eventAction === 'registration' && e.eventDate);
    if (!reg) return null;
    const d = new Date(reg.eventDate);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  } catch {
    return null;
  }
}

module.exports = {
  checkWebsite,
  lookupDomainRegistration
};
