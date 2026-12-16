# PonziWatch — Live Website Status & Issue Monitor

A zero-dependency Node.js web application for monitoring suspected Ponzi scheme websites in real time with a modern **card-style dashboard**, automatic issue detection, persistent SQLite history, and an authenticated **Admin Panel** for managing single or bulk links.

## Features

- **Card-Style Live Dashboard**: Displays each monitored website as an interactive card with real-time status (`Active`, `Active · Issue`, `Not Active`, `Paused`), HTTP status code, latency, SSL/TLS validity, uptime percentage, 20-check heartbeat strip, and active issue alerts.
- **Automated Issue Detection**:
  - DNS failures (`ENOTFOUND`, `EAI_AGAIN`, expired/seized domains)
  - Connection refused / reset / timeouts
  - Unencrypted HTTP (no SSL/TLS) and expired/invalid SSL certificates
  - HTTP 4xx/5xx & Cloudflare 52x origin errors
  - Hosting account suspension & domain parked/for-sale detection
  - WAF / Cloudflare anti-bot challenge detection
  - Cross-domain redirects & slow response warnings
  - SSRF protection blocking private/loopback IP addresses
- **Admin Management**:
  - Add a **single link** (with custom display name, category, and admin notes)
  - **Bulk import** dozens of links at once (paste raw lines or mixed text; automatic deduplication & instant live scan)
  - Edit, pause/resume, delete, or trigger instant live rechecks
  - Configure auto-scan interval & timeout, and change admin password
- **Real-Time Updates (SSE)**: Dashboard cards, KPI summary, and the Live Incident Feed update automatically without page refresh.
- **Diagnostics & Exports**: Click **Details** on any card for full SSL/DNS/redirect telemetry, SVG latency sparkline, and check history. Export full reports as **CSV** or **JSON**.

## Quick Start

Requires Node.js v22.5+ (uses built-in `node:sqlite`, zero `npm install` needed).

```powershell
node server.js
```

Then open **http://127.0.0.1:3000** in your browser.

## Default Admin Credentials

- **Username**: `admin`
- **Password**: `admin123`

You can change the password inside **Admin Settings** or configure environment variables before first startup:

```powershell
$env:PORT = "3000"
$env:ADMIN_USER = "admin"
$env:ADMIN_PASSWORD = "your-strong-password"
node server.js
```

## Deploy to Cloudflare (GitHub Integration)

This repository is pre-configured for **Cloudflare Workers + D1 + Cron Triggers** via [wrangler.jsonc](wrangler.jsonc) and [src/worker.js](src/worker.js).

1. In the **Cloudflare Dashboard**, go to **Storage & Databases → D1 SQL Database** and create a database named `ponziwatch-db`.
2. Go to **Workers & Pages → Create → Import a repository** and select `ryuchi311/PonziWatch`.
   - **Build command**: *(leave blank)*
   - **Deploy command**: `npx wrangler deploy`
3. In your Worker's **Settings → Bindings**, bind your `ponziwatch-db` D1 database to the variable name `DB`.
4. *(Recommended)* In **Settings → Variables and Secrets**, add `ADMIN_PASSWORD` as a Secret so your `/admin` console uses a strong password.

Tables and initial watchlist entries are created automatically on first load, and Cloudflare Cron Triggers (`*/5 * * * *`) scan all monitored links every 5 minutes.

## Preloaded Watchlist

On first boot, the SQLite database (`data/monitor.db`) is automatically seeded with:

1. `https://www.paqnora.wang`
2. `https://betabot.one`
3. `https://phdydo.com`
4. `http://nvidia.519.rest`
5. `https://grid-earn.com`
