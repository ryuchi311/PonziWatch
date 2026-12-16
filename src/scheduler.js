'use strict';

const { checkWebsite, lookupDomainRegistration } = require('./monitor');

class MonitorScheduler {
  constructor(db, onEvent) {
    this.db = db;
    this.onEvent = onEvent;
    this.timer = null;
    this.isScanningAll = false;
    this.activeSiteChecks = new Set();
    this.nextScanAt = null;
    this.concurrency = 2;
  }

  start() {
    this._scheduleNext();
    // Run an immediate initial scan shortly after boot
    setTimeout(() => {
      this.scanAll('startup').catch((err) => {
        console.error('[Scheduler] Startup scan error:', err);
      });
    }, 400);
  }

  stop() {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  reschedule() {
    this.stop();
    this._scheduleNext();
    this._emit('scheduler', this.getState());
  }

  getState() {
    const settings = this.db.getPublicSettings();
    return {
      isScanningAll: this.isScanningAll,
      checkingSiteIds: Array.from(this.activeSiteChecks),
      intervalSec: settings.checkIntervalSec,
      nextScanAt: this.nextScanAt
    };
  }

  _scheduleNext() {
    const settings = this.db.getPublicSettings();
    const intervalMs = Math.max(15, settings.checkIntervalSec || 60) * 1000;
    this.nextScanAt = new Date(Date.now() + intervalMs).toISOString();
    this._emit('scheduler', this.getState());
    this.timer = setTimeout(async () => {
      try {
        await this.scanAll('scheduled');
      } catch (err) {
        console.error('[Scheduler] Scheduled scan error:', err);
      } finally {
        this._scheduleNext();
      }
    }, intervalMs);
  }

  _emit(type, payload) {
    if (typeof this.onEvent === 'function') {
      try {
        this.onEvent(type, payload);
      } catch (err) {
        console.error('[Scheduler] Event listener error:', err);
      }
    }
  }

  async checkSiteById(siteId, reason = 'manual') {
    const id = Number(siteId);
    const site = this.db.getSiteById(id);
    if (!site) return null;
    if (this.activeSiteChecks.has(id)) {
      return site;
    }

    this.activeSiteChecks.add(id);
    this._emit('site_checking', { siteId: id, reason });

    try {
      const settings = this.db.getPublicSettings();
      const [result, regDate] = await Promise.all([
        checkWebsite(site.url, {
          timeoutMs: settings.requestTimeoutMs || 10000
        }),
        site.domainRegisteredAt ? Promise.resolve(null) : lookupDomainRegistration(site.hostname)
      ]);
      if (regDate) {
        result.domainRegisteredAt = regDate;
      }
      const updated = this.db.recordCheckResult(id, result);
      this._emit('site_updated', {
        site: updated,
        summary: this.db.getSummaryStats(),
        incidents: this.db.getRecentIncidents(30)
      });
      return updated;
    } catch (err) {
      console.error(`[Scheduler] Failed check for site #${id}:`, err);
      return this.db.getSiteById(id);
    } finally {
      this.activeSiteChecks.delete(id);
    }
  }

  async scanAll(reason = 'manual') {
    if (this.isScanningAll) return;
    this.isScanningAll = true;
    this._emit('scan_started', { reason, ...this.getState() });

    try {
      const sites = this.db.getAllSites().filter((s) => !s.paused);
      const queue = [...sites];

      const worker = async () => {
        while (queue.length > 0) {
          const site = queue.shift();
          if (!site) break;
          await this.checkSiteById(site.id, reason);
          if (queue.length > 0) {
            await new Promise((r) => setTimeout(r, 500));
          }
        }
      };

      const workers = Array.from(
        { length: Math.min(this.concurrency, Math.max(1, queue.length)) },
        () => worker()
      );
      await Promise.all(workers);
    } finally {
      this.isScanningAll = false;
      this.db.pruneExpiredSessions();
      this.db.pruneOldData();
      this._emit('scan_completed', {
        reason,
        summary: this.db.getSummaryStats(),
        incidents: this.db.getRecentIncidents(30),
        scheduler: this.getState()
      });
    }
  }
}

module.exports = {
  MonitorScheduler
};
