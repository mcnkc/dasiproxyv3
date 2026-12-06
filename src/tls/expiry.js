'use strict';

// Certificate expiry alerts. Every certificate in the store (imported,
// dropped into certs/ or issued by ACME) is checked against the thresholds
// in `https.expiryAlertDays` (default 14, 7 and 1 days left). When a
// certificate crosses a threshold a `certs.expiring` alert goes out; when it
// has expired, a `certs.expired` alert. Each level fires once per
// certificate: the most urgent level already sent is remembered per
// certificate name and fingerprint in <dataDir>/cert-alerts.json, so a
// restart does not repeat alerts and a replaced (renewed) certificate starts
// over. An empty threshold list turns the alerts off.
//
// Only the cluster leader (or the single process) runs the check; the
// caller decides that, like every other periodic notification.

const fs = require('fs');
const { writeFileAtomicSync } = require('../util/atomic-write');

const DEFAULT_DAYS = [14, 7, 1];
const DAY = 86400000;
const EXPIRED = -1; // level below every threshold

function readState(file, log) {
    try {
        const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
        const out = {};
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
        for (const [name, v] of Object.entries(raw)) {
            if (v && typeof v.fp === 'string' && Number.isInteger(v.level)) out[name] = { fp: v.fp, level: v.level };
        }
        return out;
    } catch (e) {
        if (e.code !== 'ENOENT') log.error('[TLS] cert-alerts.json could not be read:', e.message);
        return {};
    }
}

// Most urgent level a certificate is at: EXPIRED, the smallest threshold
// (in days) it is within, or null when it is outside every threshold.
function levelOf(validTo, days, t0) {
    const left = validTo - t0;
    if (left <= 0) return EXPIRED;
    let level = null;
    for (const d of days) if (left <= d * DAY && (level === null || d < level)) level = d;
    return level;
}

// listCerts(): entries like certStore.list() ({ name, names, validTo,
// fingerprint256 }). notify(event, domain, detail, cert): delivers the
// alert (the caller picks the notifier, e.g. the workspace that owns the
// certificate); a falsy or 'held' result (nothing delivered: no channel,
// cooldown, quiet hours) is retried on the next check, so a held alert is
// not reduced to a count in the digest.
function createExpiryAlerts({ file, listCerts, notify, getDays = () => DEFAULT_DAYS, now = () => Date.now(), log }) {
    const state = readState(file, log);

    function save() {
        try {
            writeFileAtomicSync(file, JSON.stringify(state), { mode: 0o600 });
        } catch (e) {
            log.error('[TLS] cert-alerts.json could not be written:', e.message);
        }
    }

    function check() {
        const raw = getDays();
        const days = Array.isArray(raw) ? raw.filter((d) => Number.isInteger(d) && d > 0) : DEFAULT_DAYS;
        const t0 = now();
        const sent = [];
        let changed = false;
        const seen = new Set();
        for (const c of listCerts()) {
            seen.add(c.name);
            if (!days.length) continue;
            const fp = String(c.fingerprint256 || '');
            let rec = state[c.name];
            if (rec && rec.fp !== fp) {
                // Replaced or renewed: alerts start over.
                delete state[c.name];
                rec = null;
                changed = true;
            }
            const level = levelOf(c.validTo, days, t0);
            if (level === null || (rec && rec.level <= level)) continue;
            const until = new Date(c.validTo).toISOString().slice(0, 10);
            const names = (c.names || []).slice(0, 10).join(', ');
            const ok =
                level === EXPIRED
                    ? notify('certs.expired', c.name, { names, validTo: until }, c)
                    : // Days begun, so the last day reads "1", not "0".
                      notify('certs.expiring', c.name, { names, daysLeft: Math.max(1, Math.ceil((c.validTo - t0) / DAY)), validTo: until }, c);
            if (!ok || ok === 'held') continue;
            state[c.name] = { fp, level };
            changed = true;
            sent.push({ name: c.name, level: level === EXPIRED ? 'expired' : level });
        }
        // Forget certificates that were removed.
        for (const name of Object.keys(state)) {
            if (!seen.has(name)) {
                delete state[name];
                changed = true;
            }
        }
        if (changed) save();
        return sent;
    }

    return { check, state: () => ({ ...state }) };
}

module.exports = { createExpiryAlerts, levelOf, DEFAULT_DAYS };
