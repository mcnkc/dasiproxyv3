'use strict';

// Public status page. Off by default; served by the proxy on its own host
// name (statusPage.host), after the IP, blacklist, origin and rate-limit
// checks, like any route:
//   GET /             HTML (Turkish, no scripts, refreshes every 60 s)
//   GET /status.json  { status, attack, routes: [{ name, state, uptime24h, uptime7d }], updatedAt }
// Only the routes listed in statusPage.routes are shown, under their label
// when one is given, so private host names stay private.
//
// Uptime is sampled once a minute into 5-minute buckets kept for 7 days in
// memory (it starts over after a restart).

const { t, getLocale, intlTag } = require('../i18n');

const BUCKET_MS = 5 * 60 * 1000;
const BUCKETS = (7 * 24 * 60 * 60 * 1000) / BUCKET_MS; // 2016
const DAY_BUCKETS = (24 * 60 * 60 * 1000) / BUCKET_MS; // 288
const CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const esc = (v) => String(v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function createStatusPage({ getConfig, stateOf, attackActive = () => false, normalizeHost, now = () => Date.now() }) {
    const series = new Map(); // domain -> { up: Uint16Array, total: Uint16Array, slot }

    function settings() {
        const s = getConfig().statusPage || {};
        return { enabled: Boolean(s.enabled), host: s.host || '', title: s.title || '', routes: Array.isArray(s.routes) ? s.routes : [], showUptime: s.showUptime !== false };
    }
    const entries = (s) => s.routes.map((r) => (typeof r === 'string' ? { domain: r, label: r } : { domain: r.domain, label: r.label || r.domain }));

    function matches(host) {
        const s = settings();
        return s.enabled && Boolean(s.host) && normalizeHost(host) === s.host;
    }

    // Once a minute: one sample per listed route.
    function tick() {
        const s = settings();
        if (!s.enabled) return;
        const slot = Math.floor(now() / BUCKET_MS);
        for (const { domain } of entries(s)) {
            let x = series.get(domain);
            if (!x) {
                x = { up: new Uint16Array(BUCKETS), total: new Uint16Array(BUCKETS), slot };
                series.set(domain, x);
            }
            // Clear buckets skipped since the last sample.
            for (let k = x.slot + 1; k <= slot && k - x.slot <= BUCKETS; k++) {
                x.up[k % BUCKETS] = 0;
                x.total[k % BUCKETS] = 0;
            }
            x.slot = slot;
            const st = stateOf(domain);
            if (st === 'maintenance' || st === 'unknown') continue;
            x.total[slot % BUCKETS]++;
            if (st === 'up') x.up[slot % BUCKETS]++;
        }
        for (const d of series.keys()) if (!entries(s).some((e) => e.domain === d)) series.delete(d);
    }

    function uptime(domain, buckets) {
        const x = series.get(domain);
        if (!x) return null;
        let up = 0;
        let total = 0;
        const slot = Math.floor(now() / BUCKET_MS);
        for (let k = 0; k < buckets; k++) {
            const i = slot - k;
            if (i > x.slot || x.slot - i >= BUCKETS) continue;
            up += x.up[((i % BUCKETS) + BUCKETS) % BUCKETS];
            total += x.total[((i % BUCKETS) + BUCKETS) % BUCKETS];
        }
        return total ? Math.round((up / total) * 10000) / 100 : null;
    }

    function snapshot() {
        const s = settings();
        const routes = entries(s).map(({ domain, label }) => ({ name: label, state: stateOf(domain), ...(s.showUptime ? { uptime24h: uptime(domain, DAY_BUCKETS), uptime7d: uptime(domain, BUCKETS) } : {}) }));
        const down = routes.filter((r) => r.state === 'down').length;
        const status = down === 0 ? 'ok' : down === routes.length ? 'down' : 'degraded';
        return { status, attack: attackActive(), routes, updatedAt: new Date(now()).toISOString() };
    }

    function html(snap, s) {
        const title = s.title || t('status.title');
        const head = snap.status === 'ok' ? t('status.allUp') : snap.status === 'down' ? t('status.allDown') : t('status.someDown');
        const percent = new Intl.NumberFormat(intlTag(), { style: 'percent', minimumFractionDigits: 2, maximumFractionDigits: 2 });
        const pct = (v) => (v === null || v === undefined ? t('status.noData') : percent.format(v / 100));
        const rows = snap.routes
            .map((r) => `<li class="row"><span class="name">${esc(r.name)}</span><span class="state ${esc(r.state)}">${esc(t(`status.states.${r.state}`))}</span>${s.showUptime ? `<span class="up">${esc(t('status.uptime24h'))}: ${esc(pct(r.uptime24h))} · ${esc(t('status.uptime7d'))}: ${esc(pct(r.uptime7d))}</span>` : ''}</li>`)
            .join('');
        return `<!doctype html><html lang="${getLocale()}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="refresh" content="60"><title>${esc(title)}</title><style>
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#16181d;--muted:#5f6670;--card:#fff;--ok:#2f9e6a;--warn:#c98a1a;--bad:#d1453b;--line:#e3e6ea}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e8eaee;--muted:#9aa1ab;--card:#171a20;--line:#262a32}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:720px;margin:0 auto;padding:32px 16px}
h1{font-size:1.5rem;margin:0 0 8px;overflow-wrap:anywhere}.banner{padding:16px;border-radius:10px;background:var(--card);border:1px solid var(--line);margin:16px 0;font-weight:600}
.banner.ok{border-left:6px solid var(--ok)}.banner.degraded{border-left:6px solid var(--warn)}.banner.down{border-left:6px solid var(--bad)}
ul{list-style:none;padding:0;margin:0;background:var(--card);border:1px solid var(--line);border-radius:10px}
.row{display:flex;flex-wrap:wrap;gap:4px 16px;align-items:baseline;padding:12px 16px;border-bottom:1px solid var(--line)}.row:last-child{border-bottom:0}
.name{flex:1 1 200px;font-weight:600;overflow-wrap:anywhere}.state.up{color:var(--ok)}.state.down{color:var(--bad)}.state.maintenance,.state.unknown{color:var(--muted)}
.up{flex-basis:100%;color:var(--muted);font-size:.875rem}.note{color:var(--muted);font-size:.875rem;margin-top:16px}
</style></head><body><main><h1>${esc(title)}</h1><div class="banner ${esc(snap.status)}">${esc(head)}</div>${snap.attack ? `<div class="banner degraded">${esc(t('status.attack'))}</div>` : ''}<ul>${rows || `<li class="row">${esc(t('status.noRoutes'))}</li>`}</ul><p class="note">${esc(t('status.updated', { time: snap.updatedAt }))}</p></main></body></html>`;
    }

    // Answers GET/HEAD for the status host; other methods get 405.
    function handle(req, res) {
        const s = settings();
        const p = String(req.url || '/').split('?')[0];
        const base = { 'Cache-Control': 'public, max-age=30', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
        if (req.method !== 'GET' && req.method !== 'HEAD') {
            res.writeHead(405, { ...base, Allow: 'GET, HEAD', 'Content-Length': '0' });
            return res.end();
        }
        const snap = snapshot();
        if (p === '/status.json') {
            const body = JSON.stringify(snap);
            res.writeHead(200, { ...base, 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
            return res.end(req.method === 'HEAD' ? undefined : body);
        }
        if (p !== '/') {
            res.writeHead(404, { ...base, 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': '0' });
            return res.end();
        }
        const body = html(snap, s);
        res.writeHead(200, { ...base, 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': CSP, 'X-Frame-Options': 'DENY', 'Content-Length': Buffer.byteLength(body) });
        return res.end(req.method === 'HEAD' ? undefined : body);
    }

    return { matches, handle, tick, snapshot };
}

module.exports = { createStatusPage, CSP };
