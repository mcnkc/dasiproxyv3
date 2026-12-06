'use strict';

// Traffic metrics in constant memory (F3, P22):
//   - live: open connections, in-flight requests
//   - rolling 60 s window: requests/s, blocked/s, latency percentiles from a
//     fixed-bucket histogram per second
//   - history: per-minute buckets for 24 h and per-hour buckets for 30 days
//   - top blocked IPs: space-saving top-K (bounded map)
//   - event-loop delay (perf_hooks)
//   - requests per visitor country (./countries.js: fixed code list)
// Per-host counters exist only for configured vhosts, so attacker-chosen Host
// headers cannot grow memory.

const { monitorEventLoopDelay } = require('perf_hooks');
const { createCountryStats } = require('./countries');

// Latency bucket upper bounds in ms (last bucket is +Inf).
const BOUNDS = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, Infinity];
const WINDOW_S = 60;
const MINUTES = 24 * 60;
const HOURS = 30 * 24;
const TOP_K = 50;

const emptyHist = () => new Array(BOUNDS.length).fill(0);
const emptyPoint = () => ({ requests: 0, blocked: 0, errors: 0 });

function bucketOf(ms) {
    for (let i = 0; i < BOUNDS.length; i++) if (ms <= BOUNDS[i]) return i;
    return BOUNDS.length - 1;
}

// Upper bound of the bucket holding the q-th quantile.
function quantile(hist, q) {
    const total = hist.reduce((a, b) => a + b, 0);
    if (total === 0) return null;
    let seen = 0;
    const rank = q * total;
    for (let i = 0; i < hist.length; i++) {
        seen += hist[i];
        if (seen >= rank) return BOUNDS[i] === Infinity ? BOUNDS[i - 1] : BOUNDS[i];
    }
    return null;
}

// Fixed ring of time slots; a slot is cleared when its time comes round again.
function ring(size, slotMs, make) {
    const slots = Array.from({ length: size }, () => ({ t: -1, v: make() }));
    return {
        at(now) {
            const t = Math.floor(now / slotMs);
            const s = slots[t % size];
            if (s.t !== t) {
                s.t = t;
                s.v = make();
            }
            return s.v;
        },
        // Values of the last n slots, oldest first; missing slots are empty.
        last(now, n = size) {
            const t = Math.floor(now / slotMs);
            const out = [];
            for (let i = n - 1; i >= 0; i--) {
                const s = slots[(t - i) % size];
                out.push({ t: (t - i) * slotMs, v: s && s.t === t - i ? s.v : make() });
            }
            return out;
        },
        restore(entries) {
            for (const e of entries || []) {
                const t = Math.floor(e.t / slotMs);
                slots[t % size] = { t, v: { ...make(), ...e.v } };
            }
        },
    };
}

function createMetrics({ now = () => Date.now(), isKnownHost = () => true } = {}) {
    const started = now();
    const totals = { requests: 0, blocked: 0, proxied: 0, errors: 0, upstreamErrors: 0 };
    const byReason = new Map();
    const byStatusClass = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
    const latencyTotal = emptyHist();
    let latencySum = 0;
    const hosts = new Map(); // host -> { requests, errors, hist }
    const top = new Map(); // ip -> count (space-saving)
    let connections = 0;
    let inFlight = 0;
    const countries = createCountryStats({ now });

    const seconds = ring(WINDOW_S + 1, 1000, () => ({ requests: 0, blocked: 0, errors: 0, hist: emptyHist() }));
    const minutes = ring(MINUTES, 60000, emptyPoint);
    const hours = ring(HOURS, 3600000, emptyPoint);

    const loop = monitorEventLoopDelay({ resolution: 20 });
    loop.enable();

    function bump(field) {
        const t = now();
        seconds.at(t)[field]++;
        minutes.at(t)[field]++;
        hours.at(t)[field]++;
    }

    function hostEntry(host) {
        if (!host || !isKnownHost(host)) return null;
        let e = hosts.get(host);
        if (!e) {
            e = { requests: 0, errors: 0, hist: emptyHist() };
            hosts.set(host, e);
        }
        return e;
    }

    function topHit(ip) {
        if (!ip) return;
        if (top.has(ip)) return top.set(ip, top.get(ip) + 1);
        if (top.size < TOP_K) return top.set(ip, 1);
        // Space-saving: replace the smallest entry, inheriting its count.
        let minIp = null;
        let min = Infinity;
        for (const [k, v] of top) {
            if (v < min) {
                min = v;
                minIp = k;
            }
        }
        top.delete(minIp);
        top.set(ip, min + 1);
    }

    return {
        connectionOpened: () => connections++,
        connectionClosed: () => connections--,
        requestStarted() {
            inFlight++;
            totals.requests++;
            bump('requests');
        },
        requestBlocked(reason, ip) {
            totals.blocked++;
            byReason.set(reason, (byReason.get(reason) || 0) + 1);
            bump('blocked');
            topHit(ip);
        },
        // Called once per request when the response is done.
        requestFinished(status, ms, host, proxied) {
            inFlight--;
            if (proxied) totals.proxied++;
            const cls = `${Math.floor(status / 100)}xx`;
            if (cls in byStatusClass) byStatusClass[cls]++;
            const isError = status >= 500;
            if (isError) {
                totals.errors++;
                bump('errors');
            }
            const b = bucketOf(ms);
            seconds.at(now()).hist[b]++;
            latencyTotal[b]++;
            latencySum += ms;
            const h = proxied && hostEntry(host);
            if (h) {
                h.requests++;
                if (isError) h.errors++;
                h.hist[b]++;
            }
        },
        upstreamError: () => totals.upstreamErrors++,
        // Once per finished request: its country code and whether it was blocked.
        countryHit: (code, blocked) => countries.hit(code, blocked),
        // Country counts from a follower worker ({ code: [requests, blocked] }).
        mergeCountries: (counts) => countries.merge(counts),
        // range: '1h' | '24h' | '7d' | '30d'; null for another value.
        countries: (range, limit) => countries.top(range, limit),

        // Rolling numbers for the dashboard.
        snapshot() {
            const t = now();
            const window = seconds.last(t - 1000, WINDOW_S).map((s) => s.v); // complete seconds only
            const hist = emptyHist();
            let req = 0;
            let blocked = 0;
            let errors = 0;
            for (const s of window) {
                req += s.requests;
                blocked += s.blocked;
                errors += s.errors;
                s.hist.forEach((n, i) => (hist[i] += n));
            }
            return {
                uptimeSeconds: Math.floor((t - started) / 1000),
                connections,
                inFlight,
                totals: { ...totals },
                statusClasses: { ...byStatusClass },
                blockReasons: Object.fromEntries(byReason),
                window: {
                    seconds: WINDOW_S,
                    requestsPerSecond: req / WINDOW_S,
                    blockedPerSecond: blocked / WINDOW_S,
                    errorRate: req ? errors / req : 0,
                    latencyMs: { p50: quantile(hist, 0.5), p95: quantile(hist, 0.95), p99: quantile(hist, 0.99) },
                },
                eventLoopDelayMs: {
                    p50: loop.percentile(50) / 1e6,
                    p99: loop.percentile(99) / 1e6,
                    max: loop.max / 1e6,
                },
                topBlockedIps: [...top].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([ip, count]) => ({ ip, count })),
                hosts: [...hosts].map(([host, e]) => ({
                    host,
                    requests: e.requests,
                    errors: e.errors,
                    latencyMs: { p50: quantile(e.hist, 0.5), p95: quantile(e.hist, 0.95), p99: quantile(e.hist, 0.99) },
                })),
            };
        },

        // range: '1h' | '24h' | '7d' | '30d'
        history(range) {
            const t = now();
            const pick = { '1h': [minutes, 60], '24h': [minutes, MINUTES], '7d': [hours, 7 * 24], '30d': [hours, HOURS] }[range];
            if (!pick) return null;
            return pick[0].last(t, pick[1]).map((s) => ({ t: s.t, ...s.v }));
        },

        // Prometheus text format. Labels are bounded: reason codes, status
        // classes and configured hosts only (never IPs or URLs).
        prometheus() {
            const lines = [];
            const metric = (name, type, help, rows) => {
                lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
                for (const [labels, value] of rows) lines.push(`${name}${labels} ${value}`);
            };
            const esc = (v) => String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
            metric('dasiiproxy_requests_total', 'counter', 'Requests received.', [['', totals.requests]]);
            metric('dasiiproxy_proxied_total', 'counter', 'Requests forwarded upstream.', [['', totals.proxied]]);
            metric('dasiiproxy_upstream_errors_total', 'counter', 'Upstream connection errors.', [['', totals.upstreamErrors]]);
            metric(
                'dasiiproxy_blocked_total',
                'counter',
                'Requests rejected, by reason.',
                [...byReason].map(([r, n]) => [`{reason="${esc(r)}"}`, n])
            );
            metric(
                'dasiiproxy_responses_total',
                'counter',
                'Responses by status class.',
                Object.entries(byStatusClass).map(([c, n]) => [`{class="${c}"}`, n])
            );
            let cum = 0;
            const rows = BOUNDS.map((b, i) => {
                cum += latencyTotal[i];
                return [`{le="${b === Infinity ? '+Inf' : b / 1000}"}`, cum];
            });
            metric('dasiiproxy_request_duration_seconds', 'histogram', 'Request duration.', rows);
            lines.push(`dasiiproxy_request_duration_seconds_sum ${latencySum / 1000}`);
            lines.push(`dasiiproxy_request_duration_seconds_count ${cum}`);
            metric('dasiiproxy_host_requests_total', 'counter', 'Proxied requests per configured host.', [...hosts].map(([h, e]) => [`{host="${esc(h)}"}`, e.requests]));
            metric('dasiiproxy_connections', 'gauge', 'Open client connections.', [['', connections]]);
            metric('dasiiproxy_in_flight_requests', 'gauge', 'Requests in progress.', [['', inFlight]]);
            metric('dasiiproxy_event_loop_delay_p99_seconds', 'gauge', 'Event loop delay p99.', [['', loop.percentile(99) / 1e9]]);
            metric('dasiiproxy_process_resident_memory_bytes', 'gauge', 'Resident memory.', [['', process.memoryUsage().rss]]);
            metric('dasiiproxy_uptime_seconds', 'gauge', 'Process uptime.', [['', Math.floor((now() - started) / 1000)]]);
            return lines.join('\n') + '\n';
        },

        // Hourly history (at most 720 points) and the hourly and daily
        // country slots survive restarts; with many countries the latter is
        // the bigger part (some 100 KB+ for busy sites).
        toJSON: () => ({ hours: hours.last(now()).filter((s) => s.v.requests || s.v.blocked), countries: countries.toJSON() }),
        restore(data) {
            if (data && Array.isArray(data.hours)) hours.restore(data.hours);
            if (data && data.countries) countries.restore(data.countries);
        },
        forgetHost: (host) => hosts.delete(host),
        close: () => loop.disable(),
    };
}

module.exports = { createMetrics, quantile, BOUNDS };
