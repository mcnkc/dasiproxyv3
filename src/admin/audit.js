'use strict';

// Audit log of admin actions: who (IP), what (event code), when, and a small
// detail object that never contains secrets. Appended as JSON lines to
// audit.log in the data directory; the last entries stay in memory for the
// dashboard. query() filters and pages the whole retained log (audit.log
// and the rotated audit.log.1) by reading the files backwards in chunks.

const fs = require('fs');
const { t } = require('../i18n');
const { canonicalIp } = require('../security/ip');

const MEMORY = 500;
const MAX_DETAIL = 400;
const MAX_FILE_BYTES = 10 * 1024 * 1024; // then audit.log -> audit.log.1
const FAIL_WINDOW_MS = 10 * 60 * 1000;

// query(): rows per page and the furthest page; files are read in chunks.
const QUERY_MAX_LIMIT = 200;
const QUERY_DEFAULT_LIMIT = 25;
const QUERY_MAX_PAGE = 100000;
const READ_CHUNK = 64 * 1024;
// How long a query waits for writes still in flight before it reads the file.
const SETTLE_MS = 2000;

// Query parameters of GET /api/audit. Any of them (but not a bare `limit`,
// which keeps the old answer: an array of the latest entries) asks for the
// paged answer { items, total, page, limit, pages }.
const QUERY_KEYS = ['page', 'q', 'event', 'ip', 'actor', 'from', 'to'];
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})?)?$/;
const EVENT = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*(\.\*)?$/;

const lower = (s) => String(s).toLocaleLowerCase('tr-TR');

class QueryParamError extends Error {
    constructor(param) {
        super(param);
        this.param = param;
    }
}

// URLSearchParams -> { query } or { error: '<param name>' }.
function parseQuery(sp) {
    const bad = (name) => {
        throw new QueryParamError(name);
    };
    const int = (name, min, max) => {
        const v = sp.get(name);
        if (v === null) return undefined;
        if (!/^\d{1,7}$/.test(v) || Number(v) < min || Number(v) > max) bad(name);
        return Number(v);
    };
    const time = (name) => {
        const v = sp.get(name);
        if (v === null || v === '') return undefined;
        let ms = NaN;
        if (/^\d{1,15}$/.test(v)) ms = Number(v);
        else if (ISO_DATE.test(v)) ms = Date.parse(v);
        if (!Number.isFinite(ms) || ms < 0 || ms > 8.64e15) bad(name);
        return new Date(ms).toISOString();
    };
    try {
        const out = { page: int('page', 1, QUERY_MAX_PAGE) || 1, limit: int('limit', 1, QUERY_MAX_LIMIT) || QUERY_DEFAULT_LIMIT };
        const q = (sp.get('q') || '').trim();
        if (q.length > 200) bad('q');
        if (q) out.q = lower(q);
        const event = sp.get('event') || '';
        if (event) {
            // An exact event code, or a group with a trailing `.*` (auth.*).
            if (event.length > 100 || !EVENT.test(event)) bad('event');
            out.event = event;
        }
        const ip = sp.get('ip') || '';
        if (ip) {
            const c = ip.length <= 64 ? canonicalIp(ip) : null;
            if (!c) bad('ip');
            out.ip = c;
        }
        const actor = (sp.get('actor') || '').trim();
        if (actor.length > 100) bad('actor');
        if (actor) out.actor = lower(actor);
        const from = time('from');
        const to = time('to');
        if (from) out.from = from;
        if (to) out.to = to;
        if (from && to && from > to) bad('to');
        return { query: out };
    } catch (e) {
        if (e instanceof QueryParamError) return { error: e.param };
        throw e;
    }
}

// Lower-cased dashboard label of an event code, so q also finds the words
// the user sees in the table.
const labels = new Map();
function eventLabel(event) {
    let v = labels.get(event);
    if (v === undefined) {
        const key = `ui.events.${String(event).replace(/\./g, '_')}`;
        const text = t(key);
        v = text === key ? '' : lower(text);
        if (labels.size < 1000) labels.set(event, v);
    }
    return v;
}

// One entry against the filters (times are compared as ISO strings).
function matches(e, f) {
    if (f.from && e.time < f.from) return false;
    if (f.to && e.time > f.to) return false;
    if (f.event) {
        if (f.event.endsWith('.*')) {
            if (!e.event.startsWith(f.event.slice(0, -1))) return false;
        } else if (e.event !== f.event) return false;
    }
    if (f.ip && e.ip !== f.ip) return false;
    const d = e.detail && typeof e.detail === 'object' ? e.detail : null;
    // Who did it: a member's user name, an API token id, or the platform
    // owner's name on an admin access entry.
    if (f.actor && !(d && [d.user, d.token, d.actor].some((v) => typeof v === 'string' && lower(v) === f.actor))) return false;
    if (f.q && !lower(`${e.event} ${eventLabel(e.event)} ${e.ip || ''} ${d ? JSON.stringify(d) : ''}`).includes(f.q)) return false;
    return true;
}

// Calls onLine(text) for every line in the first `size` bytes of an open
// file, last line first. Memory stays at one chunk plus one line. Stops
// when onLine returns false and resolves to false then, to true otherwise.
async function scanBackward(fh, size, onLine) {
    let pos = size;
    let rest = Buffer.alloc(0);
    while (pos > 0) {
        const n = Math.min(READ_CHUNK, pos);
        pos -= n;
        const buf = Buffer.alloc(n);
        let got = 0;
        while (got < n) {
            const { bytesRead } = await fh.read(buf, got, n - got, pos + got);
            if (!bytesRead) break;
            got += bytesRead;
        }
        const joined = rest.length ? Buffer.concat([buf.subarray(0, got), rest]) : buf.subarray(0, got);
        let end = joined.length;
        for (let i = joined.length - 1; i >= 0; i--) {
            if (joined[i] !== 0x0a) continue;
            if (end > i + 1 && onLine(joined.toString('utf8', i + 1, end)) === false) return false;
            end = i;
        }
        rest = Buffer.from(joined.subarray(0, end));
    }
    if (rest.length && onLine(rest.toString('utf8')) === false) return false;
    return true;
}

function createAuditLog({ file, log, now = () => Date.now(), maxFileBytes = MAX_FILE_BYTES }) {
    const recent = [];
    let stream = null;
    let written = 0;
    const failures = new Map(); // ip -> { count, since }: one entry per IP per window
    // Writes handed to the stream and not done yet: query() waits for them.
    let seq = 0;
    const inFlight = new Set();
    const settleWaiters = [];

    // Load the tail of an existing log so the dashboard shows history.
    try {
        // Open first, then stat the open descriptor: no check-then-use race.
        const fd = fs.openSync(file, 'r');
        const stat = fs.fstatSync(fd);
        const size = Math.min(stat.size, 256 * 1024);
        const buf = Buffer.alloc(size);
        fs.readSync(fd, buf, 0, size, stat.size - size);
        fs.closeSync(fd);
        for (const line of buf.toString('utf8').split('\n').slice(size < stat.size ? 1 : 0)) {
            if (!line) continue;
            try {
                recent.push(JSON.parse(line));
            } catch {
                // a torn last line from a crash; skip it
            }
        }
        recent.splice(0, Math.max(0, recent.length - MEMORY));
    } catch (e) {
        if (e.code !== 'ENOENT') log.error('[AUDIT] could not read audit.log:', e.message);
    }

    function writer() {
        if (stream && written > maxFileBytes) {
            stream.end();
            stream = null;
            try {
                fs.renameSync(file, `${file}.1`);
            } catch (e) {
                log.error('[AUDIT] rotate failed:', e.message);
            }
        }
        if (!stream) {
            try {
                written = fs.statSync(file).size;
            } catch {
                written = 0;
            }
            stream = fs.createWriteStream(file, { flags: 'a', mode: 0o600 });
            stream.on('error', (e) => log.error('[AUDIT] write failed:', e.message));
        }
        return stream;
    }

    // record('vhost.added', '127.0.0.1', { domain: 'a.test' })
    function record(event, ip, detail) {
        let d = detail || null;
        if (d && JSON.stringify(d).length > MAX_DETAIL) d = { truncated: true };
        const entry = { time: new Date(now()).toISOString(), event, ip: ip || null, detail: d };
        recent.push(entry);
        if (recent.length > MEMORY) recent.shift();
        const line = JSON.stringify(entry) + '\n';
        const id = ++seq;
        inFlight.add(id);
        writer().write(line, () => {
            inFlight.delete(id);
            wakeSettled();
        });
        written += Buffer.byteLength(line);
        return entry;
    }

    function wakeSettled() {
        for (let i = settleWaiters.length - 1; i >= 0; i--) {
            const w = settleWaiters[i];
            if (![...inFlight].some((id) => id <= w.upTo)) {
                settleWaiters.splice(i, 1);
                clearTimeout(w.timer);
                w.resolve();
            }
        }
    }
    // Resolves once every entry recorded so far is in the file (or after
    // SETTLE_MS if a write hangs), so a query sees the latest changes.
    function settled() {
        if (!inFlight.size) return Promise.resolve();
        return new Promise((resolve) => {
            const w = { upTo: seq, resolve };
            w.timer = setTimeout(() => {
                const i = settleWaiters.indexOf(w);
                if (i >= 0) settleWaiters.splice(i, 1);
                resolve();
            }, SETTLE_MS);
            settleWaiters.push(w);
        });
    }

    // The retained files, newest first, opened with their current size.
    async function openRetained() {
        const out = [];
        for (const name of [file, `${file}.1`]) {
            let fh;
            try {
                fh = await fs.promises.open(name, 'r');
            } catch (e) {
                if (e.code !== 'ENOENT') log.error('[AUDIT] could not read audit log:', e.message);
                continue;
            }
            const st = await fh.stat();
            // A rotation between the two opens would show one file twice.
            if (st.ino && out.some((o) => o.st.ino === st.ino && o.st.dev === st.dev)) {
                await fh.close();
                continue;
            }
            out.push({ fh, st });
        }
        return out;
    }

    // query({ page, limit, q, event, ip, actor, from, to }) ->
    // { items, total, page, limit, pages }, newest first. Every retained
    // entry is scanned, so totals are exact; only one page is kept in
    // memory. Entries are written in time order, so the scan stops at the
    // first entry older than `from`.
    async function query(f = {}) {
        const limit = Math.min(QUERY_MAX_LIMIT, Math.max(1, Math.floor(f.limit) || QUERY_DEFAULT_LIMIT));
        const page = Math.min(QUERY_MAX_PAGE, Math.max(1, Math.floor(f.page) || 1));
        const start = (page - 1) * limit;
        const items = [];
        let total = 0;
        await settled();
        const files = await openRetained();
        try {
            for (const { fh, st } of files) {
                const more = await scanBackward(fh, st.size, (line) => {
                    let e;
                    try {
                        e = JSON.parse(line);
                    } catch {
                        return true; // a torn line from a crash
                    }
                    if (!e || typeof e !== 'object' || typeof e.time !== 'string' || typeof e.event !== 'string') return true;
                    if (f.from && e.time < f.from) return false;
                    if (!matches(e, f)) return true;
                    if (total >= start && items.length < limit) items.push(e);
                    total++;
                    return true;
                });
                if (!more) break;
            }
        } finally {
            await Promise.all(files.map(({ fh }) => fh.close().catch(() => {})));
        }
        return { items, total, page, limit, pages: Math.max(1, Math.ceil(total / limit)) };
    }

    // Failed logins are unauthenticated, so they are merged: the first one
    // per IP in a 10 minute window is written, later ones only counted and
    // reported with the next entry after the window.
    function recordFailure(ip, code) {
        const at = now();
        const f = failures.get(ip);
        if (f && at - f.since < FAIL_WINDOW_MS) {
            f.count++;
            return null;
        }
        const previous = f ? f.count - 1 : 0;
        failures.delete(ip);
        failures.set(ip, { count: 1, since: at });
        if (failures.size > 10000) failures.delete(failures.keys().next().value);
        return record('auth.login.failed', ip, previous > 0 ? { code, earlierFailures: previous } : { code });
    }

    return {
        record,
        recordFailure,
        recent: (limit = 100) => recent.slice(-limit).reverse(),
        query,
        flush: () => (stream ? new Promise((r) => stream.end(r)).then(() => (stream = null)) : Promise.resolve()),
    };
}

module.exports = { createAuditLog, parseQuery, QUERY_KEYS, QUERY_MAX_LIMIT };
