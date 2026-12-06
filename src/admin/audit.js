'use strict';

// Audit log of admin actions: who (IP), what (event code), when, and a small
// detail object that never contains secrets. Appended as JSON lines to
// audit.log in the data directory; the last entries stay in memory for the
// dashboard. query() filters and pages the whole retained log (audit.log
// and the rotated audit.log.1) by reading the files backwards in chunks.

const fs = require('fs');
const { t } = require('../i18n');
const { canonicalIp } = require('../security/ip');
const { fold, strictInt, MAX_PAGE, MAX_PAGE_SIZE } = require('./paging');

const MEMORY = 500;
const MAX_DETAIL = 400;
const MAX_FILE_BYTES = 10 * 1024 * 1024; // then audit.log -> audit.log.1
const FAIL_WINDOW_MS = 10 * 60 * 1000;

// query(): rows per page (paging.js limits, like every paged list).
const QUERY_DEFAULT_LIMIT = 25;
const READ_CHUNK = 64 * 1024;
// How long a query waits for writes still in flight before it reads the file.
const SETTLE_MS = 500;

// Query parameters of GET /api/audit, named like the other paged lists
// (page, pageSize, search). A page parameter, or any filter with a value,
// asks for the paged answer { items, total, page, pageSize, totalPages };
// nothing (or a bare `limit`) keeps the old answer, an array of the latest
// entries. `q` is accepted for `search`, and `limit` for `pageSize` in a
// paged request.
const PAGE_KEYS = ['page', 'pageSize'];
const FILTER_KEYS = ['search', 'q', 'event', 'ip', 'actor', 'from', 'to'];
const QUERY_KEYS = [...PAGE_KEYS, ...FILTER_KEYS];
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})?)?$/;
const EVENT = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*(\.\*)?$/;

// Paged answer wanted? Empty filter values (?q=&event=) do not count.
const wantsPage = (sp) => PAGE_KEYS.some((k) => sp.has(k)) || FILTER_KEYS.some((k) => (sp.get(k) || '').trim() !== '');

class QueryParamError extends Error {
    constructor(param) {
        super(param);
        this.param = param;
    }
}

// URLSearchParams -> { query } or { error: '<param name>' }; 'page' for
// a page or page size out of range (answered like every list: page.invalid).
function parseQuery(sp) {
    const bad = (name) => {
        throw new QueryParamError(name);
    };
    const int = (name, max) => {
        const v = sp.get(name);
        if (v === null) return undefined;
        const n = strictInt(v);
        if (!(n >= 1 && n <= max)) bad('page');
        return n;
    };
    const time = (name) => {
        const v = sp.get(name);
        if (v === null || v === '') return undefined;
        let ms = NaN;
        if (/^\d{1,15}$/.test(v)) ms = Number(v);
        // A date-time without a zone is UTC, as documented (Date.parse would use the server's zone).
        else if (ISO_DATE.test(v)) ms = Date.parse(/T/.test(v) && !/(Z|[+-]\d{2}:\d{2})$/.test(v) ? `${v}Z` : v);
        if (!Number.isFinite(ms) || ms < 0 || ms > 8.64e15) bad(name);
        return new Date(ms).toISOString();
    };
    try {
        const size = sp.has('pageSize') ? int('pageSize', MAX_PAGE_SIZE) : int('limit', MAX_PAGE_SIZE);
        const out = { page: int('page', MAX_PAGE) || 1, limit: size || QUERY_DEFAULT_LIMIT };
        const q = (sp.get('search') || sp.get('q') || '').trim();
        if (q.length > 200) bad('search');
        if (q) out.q = fold(q);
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
        if (actor) out.actor = fold(actor);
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

// Folded dashboard label of an event code, so the search also finds the
// words the user sees in the table. Cached per locale.
const labels = new Map();
function eventLabel(event) {
    const key = `ui.events.${String(event).replace(/\./g, '_')}`;
    const text = t(key);
    let v = labels.get(text);
    if (v === undefined) {
        v = text === key ? '' : fold(text);
        if (labels.size < 2000) labels.set(text, v);
    }
    return v;
}
// Values of a detail object as text (never its key names: "user" or
// "token" would match nearly every entry).
const detailText = (d) =>
    Object.values(d)
        .map((v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v)))
        .join(' ');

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
    if (f.actor && !(d && [d.user, d.token, d.actor].some((v) => typeof v === 'string' && fold(v) === f.actor))) return false;
    if (f.q && !fold(`${e.event} ${eventLabel(e.event)} ${e.ip || ''} ${d ? detailText(d) : ''}`).includes(f.q)) return false;
    return true;
}

// Cheap test on the raw line before JSON.parse: a line that matches the
// search contains it (values are stored unescaped), or has an event whose
// label contains it.
const EVENT_IN_LINE = /"event":"([^"\\]{1,100})"/;
function lineMayMatch(line, q) {
    if (fold(line).includes(q)) return true;
    const m = EVENT_IN_LINE.exec(line);
    return Boolean(m && eventLabel(m[1]).includes(q));
}

// Lines (entries) in the first `size` bytes of a file.
async function countLines(name) {
    let fh;
    try {
        fh = await fs.promises.open(name, 'r');
    } catch (e) {
        if (e.code === 'ENOENT') return 0;
        throw e;
    }
    try {
        const buf = Buffer.alloc(READ_CHUNK);
        let n = 0;
        let pos = 0;
        for (;;) {
            const { bytesRead } = await fh.read(buf, 0, buf.length, pos);
            if (!bytesRead) break;
            for (let i = 0; i < bytesRead; i++) if (buf[i] === 0x0a) n++;
            pos += bytesRead;
        }
        return n;
    } finally {
        await fh.close();
    }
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
    // Entries in audit.log and audit.log.1, counted once and then kept up
    // to date, so an unfiltered page needs no full scan for its total.
    let counts = null; // { cur, old }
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
                if (counts) counts = { cur: 0, old: counts.cur };
            } catch (e) {
                log.error('[AUDIT] rotate failed:', e.message);
                counts = null;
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
        if (counts) counts.cur++;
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

    async function entryCount() {
        if (!counts) {
            const [cur, old] = await Promise.all([countLines(file), countLines(`${file}.1`)]);
            counts = { cur, old };
        }
        return counts.cur + counts.old;
    }

    const filtered = (f) => Boolean(f.q || f.event || f.ip || f.actor || f.from || f.to);

    // query({ page, limit, q, event, ip, actor, from, to }) ->
    // { items, total, page, pageSize, totalPages }, newest first, the page
    // clamped to the last one. Without filters the total is the kept entry
    // count and only the requested page is read (from memory when it is
    // among the latest 500). With filters every retained entry is checked
    // (a raw-line test first, JSON.parse only for candidates), so totals
    // are exact; one page is kept in memory. Entries are written in time
    // order, so the scan stops at the first entry older than `from`.
    async function query(f = {}) {
        const limit = Math.min(MAX_PAGE_SIZE, Math.max(1, Math.floor(f.limit) || QUERY_DEFAULT_LIMIT));
        const want = Math.min(MAX_PAGE, Math.max(1, Math.floor(f.page) || 1));
        await settled();
        const answer = (items, total, page) => ({ items, total, page, pageSize: limit, totalPages: Math.max(1, Math.ceil(total / limit)) });
        if (!filtered(f)) {
            const total = await entryCount();
            const page = Math.min(want, Math.max(1, Math.ceil(total / limit)));
            const start = (page - 1) * limit;
            if (start + limit <= recent.length || total <= recent.length) return answer(recent.slice().reverse().slice(start, start + limit), total, page);
            return answer(await scanPage(f, start, limit, true), total, page);
        }
        // One pass: the requested page, and the newest-to-oldest chunk of
        // `limit` matches being filled, which at the end is the last page.
        const start = (want - 1) * limit;
        const items = [];
        let chunk = [];
        let total = 0;
        await scan(f, (e) => {
            if (total % limit === 0) chunk = [];
            chunk.push(e);
            if (total >= start && items.length < limit) items.push(e);
            total++;
            return true;
        });
        if (start < total || total === 0) return answer(items, total, want > 1 && total === 0 ? 1 : want);
        return answer(chunk, total, Math.max(1, Math.ceil(total / limit)));
    }

    // Unfiltered: skip `start` entries, take `limit`, stop.
    async function scanPage(f, start, limit) {
        const items = [];
        let i = 0;
        await scan(f, (e) => {
            if (i++ >= start) items.push(e);
            return items.length < limit;
        });
        return items;
    }

    // Calls onEntry(e) for every retained entry that passes the filters,
    // newest first, until it returns false.
    async function scan(f, onEntry) {
        const files = await openRetained();
        try {
            for (const { fh, st } of files) {
                const more = await scanBackward(fh, st.size, (line) => {
                    if (f.q && !f.from && !lineMayMatch(line, f.q)) return true;
                    let e;
                    try {
                        e = JSON.parse(line);
                    } catch {
                        return true; // a torn line from a crash
                    }
                    if (!e || typeof e !== 'object' || typeof e.time !== 'string' || typeof e.event !== 'string') return true;
                    if (f.from && e.time < f.from) return false;
                    if (!matches(e, f)) return true;
                    return onEntry(e) !== false;
                });
                if (!more) break;
            }
        } finally {
            await Promise.all(files.map(({ fh }) => fh.close().catch(() => {})));
        }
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

module.exports = { createAuditLog, parseQuery, wantsPage, QUERY_KEYS };
