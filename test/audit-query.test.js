'use strict';

// Audit log filters and server-side paging: the whole retained log
// (audit.log and audit.log.1) is searchable, not only the latest 500
// entries kept in memory.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createAuditLog, parseQuery } = require('../src/admin/audit');
const { startApp, startUpstream, request, admin } = require('./helpers');

const silent = { error() {}, warn() {}, info() {} };
const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'dasiiproxy-audit-'));
const T0 = Date.parse('2026-01-01T00:00:00Z');
const MIN = 60000;

// One entry per minute from T0; the clock is the test's.
function makeLog(dir, opts = {}) {
    let clock = T0;
    const log = createAuditLog({ file: path.join(dir, 'audit.log'), log: silent, now: () => clock, ...opts });
    return {
        log,
        add(n, event, ip, detail) {
            for (let i = 0; i < n; i++) {
                log.record(event, ip, typeof detail === 'function' ? detail(i) : detail);
                clock += MIN;
            }
        },
        at: () => clock,
    };
}
const sp = (o) => new URLSearchParams(o);

test('query: totals and pages over the whole log, newest first, beyond the 500 in memory', async () => {
    const dir = tmpDir();
    try {
        const { log, add } = makeLog(dir);
        add(1234, 'ban.created', '203.0.113.1', (i) => ({ n: i }));
        assert.equal(log.recent(10000).length, 500, 'memory keeps 500');
        // No flush: the query waits for writes still in flight.
        const first = await log.query({ page: 1, limit: 50 });
        assert.equal(first.total, 1234);
        assert.equal(first.totalPages, 25);
        assert.equal(first.pageSize, 50);
        assert.equal(first.items.length, 50);
        assert.equal(first.items[0].detail.n, 1233);
        assert.equal(first.items[49].detail.n, 1184);
        const last = await log.query({ page: 25, limit: 50 });
        assert.equal(last.items.length, 34);
        assert.equal(last.items[0].detail.n, 33);
        assert.equal(last.items[33].detail.n, 0);
        // Past the end: the last page, like every paged list (no second request).
        const past = await log.query({ page: 26, limit: 50 });
        assert.deepEqual({ ...past, items: past.items.length }, { items: 34, total: 1234, page: 25, pageSize: 50, totalPages: 25 });
        const pastFiltered = await log.query({ page: 99, limit: 50, event: 'ban.created' });
        assert.deepEqual([pastFiltered.page, pastFiltered.items.length, pastFiltered.items[33].detail.n], [25, 34, 0]);
        // Limits are clamped to 1..200.
        assert.equal((await log.query({ page: 1, limit: 5000 })).items.length, 200);
        await log.flush();
        // A fresh instance (restart) answers the same from disk.
        const again = createAuditLog({ file: path.join(dir, 'audit.log'), log: silent });
        assert.equal((await again.query({ page: 1, limit: 10 })).total, 1234);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('query: the rotated file is read too, without duplicates; torn lines are skipped', async () => {
    const dir = tmpDir();
    try {
        const { log, add } = makeLog(dir, { maxFileBytes: 20 * 1024 });
        // Admin actions arrive one by one: let each batch reach the file
        // (a query waits for pending writes) before the next.
        for (let b = 0; b < 60; b++) {
            add(10, 'rule.created', '203.0.113.2', (i) => ({ id: `rule-${b * 10 + i}` }));
            await log.query({ page: 1, limit: 1 });
        }
        await log.flush();
        assert.ok(fs.existsSync(path.join(dir, 'audit.log.1')), 'rotated');
        const onDisk = ['audit.log', 'audit.log.1'].map((f) => fs.readFileSync(path.join(dir, f), 'utf8').trim().split('\n').length).reduce((a, b) => a + b);
        const current = fs.readFileSync(path.join(dir, 'audit.log'), 'utf8').trim().split('\n').length;
        const all = await log.query({ page: 1, limit: 200 });
        assert.equal(all.total, onDisk);
        assert.ok(all.total > current && all.total < 600, `${current} < ${all.total} < 600`);
        assert.equal(all.items[0].detail.id, 'rule-599');
        // Pages run on across the file boundary in order.
        const ids = [];
        for (let p = 1; p <= all.pages; p++) ids.push(...(await log.query({ page: p, limit: 200 })).items.map((e) => Number(e.detail.id.slice(5))));
        assert.equal(new Set(ids).size, ids.length, 'no duplicates');
        for (let i = 1; i < ids.length; i++) assert.equal(ids[i], ids[i - 1] - 1);
        // A crash may leave a torn last line.
        fs.appendFileSync(path.join(dir, 'audit.log'), '{"time":"2026-0');
        assert.equal((await log.query({ page: 1, limit: 1 })).total, onDisk);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('query: filters by event, event group, IP, actor, free text and time range', async () => {
    const dir = tmpDir();
    try {
        const { log, add } = makeLog(dir);
        add(300, 'auth.login', '198.51.100.7', null);
        add(5, 'auth.login.failed', '198.51.100.8', { code: 'auth.invalidPassword' });
        const tBans = Date.parse('2026-01-01T05:05:00Z');
        add(40, 'ban.created', '198.51.100.9', (i) => ({ target: `203.0.113.${i}`, user: i % 2 ? 'Ayşe.Editor' : 'mehmet' }));
        add(3, 'vhost.added', '198.51.100.9', { domain: 'needle.example', token: 'tok_abc' });
        add(2, 'admin.access', '198.51.100.10', { actor: 'root', path: '/bans' });
        await log.flush();
        const q = async (o) => log.query(parseQuery(sp({ page: '1', limit: '200', ...o })).query);

        assert.equal((await q({})).total, 350);
        assert.equal((await q({ event: 'auth.login' })).total, 300, 'exact code');
        assert.equal((await q({ event: 'auth.*' })).total, 305, 'group');
        assert.equal((await q({ ip: '198.51.100.9' })).total, 43);
        assert.equal((await q({ ip: '::ffff:198.51.100.9' })).total, 43, 'IPs are compared in canonical form');
        assert.equal((await q({ actor: 'ayşe.editor' })).total, 20, 'member user name, any case');
        assert.equal((await q({ actor: 'tok_abc' })).total, 3, 'API token id');
        assert.equal((await q({ actor: 'root' })).total, 2, 'platform owner on admin access');
        assert.equal((await q({ q: 'NEEDLE' })).total, 3, 'detail, any case');
        assert.equal((await q({ q: '203.0.113.1' })).total, 11, 'substring of the detail');
        // The Turkish event label matches too ("Başarısız giriş").
        assert.equal((await q({ q: 'başarısız' })).total, 5);
        // Time range, both ends inclusive; ISO or epoch ms.
        const banWindow = await q({ from: new Date(tBans).toISOString(), to: String(tBans + 39 * MIN) });
        assert.equal(banWindow.total, 40);
        assert.ok(banWindow.items.every((e) => e.event === 'ban.created'));
        assert.equal((await q({ from: String(tBans + 43 * MIN) })).total, 2, 'stops at the first older entry');
        assert.equal((await q({ to: String(T0 + 9 * MIN) })).total, 10);
        // Filters combine.
        const combo = await q({ event: 'ban.*', actor: 'mehmet', q: '203.0.113.2' });
        assert.deepEqual(combo.items.map((e) => e.detail.target), ['203.0.113.28', '203.0.113.26', '203.0.113.24', '203.0.113.22', '203.0.113.20', '203.0.113.2']);
        // Filtered paging.
        const p2 = await q({ event: 'auth.login', limit: '100', page: '2' });
        assert.equal(p2.total, 300);
        assert.equal(p2.items[0].time, new Date(T0 + 199 * MIN).toISOString());
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('parseQuery: defaults and rejected values name the parameter', () => {
    assert.deepEqual(parseQuery(sp({ page: '3' })), { query: { page: 3, limit: 25 } });
    assert.deepEqual(parseQuery(sp({ page: '2', pageSize: '10', search: 'Giriş' })), { query: { page: 2, limit: 10, q: 'giriş' } });
    // A date-time without a zone is UTC.
    assert.equal(parseQuery(sp({ from: '2026-01-02T10:00' })).query.from, '2026-01-02T10:00:00.000Z');
    assert.deepEqual(parseQuery(sp({ from: '2026-01-02', to: '2026-01-02T10:00:00+03:00' })).query, { page: 1, limit: 25, from: '2026-01-02T00:00:00.000Z', to: '2026-01-02T07:00:00.000Z' });
    const bad = [
        [{ page: '0' }, 'page'],
        [{ page: '-1' }, 'page'],
        [{ page: '1.5' }, 'page'],
        [{ page: 'x' }, 'page'],
        [{ page: '1000001' }, 'page'],
        [{ page: '1', limit: '0' }, 'page'],
        [{ page: '1', limit: '201' }, 'page'],
        [{ page: '1', pageSize: '201' }, 'page'],
        [{ event: 'auth login' }, 'event'],
        [{ event: '*' }, 'event'],
        [{ event: 'a'.repeat(101) }, 'event'],
        [{ ip: '999.1.1.1' }, 'ip'],
        [{ ip: 'example.com' }, 'ip'],
        [{ actor: 'x'.repeat(101) }, 'actor'],
        [{ q: 'x'.repeat(201) }, 'search'],
        [{ search: 'x'.repeat(201) }, 'search'],
        [{ from: 'yesterday' }, 'from'],
        [{ from: '2026-13-45' }, 'from'],
        [{ to: '1e12' }, 'to'],
        [{ from: '2026-02-01', to: '2026-01-01' }, 'to'],
    ];
    for (const [o, param] of bad) assert.deepEqual(parseQuery(sp(o)), { error: param }, JSON.stringify(o));
});

test('GET /api/audit: legacy array without paging params, paged object with them, 400 on bad values', async () => {
    // 1200 entries already on disk from earlier runs: more than memory holds.
    const lines = [];
    for (let i = 0; i < 1200; i++) lines.push(JSON.stringify({ time: new Date(T0 + i * MIN).toISOString(), event: i % 3 ? 'ban.created' : 'rule.created', ip: '203.0.113.5', detail: { n: i } }));
    const ctx = await startApp({ files: { 'audit.log': lines.join('\n') + '\n' } });
    try {
        const legacy = await admin(ctx, 'GET', '/api/audit');
        assert.equal(legacy.status, 200);
        assert.ok(Array.isArray(legacy.json));
        assert.equal(legacy.json.length, 100);
        assert.equal(legacy.json[0].event, 'auth.login', 'newest first: this login');
        assert.equal((await admin(ctx, 'GET', '/api/audit?limit=500')).json.length, 500);

        const page = await admin(ctx, 'GET', '/api/audit?page=1&limit=50');
        assert.equal(page.status, 200);
        assert.deepEqual(Object.keys(page.json).sort(), ['items', 'page', 'pageSize', 'total', 'totalPages']);
        assert.equal(page.json.total, 1201, 'every entry on disk plus the login');
        assert.equal(page.json.items[0].event, 'auth.login');
        assert.equal(page.json.items[1].detail.n, 1199);
        assert.equal(page.json.totalPages, 25);
        // The same names as every paged list: pageSize, search.
        assert.equal((await admin(ctx, 'GET', '/api/audit?page=1&pageSize=50')).json.totalPages, 25);
        assert.equal((await admin(ctx, 'GET', '/api/audit?search=rule')).json.total, 400);
        // Empty filters keep the plain array answer.
        assert.ok(Array.isArray((await admin(ctx, 'GET', '/api/audit?q=&event=')).json));
        const deep = await admin(ctx, 'GET', '/api/audit?page=25&limit=50');
        assert.equal(deep.json.items.length, 1);
        assert.equal(deep.json.items[0].detail.n, 0, 'the oldest entry is reachable');

        const rules = await admin(ctx, 'GET', '/api/audit?event=rule.created&limit=10');
        assert.equal(rules.json.total, 400);
        assert.equal(rules.json.pageSize, 10);
        assert.ok(rules.json.items.every((e) => e.event === 'rule.created'));
        const range = await admin(ctx, 'GET', `/api/audit?from=${T0}&to=${encodeURIComponent(new Date(T0 + 99 * MIN).toISOString())}`);
        assert.equal(range.json.total, 100);
        assert.equal(range.json.pageSize, 25, 'default page size');

        for (const qs of ['page=0', 'page=abc', 'page=1&limit=1000']) {
            const r = await admin(ctx, 'GET', `/api/audit?${qs}`);
            assert.deepEqual([r.status, r.json.code], [400, 'page.invalid'], qs);
        }
        for (const qs of ['event=%3Cscript%3E', 'ip=nope', 'from=soon', 'from=2026-02-01&to=2026-01-01']) {
            const r = await admin(ctx, 'GET', `/api/audit?${qs}`);
            assert.equal(r.status, 400, qs);
            assert.equal(r.json.code, 'audit.badQuery', qs);
            assert.match(r.json.error, /Denetim günlüğü sorgusunda geçersiz değer: \S/);
            assert.doesNotMatch(r.json.error, /: (event|ip|from|to)\./, 'the parameter is named in Turkish');
        }
        // Still owner only: no session, no answer.
        const anon = await request(ctx.ports.dashboard, { path: '/api/audit?page=1' });
        assert.equal(anon.status, 401);
    } finally {
        await ctx.close();
    }
});

test('GET /api/audit paging keeps workspace and role scoping', async () => {
    const up = await startUpstream();
    const ctx = await startApp({ vhosts: () => ({ 'default.test': String(up.port) }), config: { multiUser: { enabled: true, forcePasswordChange: false } } });
    const dash = ctx.ports.dashboard;
    const signIn = async (username, password) => {
        const res = await request(dash, { method: 'POST', path: '/api/login', body: { username, password } });
        assert.equal(res.status, 200, res.text);
        return { cookie: String(res.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': res.json.csrfToken };
    };
    const user = async (username, workspaceId, role) => {
        const password = `Initial-${username}-password-1`;
        assert.equal((await admin(ctx, 'POST', '/api/v1/users', { username, password, workspaceId, role })).status, 200);
        return signIn(username, password);
    };
    const call = (headers, p) => request(dash, { path: p, headers });
    try {
        const ws = async (name) => (await admin(ctx, 'POST', '/api/v1/workspaces', { name })).json.workspace.id;
        const aId = await ws('Alfa');
        const bId = await ws('Beta');
        const aOwner = await user('alfa.owner', aId, 'owner');
        const aViewer = await user('alfa.viewer', aId, 'viewer');
        const aAudit = ctx.app.workspaces.get(aId).audit;
        for (let i = 0; i < 620; i++) aAudit.record('ban.created', '203.0.113.9', { target: `alfa-needle-${i}` });
        for (let i = 0; i < 30; i++) ctx.app.workspaces.get(bId).audit.record('ban.created', '203.0.113.9', { target: `beta-needle-${i}` });

        const own = await call(aOwner, `/api/v1/workspaces/${aId}/audit?page=2&limit=200&q=needle`);
        assert.equal(own.status, 200, own.text);
        assert.equal(own.json.total, 620, 'only this workspace, all of it');
        assert.equal(own.text.includes('beta-needle'), false);
        assert.equal((await call(aOwner, `/api/v1/workspaces/${aId}/audit?page=1&event=ban.created`)).json.total, 620);
        // Viewers may not read the audit log, paged or not; nor may A's owner read B's.
        assert.equal((await call(aViewer, `/api/v1/workspaces/${aId}/audit?page=1`)).status, 403);
        assert.equal((await call(aViewer, `/api/v1/workspaces/${aId}/audit`)).status, 403);
        const foreign = await call(aOwner, `/api/v1/workspaces/${bId}/audit?page=1&q=needle`);
        assert.ok(foreign.status === 403 || foreign.status === 404, String(foreign.status));
        assert.equal(foreign.text.includes('beta-needle'), false);
        // The platform's own log (the default workspace) has none of them.
        const platform = await admin(ctx, 'GET', '/api/audit?q=needle&page=1');
        assert.equal(platform.json.total, 0);
        // The platform owner reading A's log is the same scoped answer.
        assert.equal((await admin(ctx, 'GET', `/api/v1/workspaces/${aId}/audit?q=alfa-needle&page=1`)).json.total, 620);
    } finally {
        await ctx.close();
        await up.close();
    }
});
