'use strict';

// Server-side paging of the Yasaklar and Kayıtlar lists: GET /api/bans,
// /api/decisions, /api/access-logs and /api/logs take ?page, ?pageSize and
// ?search; without a paging parameter they answer exactly as before.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { pageParams, pageOf, matches } = require('../src/admin/paging');
const { createDecisionLog } = require('../src/stats/decisions');
const { startApp, startUpstream, request, cfHeaders, admin } = require('./helpers');

const url = (q) => new URL(`http://x/api/bans${q}`);

test('pageParams: no parameter means no paging; values are whole numbers in range', () => {
    assert.equal(pageParams(url('')), null);
    assert.equal(pageParams(url('?search=x&limit=5')), null);
    assert.deepEqual(pageParams(url('?page=2')), { page: 2, pageSize: 25 });
    assert.deepEqual(pageParams(url('?pageSize=10'), 50), { page: 1, pageSize: 10 });
    assert.deepEqual(pageParams(url('?page=3&pageSize=200')), { page: 3, pageSize: 200 });
    for (const q of ['?page=0', '?page=-1', '?page=1.5', '?page=abc', '?page=', '?page=1e3', '?pageSize=0', '?pageSize=201', '?pageSize=10x', '?page=99999999']) {
        assert.throws(() => pageParams(url(q)), (e) => e.status === 400 && e.code === 'page.invalid', q);
    }
});

test('pageOf: totals, last partial page, a page past the end gives the last one', () => {
    const list = Array.from({ length: 23 }, (_, i) => i);
    assert.deepEqual(pageOf(list, { page: 1, pageSize: 10 }), { items: list.slice(0, 10), total: 23, page: 1, pageSize: 10, totalPages: 3 });
    assert.deepEqual(pageOf(list, { page: 3, pageSize: 10 }).items, [20, 21, 22]);
    assert.equal(pageOf(list, { page: 9, pageSize: 10 }).page, 3);
    assert.deepEqual(pageOf([], { page: 4, pageSize: 5 }), { items: [], total: 0, page: 1, pageSize: 5, totalPages: 1 });
    assert.equal(matches('', ['a']), true);
    assert.equal(matches('ab', [null, undefined, 'xABy']), true);
    assert.equal(matches('ab', [null, 'x']), false);
});

test('decision log query: offset, limit, total; recent() unchanged', () => {
    let now = 0;
    const log = createDecisionLog({ now: () => ++now });
    for (let i = 0; i < 12; i++) log.record(`id-${i}`, { action: i % 3 === 0 ? 'pass' : 'reject', status: 403, reason: 'waf.blocked', ctx: { ip: `198.51.100.${i}`, host: 'a.test' } }, { url: `/p${i}`, method: 'GET', headers: {} });
    const blocked = log.query({ offset: 0, limit: 100, blockedOnly: true, withTotal: true });
    assert.equal(blocked.total, 8);
    assert.deepEqual(blocked.items.map((e) => e.id), ['id-11', 'id-10', 'id-8', 'id-7', 'id-5', 'id-4', 'id-2', 'id-1']);
    const p2 = log.query({ offset: 3, limit: 3, blockedOnly: true, withTotal: true });
    assert.deepEqual([p2.items.map((e) => e.id), p2.total], [['id-7', 'id-5', 'id-4'], 8]);
    assert.equal(log.query({ offset: 0, limit: 2 }).total, null);
    assert.deepEqual(log.recent({ limit: 3, blockedOnly: true }).map((e) => e.id), ['id-11', 'id-10', 'id-8']);
    assert.deepEqual(log.recent({ limit: 50, search: '/p1' }).map((e) => e.id), ['id-11', 'id-10', 'id-1']);
});

let ctx;
let upstream;
const TODAY = new Date().toISOString().slice(0, 10);
before(async () => {
    upstream = await startUpstream((req, res) => res.end('ok'));
    // 30 bans, created one minute apart; ban-29 is the newest.
    const blacklist = Array.from({ length: 30 }, (_, i) => ({ target: `203.0.113.${i + 1}`, reason: i % 2 ? `scanner-${i}` : `manual-${i}`, source: i % 5 === 0 ? 'honeypot' : 'manual', createdAt: Date.now() - (30 - i) * 60000, expiresAt: null }));
    const lines = Array.from({ length: 120 }, (_, i) => `access line-${String(i).padStart(3, '0')}${i % 10 === 0 ? ' needle' : ''}`).join('\n');
    ctx = await startApp({ vhosts: { 'a.test': String(upstream.port) }, blacklist, files: { [`logs/access-${TODAY}.log`]: `${lines}\n` } });
});
after(async () => {
    await ctx.close();
    await upstream.close();
});

test('GET /api/bans: unpaged answer unchanged, pages newest first, search, validation', async () => {
    const all = await admin(ctx, 'GET', '/api/bans');
    assert.equal(all.status, 200);
    assert.ok(Array.isArray(all.json));
    assert.equal(all.json.length, 30);

    const p1 = await admin(ctx, 'GET', '/api/bans?page=1&pageSize=10');
    assert.equal(p1.status, 200);
    assert.deepEqual([p1.json.total, p1.json.page, p1.json.pageSize, p1.json.totalPages, p1.json.items.length], [30, 1, 10, 3, 10]);
    assert.equal(p1.json.items[0].target, '203.0.113.30');
    const p3 = await admin(ctx, 'GET', '/api/bans?page=3&pageSize=10');
    assert.equal(p3.json.items.at(-1).target, '203.0.113.1');
    // Pages do not overlap and together hold every ban.
    const p2 = await admin(ctx, 'GET', '/api/bans?page=2&pageSize=10');
    const seen = new Set([...p1.json.items, ...p2.json.items, ...p3.json.items].map((b) => b.target));
    assert.equal(seen.size, 30);
    // Past the end: the last page.
    assert.equal((await admin(ctx, 'GET', '/api/bans?page=50&pageSize=10')).json.page, 3);
    // Default page size.
    assert.equal((await admin(ctx, 'GET', '/api/bans?page=1')).json.pageSize, 25);

    const found = await admin(ctx, 'GET', '/api/bans?page=1&pageSize=5&search=SCANNER');
    assert.equal(found.json.total, 15);
    assert.ok(found.json.items.every((b) => b.reason.startsWith('scanner-')));
    assert.equal((await admin(ctx, 'GET', '/api/bans?page=1&search=honeypot')).json.total, 6);
    assert.equal((await admin(ctx, 'GET', '/api/bans?page=1&search=203.0.113.30')).json.total, 1);
    // A search alone filters the plain array.
    const plain = await admin(ctx, 'GET', '/api/bans?search=honeypot');
    assert.ok(Array.isArray(plain.json));
    assert.equal(plain.json.length, 6);

    for (const q of ['page=0', 'page=x', 'pageSize=500', 'pageSize=-3']) {
        const bad = await admin(ctx, 'GET', `/api/bans?${q}`);
        assert.equal(bad.status, 400, q);
        assert.equal(bad.json.code, 'page.invalid');
        assert.match(bad.json.error, /Sayfa/);
    }
    // Writes still answer with the whole list (API clients rely on it).
    const add = await admin(ctx, 'POST', '/api/bans/add', { target: '203.0.113.200', reason: 'paging-test' });
    assert.equal(add.json.bans.length, 31);
    assert.equal((await admin(ctx, 'GET', '/api/bans?page=1&pageSize=5')).json.items[0].target, '203.0.113.200');
    await admin(ctx, 'POST', '/api/bans/remove', { target: '203.0.113.200' });
});

test('GET /api/decisions: paged blocked events with a total; limit still works', async () => {
    for (let i = 0; i < 7; i++) {
        const r = await request(ctx.ports.proxy, { path: `/page${i}/../../etc/passwd`, headers: cfHeaders('a.test', { 'cf-connecting-ip': `198.51.100.${30 + i}` }) });
        assert.equal(r.status, 403);
    }
    const legacy = await admin(ctx, 'GET', '/api/decisions?blocked=1&limit=3');
    assert.ok(Array.isArray(legacy.json));
    assert.equal(legacy.json.length, 3);
    const p1 = await admin(ctx, 'GET', '/api/decisions?blocked=1&page=1&pageSize=3');
    assert.equal(p1.json.total >= 7, true);
    assert.deepEqual(p1.json.items.map((e) => e.id), legacy.json.map((e) => e.id));
    const last = await admin(ctx, 'GET', `/api/decisions?blocked=1&page=99&pageSize=3`);
    assert.equal(last.json.page, last.json.totalPages);
    assert.ok(last.json.items.length >= 1);
    const one = await admin(ctx, 'GET', '/api/decisions?blocked=1&page=1&pageSize=10&search=page4');
    assert.deepEqual([one.json.total, one.json.items.length], [1, 1]);
    assert.equal((await admin(ctx, 'GET', '/api/decisions?page=1&pageSize=201')).status, 400);
});

test('GET /api/access-logs: unpaged last 80 lines; paged newest first with search', async () => {
    const legacy = await admin(ctx, 'GET', '/api/access-logs');
    assert.equal(legacy.json.length, 80);
    assert.match(legacy.json.at(-1), /line-119/);
    const p1 = await admin(ctx, 'GET', '/api/access-logs?page=1&pageSize=50');
    assert.deepEqual([p1.json.total, p1.json.totalPages], [120, 3]);
    assert.match(p1.json.items[0], /line-119/);
    const p3 = await admin(ctx, 'GET', '/api/access-logs?page=3&pageSize=50');
    assert.equal(p3.json.items.length, 20);
    assert.match(p3.json.items.at(-1), /line-000/);
    const needles = await admin(ctx, 'GET', '/api/access-logs?page=1&pageSize=5&search=NEEDLE');
    assert.deepEqual([needles.json.total, needles.json.items.length], [12, 5]);
    assert.equal((await admin(ctx, 'GET', '/api/access-logs?pageSize=abc')).status, 400);
});

test('GET /api/logs: unpaged ring buffer; paged newest first with search', async () => {
    for (let i = 0; i < 5; i++) ctx.app.log.info(`paging-probe ${i}`);
    const legacy = await admin(ctx, 'GET', '/api/logs');
    assert.ok(Array.isArray(legacy.json));
    assert.match(legacy.json.at(-1).message, /paging-probe 4/);
    const p = await admin(ctx, 'GET', '/api/logs?page=1&pageSize=2&search=paging-probe');
    assert.deepEqual([p.json.total, p.json.totalPages], [5, 3]);
    assert.deepEqual(p.json.items.map((l) => l.message), ['paging-probe 4', 'paging-probe 3']);
    assert.equal((await admin(ctx, 'GET', '/api/logs?page=-2')).status, 400);
});

// Roles and workspaces: paging changes nothing about who sees what.
test('paging respects workspaces and roles', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const mu = await startApp({ vhosts: { 'default.test': String(up.port) }, config: { multiUser: { enabled: true, forcePasswordChange: false } }, blacklist: [{ target: '203.0.113.99', reason: 'platform-secret-reason', source: 'manual', createdAt: Date.now(), expiresAt: null }] });
    try {
        const dash = mu.ports.dashboard;
        const signIn = async (username, password) => {
            const r = await request(dash, { method: 'POST', path: '/api/login', body: { username, password } });
            assert.equal(r.status, 200, r.text);
            return { cookie: String(r.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': r.json.csrfToken };
        };
        const ws = async (name, host, ip) => {
            const id = (await admin(mu, 'POST', '/api/v1/workspaces', { name })).json.workspace.id;
            assert.equal((await admin(mu, 'POST', `/api/v1/workspaces/${id}/vhosts/add`, { domain: host, port: up.port })).status, 200);
            const password = `Paging-${name}-password-1`;
            assert.equal((await admin(mu, 'POST', '/api/v1/users', { username: `${name.toLowerCase()}.viewer`, password, workspaceId: id, role: 'viewer' })).status, 200);
            assert.equal((await admin(mu, 'POST', `/api/v1/workspaces/${id}/bans/add`, { target: ip, reason: `${name}-ban` })).status, 200);
            return { id, viewer: await signIn(`${name.toLowerCase()}.viewer`, password) };
        };
        const A = await ws('Alfa', 'alfa.test', '203.0.113.11');
        const B = await ws('Beta', 'beta.test', '203.0.113.22');
        const get = (h, p) => request(dash, { path: p, headers: h });

        const own = await get(A.viewer, `/api/v1/workspaces/${A.id}/bans?page=1&pageSize=50`);
        assert.equal(own.status, 200);
        const targets = own.json.items.map((b) => b.target).sort();
        // Its own ban plus the platform's global bans (target and expiry only).
        assert.deepEqual(targets, ['203.0.113.11', '203.0.113.99']);
        assert.equal(own.text.includes('platform-secret-reason'), false);
        assert.equal(own.text.includes('203.0.113.22'), false);
        // The search never reaches the hidden reason of a global ban.
        assert.equal((await get(A.viewer, `/api/v1/workspaces/${A.id}/bans?page=1&search=platform-secret`)).json.total, 0);
        assert.equal((await get(A.viewer, `/api/v1/workspaces/${A.id}/bans?page=1&search=Beta`)).json.total, 0);
        // Another workspace, the default workspace and the platform log: closed.
        for (const p of [`/api/v1/workspaces/${B.id}/bans?page=1`, `/api/v1/workspaces/${B.id}/access-logs?page=1`, `/api/v1/workspaces/${B.id}/decisions?page=1`]) {
            const r = await get(A.viewer, p);
            assert.equal(r.status, 404, p);
            assert.equal(r.text.includes('203.0.113.22'), false);
        }
        for (const p of ['/api/bans?page=1', '/api/access-logs?page=1', '/api/decisions?page=1', '/api/logs?page=1&pageSize=5']) {
            assert.equal((await get(A.viewer, p)).status, 403, p);
        }
        // Validation runs after authorization: a bad value on B is still 404.
        assert.equal((await get(A.viewer, `/api/v1/workspaces/${B.id}/bans?page=0`)).status, 404);
        assert.equal((await get(A.viewer, `/api/v1/workspaces/${A.id}/bans?page=0`)).status, 400);
        // B's viewer pages only B.
        const b = await get(B.viewer, `/api/v1/workspaces/${B.id}/bans?page=1&pageSize=1`);
        assert.deepEqual([b.json.total, b.json.totalPages], [2, 2]);
        assert.equal(JSON.stringify(b.json).includes('Alfa-ban'), false);
    } finally {
        await mu.close();
        await up.close();
    }
});

// Dashboard: the shared server pager keeps the rows-per-page choice per list.
test('dashboard: Yasaklar and Kayıtlar use the server pager', () => {
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const fnSrc = js.match(/^ {4}function storedPageSize\(storageKey, sizes, fallback\) \{[\s\S]*?^ {4}\}$/m);
    assert.ok(fnSrc, 'storedPageSize not found');
    const store = new Map();
    const localStorage = { getItem: (k) => (store.has(k) ? store.get(k) : null) };
    const storedPageSize = vm.runInNewContext(`(${fnSrc[0].trim()})`, { localStorage });
    assert.equal(storedPageSize('bansPageSize', [5, 10, 15, 25, 50], 25), 25);
    store.set('bansPageSize', '15');
    assert.equal(storedPageSize('bansPageSize', [5, 10, 15, 25, 50], 25), 15);
    store.set('bansPageSize', '7');
    assert.equal(storedPageSize('bansPageSize', [5, 10, 15, 25, 50], 25), 25);
    const blocked = vm.runInNewContext(`(${fnSrc[0].trim()})`, { localStorage: { getItem: () => { throw new Error('blocked'); } } });
    assert.equal(blocked('logsPageSize', [25, 50], 50), 50);

    assert.match(js, /const PAGE_SIZES = \[5, 10, 15, 25, 50\];/);
    assert.match(js, /serverPager\(\{ storageKey: 'bansPageSize', sizes: PAGE_SIZES, fallback: 25,/);
    assert.match(js, /serverPager\(\{ storageKey: 'logsPageSize', sizes: LOGS_PAGE_SIZES, fallback: 50,/);
    assert.match(js, /api\('GET', `\/api\/bans\?\$\{pager\.query\(\)\}&search=/);
    assert.match(js, /api\('GET', `\/api\/decisions\?blocked=1&\$\{q\}`\)/);
    assert.match(js, /`\$\{tab === 'access' \? '\/api\/access-logs' : '\/api\/logs'\}\?\$\{q\}`/);
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    assert.equal(dict.ui.common.rows.replace('{{n}}', 25), '25 satır');
    assert.equal(typeof dict.ui.common.perPage, 'string');
    assert.equal(typeof dict.errors.pageInvalid, 'string');

    // The pager itself: one page shows no prev / next; a refresh that only
    // changes the count keeps the same controls (and the focus on them).
    const start = js.indexOf('    function serverPager(');
    const pagerSrc = js.slice(start, js.indexOf('\n    }\n', start) + 6);
    const mk = (tag, o = {}, kids = []) => {
        const el = { tag, text: o.text || '', attrs: o.attrs || {}, kids: [], listeners: {}, append(...k) { this.kids.push(...k.filter(Boolean)); }, addEventListener(n, fn) { this.listeners[n] = fn; } };
        Object.defineProperty(el, 'textContent', { get() { return el.text; }, set(v) { el.text = v; } });
        el.append(...kids);
        return el;
    };
    const ctx = { h: mk, select: () => mk('select'), clear: (el) => ((el.kids = []), el), t: (k, p) => (k === 'ui.common.pageOf' ? `${p.page}/${p.total} (${p.count})` : k), num: String, localStorage: { getItem: () => null, setItem() {} } };
    const serverPager = vm.runInNewContext(`${fnSrc[0].trim()}\n(${pagerSrc.trim()})`, ctx);
    const p = serverPager({ storageKey: 'k', sizes: [5, 10], fallback: 10, onChange() {} });
    p.draw({ total: 3, page: 1, totalPages: 1 });
    assert.deepEqual(p.el.kids.map((k) => k.tag), ['span', 'label'], 'one page: count and size only');
    p.draw({ total: 30, page: 1, totalPages: 3 });
    const buttons = p.el.kids.filter((k) => k.tag === 'button');
    assert.equal(buttons.length, 2);
    p.draw({ total: 31, page: 1, totalPages: 3 });
    assert.equal(p.el.kids.filter((k) => k.tag === 'button')[0], buttons[0], 'same controls after a count-only refresh');
    assert.equal(p.el.kids.find((k) => k.tag === 'span').textContent, '1/3 (31)');
});
