'use strict';

// Traffic by visitor country (CF-IPCountry): code validation, trust, the
// fixed code list, time ranges, persistence, the API scoping and the
// follower-to-leader merge in cluster mode.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { countryOf, createCountryStats, createCountryDelta, CODES } = require('../src/stats/countries');
const { createMetrics } = require('../src/stats/metrics');
const { startApp, startUpstream, request, cfHeaders, admin, BROWSER_UA } = require('./helpers');

const viaCf = { viaCloudflare: true };
const settle = () => new Promise((r) => setTimeout(r, 30));

test('countryOf: the header counts only via Cloudflare and only as a known code', () => {
    assert.equal(countryOf(viaCf, 'TR'), 'TR');
    assert.equal(countryOf(viaCf, 'T1'), 'T1');
    assert.equal(countryOf(viaCf, 'XX'), 'XX');
    assert.equal(countryOf(viaCf, 'XK'), 'XK');
    assert.equal(countryOf(viaCf, ['DE', 'TR']), 'DE');
    // Untrusted peers: the header is ignored.
    assert.equal(countryOf({ viaCloudflare: false }, 'TR'), 'XX');
    assert.equal(countryOf(null, 'TR'), 'XX');
    assert.equal(countryOf({ viaCloudflare: 'yes' }, 'TR'), 'XX');
    // Invalid or unknown values.
    for (const bad of ['tr', 'Tr', 'ZZ', 'T2', 'EU', 'TUR', 'T', '', ' TR', '__proto__', 'constructor', undefined, null, 42]) {
        assert.equal(countryOf(viaCf, bad), 'XX', `value ${String(bad)}`);
    }
});

test('the code list is fixed (about 250 codes) and every label stays inside it', () => {
    assert.equal(CODES.length, 252);
    assert.equal(new Set(CODES).size, CODES.length);
    for (const c of CODES) assert.match(c, /^(?:[A-Z]{2}|T1)$/);
    let t = 1_700_000_000_000;
    const s = createCountryStats({ now: () => t });
    // Every two-letter combination, plus junk: never more labels than codes.
    const L = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    let sent = 0;
    for (const a of L) for (const b of L) s.hit(a + b, false), sent++;
    for (const junk of ['tr', '', 'x'.repeat(5000), '__proto__', 'T9']) s.hit(junk, true), sent++;
    const r = s.top('1h', 1000);
    assert.equal(r.total.requests, sent);
    assert.ok(r.countries.length <= CODES.length);
    assert.equal(r.countries.length + r.other.countries, 251, 'all ISO codes and XK seen, T1 not');
    assert.ok(r.countries.every((c) => CODES.includes(c.code)));
    const xx = r.countries.find((c) => c.code === 'XX');
    // Every combination that is not one of the 250 other known codes (ISO, XK) lands in XX, and the junk.
    assert.equal(xx.requests, 676 - 250 + 5);
    assert.equal(xx.blocked, 5);
    // The persisted form names known codes only.
    t += 1;
    const json = JSON.stringify(s.toJSON());
    assert.doesNotMatch(json, /__proto__|"tr"|T9/);
});

test('ranges: 1h from minutes, 24h and 7d from hours, 30d from days; top N, other and blocked', () => {
    const MIN = 60000;
    let t = Date.UTC(2026, 0, 10, 12, 0, 0);
    const s = createCountryStats({ now: () => t });
    for (let i = 0; i < 5; i++) s.hit('TR', i === 0);
    s.hit('DE', true);
    t += 2 * 60 * MIN; // two hours later
    s.hit('US', false);
    assert.deepEqual(s.top('1h').countries.map((c) => c.code), ['US']);
    const day = s.top('24h');
    assert.deepEqual(day.countries.map((c) => [c.code, c.requests, c.blocked]), [['TR', 5, 1], ['DE', 1, 1], ['US', 1, 0]]);
    assert.deepEqual(day.total, { requests: 7, blocked: 2 });
    const top1 = s.top('24h', 1);
    assert.deepEqual(top1.countries.map((c) => c.code), ['TR']);
    assert.deepEqual(top1.other, { requests: 2, blocked: 1, countries: 2 });
    t += 3 * 24 * 60 * MIN; // three days on: out of 24h, still in 7d and 30d
    assert.equal(s.top('24h').total.requests, 0);
    assert.equal(s.top('7d').total.requests, 7);
    assert.equal(s.top('30d').total.requests, 7);
    t += 10 * 24 * 60 * MIN; // 13 days on: only 30d
    assert.equal(s.top('7d').total.requests, 0);
    assert.equal(s.top('30d').total.requests, 7);
    t += 40 * 24 * 60 * MIN;
    assert.equal(s.top('30d').total.requests, 0);
    assert.equal(s.top('90d'), null);
    assert.equal(s.top('constructor'), null);
});

test('persistence: hours and days survive a restart; bad stored data is ignored', () => {
    let t = Date.UTC(2026, 0, 10, 12, 0, 0);
    const a = createMetrics({ now: () => t });
    a.countryHit('TR', false);
    a.countryHit('TR', true);
    a.countryHit('T1', true);
    const saved = JSON.parse(JSON.stringify(a));
    a.close();
    t += 60 * 60000;
    const b = createMetrics({ now: () => t });
    b.restore(saved);
    assert.deepEqual(b.countries('24h').countries.map((c) => [c.code, c.requests, c.blocked]), [['TR', 2, 1], ['T1', 1, 1]]);
    assert.equal(b.countries('1h').total.requests, 0, 'minutes are not persisted');
    b.close();
    const c = createMetrics({ now: () => t });
    c.restore({ countries: { hours: [{ t, c: { ZZ: [5, 0], TR: [-1, 2], DE: ['3', 0], US: [2, 1] } }, null, { t: 'x' }, { t: t + 10 * 3600000, c: { FR: [9, 9] } }], days: 'nope' } });
    assert.deepEqual(c.countries('24h').countries.map((x) => [x.code, x.requests]), [['US', 2]]);
    c.close();
});

test('merge: counts from a follower are validated', () => {
    const s = createCountryStats({ now: () => 1_700_000_000_000 });
    s.merge(JSON.parse('{"TR":[3,1],"ZZ":[100,0],"DE":[2,9],"US":[-4,0],"FR":[1.5,0],"GB":"x","__proto__":[5,5]}'));
    s.merge(null);
    s.merge([['TR', [1, 1]]]);
    const r = s.top('1h', 50);
    assert.deepEqual(r.countries.map((c) => [c.code, c.requests, c.blocked]), [['TR', 3, 1], ['DE', 2, 2]]);
    const d = createCountryDelta();
    d.hit('TR', false);
    d.hit('TR', true);
    d.hit('bogus', false);
    assert.deepEqual(d.take(), { TR: [2, 1], XX: [1, 0] });
    assert.deepEqual(d.take(), {});
});

test('proxy: trusted Cloudflare requests count by country, blocked ones too; the API validates the range', async () => {
    const up = await startUpstream();
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    try {
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-ipcountry': 'TR' }) })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-ipcountry': 'TR' }) })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { path: '/app/.env', headers: cfHeaders('a.test', { 'cf-ipcountry': 'DE', 'cf-connecting-ip': '198.51.100.99' }) })).status, 403);
        await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-ipcountry': 'zz' }) });
        await request(ctx.ports.proxy, { headers: cfHeaders('a.test') });
        await settle();
        const r = await admin(ctx, 'GET', '/api/metrics/countries?range=1h');
        assert.equal(r.status, 200);
        assert.deepEqual(r.json.countries.map((c) => [c.code, c.requests, c.blocked]), [['TR', 2, 0], ['XX', 2, 0], ['DE', 1, 1]]);
        assert.deepEqual(r.json.total, { requests: 5, blocked: 1 });
        assert.equal((await admin(ctx, 'GET', '/api/metrics/countries?range=24h&limit=1')).json.countries.length, 1);
        assert.equal((await admin(ctx, 'GET', '/api/metrics/countries?range=1y')).status, 400);
        for (const bad of ['5abc', '-1', '1.5', '']) assert.equal((await admin(ctx, 'GET', `/api/metrics/countries?limit=${bad}`)).status, 400, bad);
        assert.equal((await request(ctx.ports.dashboard, { path: '/api/metrics/countries' })).status, 401);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('proxy: CF-IPCountry from a peer that is not Cloudflare is ignored', async () => {
    const up = await startUpstream();
    // No tunnel, a generic proxy whose last hop is not a Cloudflare address.
    const ctx = await startApp({ config: { cloudflareTunnelProxies: [], trustedProxies: ['127.0.0.1'], requireCloudflare: false }, vhosts: { 'a.test': String(up.port) } });
    try {
        assert.equal((await request(ctx.ports.proxy, { headers: { host: 'a.test', 'user-agent': BROWSER_UA, 'cf-ipcountry': 'TR', 'cf-connecting-ip': '198.51.100.20', 'x-forwarded-for': '198.51.100.30' } })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { headers: { host: 'a.test', 'user-agent': BROWSER_UA, 'cf-ipcountry': 'TR' } })).status, 200);
        await settle();
        const r = (await admin(ctx, 'GET', '/api/metrics/countries')).json;
        assert.deepEqual(r.countries.map((c) => [c.code, c.requests]), [['XX', 2]]);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('scoping: platform, the default workspace alone (?scope=workspace) and another workspace', async () => {
    const up = await startUpstream();
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) } });
    try {
        const ws = ctx.app.registry.createWorkspace({ name: 'B' });
        ctx.app.workspaces.sync();
        const b = ctx.app.workspaces.get(ws.id);
        assert.deepEqual(ctx.app.workspaces.setRoute(b, 'b.test', String(up.port)), { ok: true, host: 'b.test' });
        await request(ctx.ports.proxy, { headers: cfHeaders('a.test', { 'cf-ipcountry': 'TR' }) });
        await request(ctx.ports.proxy, { headers: cfHeaders('b.test', { 'cf-ipcountry': 'DE' }) });
        await request(ctx.ports.proxy, { headers: cfHeaders('b.test', { 'cf-ipcountry': 'DE' }) });
        await settle();
        const codes = (r) => r.countries.map((c) => `${c.code}:${c.requests}`);
        assert.deepEqual(codes((await admin(ctx, 'GET', '/api/metrics/countries')).json), ['DE:2', 'TR:1']);
        assert.deepEqual(codes((await admin(ctx, 'GET', '/api/metrics/countries?scope=workspace')).json), ['TR:1'], 'the default view counts another workspace');
        assert.deepEqual(codes(b.metrics.countries('1h')), ['DE:2'], 'the workspace counts a default host');
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('cluster: a follower sends its country counts with the snapshot; the leader merges them by scope', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const role = fakeRole('follower', 2);
    const f = await startApp({ vhosts: { 'a.test': String(up.port) }, appOptions: { healthChecks: false, cluster: role, snapshotIntervalMs: 20 } });
    try {
        await request(f.ports.proxy, { headers: cfHeaders('a.test', { 'cf-ipcountry': 'JP' }) });
        await new Promise((r) => setTimeout(r, 80));
        const snaps = role.sent.filter((m) => m.type === 'snapshot' && m.countries);
        assert.equal(snaps.length, 1, 'counts are sent once, then cleared');
        assert.deepEqual(snaps[0].countries, { platform: { JP: [1, 0] }, default: { JP: [1, 0] } });
    } finally {
        await f.close();
    }
    const lead = fakeRole('leader', 1);
    const ctx = await startApp({ vhosts: { 'a.test': String(up.port) }, appOptions: { healthChecks: false, cluster: lead, attackSampling: false } });
    try {
        const ws = ctx.app.registry.createWorkspace({ name: 'B' });
        ctx.app.workspaces.sync();
        lead.deliver({ type: 'snapshot', slot: 2, countries: 'junk' });
        lead.deliver({
            type: 'snapshot',
            slot: 2,
            role: 'follower',
            pid: 42,
            time: Date.now(),
            requests: 4,
            countries: { platform: { JP: [4, 1], ZZ: [9, 0] }, default: { JP: [3, 1] }, [`ws:${ws.id}`]: { BR: [1, 0] }, 'ws:ws_00000000000000000000': { FR: [1, 0] }, bogus: { US: [1, 0] } },
        });
        const codes = (r) => r.countries.map((c) => `${c.code}:${c.requests}:${c.blocked}`);
        assert.deepEqual(codes((await admin(ctx, 'GET', '/api/metrics/countries')).json), ['JP:4:1']);
        assert.deepEqual(codes((await admin(ctx, 'GET', '/api/metrics/countries?scope=workspace')).json), ['JP:3:1']);
        assert.deepEqual(codes(ctx.app.workspaces.get(ws.id).metrics.countries('1h')), ['BR:1:0']);
        // The snapshot itself stays as before (no country counts in the worker list).
        const w = (await admin(ctx, 'GET', '/api/v1/workers')).json.workers.find((x) => x.slot === 2);
        assert.equal(w.requests, 4);
        assert.equal('countries' in w, false);
    } finally {
        await ctx.close();
        await up.close();
    }
});

function fakeRole(role, slot) {
    let handler = null;
    const sent = [];
    return { role, slot, sent, send: (m) => sent.push(m), onMessage: (fn) => (handler = fn), deliver: (m) => handler(m) };
}
