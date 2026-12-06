'use strict';

// Cloudflare DNS adapter against a local mock of the v4 API (tests only).
// The mock implements just what the adapter uses: list by name, create,
// patch content, delete, and bearer-token checks.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const { createCloudflareClient, COMMENT } = require('../src/integrations/cloudflare');
const { createLogger } = require('../src/logging/logger');
const { startApp, admin, request } = require('./helpers');

const ZONE = 'a'.repeat(32);
const TOKEN = 'test-token-0123456789abcdef';
const id = (n) => String(n).padStart(32, '0');

// failOn(method, url, body) -> true answers 500. looseList: a name lookup
// returns every record (to prove the adapter filters by name itself).
async function mockCloudflare({ failOn, looseList = false } = {}) {
    const records = [];
    const calls = [];
    let next = 1;
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
            const url = new URL(req.url, 'http://x');
            calls.push(`${req.method} ${url.pathname}`);
            const send = (status, obj) => {
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(obj));
            };
            if (req.headers.authorization !== `Bearer ${TOKEN}`) return send(403, { success: false, errors: [{ code: 9109 }] });
            if (failOn && failOn(req.method, url, body)) return send(500, { success: false });
            const prefix = `/client/v4/zones/${ZONE}/dns_records`;
            if (!url.pathname.startsWith(prefix)) return send(404, { success: false });
            const recId = url.pathname.slice(prefix.length + 1);
            if (req.method === 'GET') return send(200, { success: true, result: looseList ? records : records.filter((r) => r.name === url.searchParams.get('name')) });
            if (req.method === 'POST') {
                const rec = { id: id(next++), ...JSON.parse(body) };
                records.push(rec);
                return send(200, { success: true, result: rec });
            }
            const rec = records.find((r) => r.id === recId);
            if (!rec) return send(404, { success: false });
            if (req.method === 'PATCH') {
                Object.assign(rec, JSON.parse(body));
                return send(200, { success: true, result: rec });
            }
            if (req.method === 'DELETE') {
                records.splice(records.indexOf(rec), 1);
                return send(200, { success: true, result: { id: recId } });
            }
            return send(405, { success: false });
        });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return { records, calls, baseUrl: `http://127.0.0.1:${server.address().port}/client/v4`, close: () => new Promise((r) => server.close(r)) };
}

const log = createLogger({ silent: true });
const config = (extra = {}) => ({ enableCloudflare: true, cfApiToken: TOKEN, cfZoneId: ZONE, serverPublicIp: '203.0.113.10', ...extra });

test('create, keep, update and delete records dasiiproxy owns', async () => {
    const cf = await mockCloudflare();
    let c = config({ serverPublicIpv6: '2001:db8::10' });
    const client = createCloudflareClient({ getConfig: () => c, log, baseUrl: cf.baseUrl });
    try {
        assert.deepEqual((await client.ensureRecords('a.test')).map((r) => `${r.type}:${r.action}`), ['A:created', 'AAAA:created']);
        assert.equal(cf.records.length, 2);
        assert.ok(cf.records.every((r) => r.proxied === true && r.comment === COMMENT));
        // Same state again: nothing changes, nothing is duplicated.
        assert.deepEqual((await client.ensureRecords('a.test')).map((r) => r.action), ['kept', 'kept']);
        assert.equal(cf.records.length, 2);
        // The server IP changed: the owned record is updated in place.
        c = config({ serverPublicIp: '203.0.113.99' });
        assert.deepEqual((await client.ensureRecords('a.test')).map((r) => `${r.type}:${r.action}`), ['A:updated']);
        assert.equal(cf.records.find((r) => r.type === 'A').content, '203.0.113.99');
        assert.deepEqual((await client.deleteRecords('a.test')).map((r) => r.action), ['deleted', 'deleted']);
        assert.equal(cf.records.length, 0);
    } finally {
        await cf.close();
    }
});

test('hand-made records are never changed or deleted', async () => {
    const cf = await mockCloudflare();
    cf.records.push({ id: id(900), type: 'A', name: 'own.test', content: '198.51.100.1', comment: 'made by hand' });
    cf.records.push({ id: id(901), type: 'CNAME', name: 'alias.test', content: 'x.example.net' });
    const client = createCloudflareClient({ getConfig: () => config(), log, baseUrl: cf.baseUrl });
    try {
        assert.deepEqual((await client.ensureRecords('own.test')).map((r) => r.action), ['foreign']);
        assert.deepEqual((await client.ensureRecords('alias.test')).map((r) => r.action), ['foreign']);
        assert.deepEqual((await client.deleteRecords('own.test')).map((r) => r.action), ['foreign']);
        assert.equal(cf.records.length, 2);
        assert.equal(cf.records[0].content, '198.51.100.1');
        assert.ok(!cf.calls.some((c) => /^(POST|PATCH|DELETE)/.test(c)));
    } finally {
        await cf.close();
    }
});

test('failures are reported, never thrown; disabled config makes no calls', async () => {
    const cf = await mockCloudflare({ failOn: (m) => m === 'POST' });
    try {
        const bad = createCloudflareClient({ getConfig: () => config({ cfApiToken: 'wrong-token' }), log, baseUrl: cf.baseUrl });
        assert.deepEqual(await bad.ensureRecords('a.test'), [{ type: '*', action: 'failed', status: 403 }]);
        const failing = createCloudflareClient({ getConfig: () => config(), log, baseUrl: cf.baseUrl });
        assert.deepEqual(await failing.ensureRecords('a.test'), [{ type: 'A', action: 'failed', status: 500 }]);
        const before = cf.calls.length;
        const off = createCloudflareClient({ getConfig: () => config({ enableCloudflare: false }), log, baseUrl: cf.baseUrl });
        assert.deepEqual(await off.ensureRecords('a.test'), []);
        assert.deepEqual(await off.deleteRecords('a.test'), []);
        assert.equal(cf.calls.length, before);
        const down = createCloudflareClient({ getConfig: () => config(), log, baseUrl: 'http://127.0.0.1:1/client/v4', timeoutMs: 500 });
        assert.deepEqual(await down.ensureRecords('a.test'), [{ type: '*', action: 'failed', status: 0 }]);
    } finally {
        await cf.close();
    }
});

// Catch-all domains: the "*.<domain>" wildcard record.

const writes = (cf) => cf.calls.filter((c) => /^(POST|PATCH|DELETE)/.test(c));
const names = (cf) => cf.records.map((r) => `${r.type} ${r.name}`).sort();

test('catch-all: the wildcard record is created like the domain record, kept on a re-run, and cleaned up', async () => {
    const cf = await mockCloudflare();
    const client = createCloudflareClient({ getConfig: () => config({ serverPublicIpv6: '2001:db8::10' }), log, baseUrl: cf.baseUrl });
    try {
        const made = await client.ensureRecords('site.test', { catchAll: true });
        assert.deepEqual(made.map((r) => `${r.type}:${r.action}:${Boolean(r.wildcard)}`), ['A:created:false', 'AAAA:created:false', 'A:created:true', 'AAAA:created:true']);
        assert.deepEqual(names(cf), ['A *.site.test', 'A site.test', 'AAAA *.site.test', 'AAAA site.test']);
        // Same type, target and proxy setting as the domain's own records, and marked as dasiiproxy's.
        for (const type of ['A', 'AAAA']) {
            const apex = cf.records.find((r) => r.type === type && r.name === 'site.test');
            const wild = cf.records.find((r) => r.type === type && r.name === '*.site.test');
            assert.deepEqual([wild.content, wild.proxied, wild.comment], [apex.content, apex.proxied, COMMENT]);
        }
        // Idempotent: a second run writes nothing and duplicates nothing.
        const before = writes(cf).length;
        assert.deepEqual((await client.ensureRecords('site.test', { catchAll: true })).map((r) => r.action), ['kept', 'kept', 'kept', 'kept']);
        assert.deepEqual((await client.ensureWildcard('site.test')).map((r) => r.action), ['kept', 'kept']);
        assert.equal(writes(cf).length, before);
        assert.equal(cf.records.length, 4);
        // Status lists the wildcard next to the route's own records.
        const st = await client.dnsStatus('site.test', { catchAll: true });
        assert.equal(st.state, 'ok');
        assert.deepEqual([st.wildcard.name, st.wildcard.state, st.wildcard.records.length], ['*.site.test', 'ok', 2]);
        assert.equal((await client.dnsStatus('site.test')).wildcard, undefined);
        // Catch-all off: only the wildcard goes.
        assert.deepEqual((await client.deleteWildcard('site.test')).map((r) => `${r.action}:${r.wildcard}`), ['deleted:true', 'deleted:true']);
        assert.deepEqual(names(cf), ['A site.test', 'AAAA site.test']);
        assert.equal((await client.dnsStatus('site.test', { catchAll: true })).wildcard.state, 'missing');
        // On again, then the route is deleted: domain and wildcard records both go.
        assert.deepEqual((await client.ensureWildcard('site.test')).map((r) => r.action), ['created', 'created']);
        assert.deepEqual((await client.deleteRecords('site.test')).map((r) => `${r.type}:${r.action}:${Boolean(r.wildcard)}`), ['A:deleted:false', 'AAAA:deleted:false', 'A:deleted:true', 'AAAA:deleted:true']);
        assert.equal(cf.records.length, 0);
        // Without catchAll nothing is done for the wildcard.
        assert.deepEqual((await client.ensureRecords('plain.test')).map((r) => r.wildcard), [undefined, undefined]);
        assert.ok(!cf.records.some((r) => r.name.startsWith('*.')));
    } finally {
        await cf.close();
    }
});

test('catch-all: a wildcard record made by hand is never changed or deleted', async () => {
    const cf = await mockCloudflare();
    cf.records.push({ id: id(900), type: 'A', name: '*.own.test', content: '198.51.100.7', proxied: false, comment: 'mail catch-all, by hand' });
    cf.records.push({ id: id(901), type: 'CNAME', name: '*.alias.test', content: 'elsewhere.example.net' });
    const client = createCloudflareClient({ getConfig: () => config(), log, baseUrl: cf.baseUrl });
    try {
        const made = await client.ensureRecords('own.test', { catchAll: true });
        assert.deepEqual(made.map((r) => `${r.action}:${Boolean(r.wildcard)}`), ['created:false', 'foreign:true']);
        assert.deepEqual((await client.ensureWildcard('alias.test')).map((r) => r.action), ['foreign']);
        const st = await client.dnsStatus('own.test', { catchAll: true });
        assert.deepEqual([st.state, st.wildcard.state], ['ok', 'foreign']);
        // Toggle off and route removal leave it alone.
        assert.deepEqual((await client.deleteWildcard('own.test')).map((r) => r.action), ['foreign']);
        assert.deepEqual((await client.deleteRecords('own.test')).map((r) => `${r.action}:${Boolean(r.wildcard)}`), ['deleted:false', 'foreign:true']);
        assert.deepEqual((await client.deleteRecords('alias.test')).map((r) => r.action), ['foreign']);
        assert.deepEqual(names(cf), ['A *.own.test', 'CNAME *.alias.test']);
        const hand = cf.records.find((r) => r.name === '*.own.test');
        assert.deepEqual([hand.content, hand.proxied, hand.comment], ['198.51.100.7', false, 'mail catch-all, by hand']);
        assert.ok(!cf.calls.some((c) => c.endsWith(id(900)) || c.endsWith(id(901))), 'a hand-made record was written to');
    } finally {
        await cf.close();
    }
});

test('catch-all: a wildcard lookup only acts on the wildcard name, even if the API answers with more', async () => {
    const cf = await mockCloudflare({ looseList: true });
    // dasiiproxy's own record of a real subdomain, returned for every lookup by this mock.
    cf.records.push({ id: id(800), type: 'A', name: 'shop.loose.test', content: '198.51.100.8', proxied: true, comment: COMMENT });
    const client = createCloudflareClient({ getConfig: () => config(), log, baseUrl: cf.baseUrl });
    try {
        assert.deepEqual((await client.ensureWildcard('loose.test')).map((r) => r.action), ['created']);
        assert.deepEqual((await client.deleteWildcard('loose.test')).map((r) => r.action), ['deleted']);
        assert.deepEqual(names(cf), ['A shop.loose.test']);
        assert.equal(cf.records[0].content, '198.51.100.8');
    } finally {
        await cf.close();
    }
});

test('catch-all: wildcard failures are reported per name, never thrown; disabled config makes no calls', async () => {
    const wildPost = (m, body) => m === 'POST' && JSON.parse(body).name.startsWith('*.');
    const cf = await mockCloudflare({ failOn: (m, url, body) => wildPost(m, body) || (m === 'GET' && url.searchParams.get('name') === '*.listfail.test') });
    try {
        const client = createCloudflareClient({ getConfig: () => config(), log, baseUrl: cf.baseUrl });
        // The domain record is made; the wildcard create fails and says so.
        assert.deepEqual(await client.ensureRecords('a.test', { catchAll: true }), [
            { type: 'A', action: 'created', status: 200 },
            { type: 'A', action: 'failed', status: 500, wildcard: true },
        ]);
        assert.deepEqual(await client.ensureWildcard('listfail.test'), [{ type: '*', action: 'failed', status: 500, wildcard: true }]);
        assert.deepEqual(await client.deleteWildcard('listfail.test'), [{ type: '*', action: 'failed', status: 500, wildcard: true }]);
        const st = await client.dnsStatus('listfail.test', { catchAll: true });
        assert.deepEqual([st.wildcard.state, st.wildcard.status], ['failed', 500]);
        const before = cf.calls.length;
        const off = createCloudflareClient({ getConfig: () => config({ enableCloudflare: false }), log, baseUrl: cf.baseUrl });
        assert.deepEqual(await off.ensureRecords('a.test', { catchAll: true }), []);
        assert.deepEqual(await off.ensureWildcard('a.test'), []);
        assert.deepEqual(await off.deleteWildcard('a.test'), []);
        assert.equal((await off.dnsStatus('a.test', { catchAll: true })).state, 'off');
        assert.equal(cf.calls.length, before);
        const down = createCloudflareClient({ getConfig: () => config(), log, baseUrl: 'http://127.0.0.1:1/client/v4', timeoutMs: 500 });
        assert.deepEqual(await down.ensureWildcard('a.test'), [{ type: '*', action: 'failed', status: 0, wildcard: true }]);
        assert.deepEqual(await down.deleteWildcard('a.test'), [{ type: '*', action: 'failed', status: 0, wildcard: true }]);
    } finally {
        await cf.close();
    }
});

test('API: switching catch-all creates and removes the wildcard; route removal cleans it; DNS status shows it', async () => {
    const cf = await mockCloudflare();
    const ctx = await startApp({
        config: config(),
        vhosts: { 'site.test': '3000', 'kept.test': '3001' },
        appOptions: { healthChecks: false, cloudflareBaseUrl: cf.baseUrl },
    });
    const until = async (fn, what) => {
        for (let i = 0; i < 100 && !fn(); i++) await new Promise((r) => setTimeout(r, 20));
        assert.ok(fn(), what);
    };
    const has = (name) => cf.records.some((r) => r.name === name);
    try {
        // A hand-made wildcard of another domain must survive everything below.
        cf.records.push({ id: id(700), type: 'A', name: '*.kept.test', content: '198.51.100.9', comment: 'by hand' });
        const on = await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'site.test', catchAll: true });
        assert.equal(on.status, 200, on.text);
        await until(() => has('*.site.test'), 'wildcard created when catch-all is turned on');
        const wild = cf.records.find((r) => r.name === '*.site.test');
        assert.deepEqual([wild.type, wild.content, wild.proxied, wild.comment], ['A', '203.0.113.10', true, COMMENT]);
        // The status list shows the wildcard of a catch-all route only.
        const dns = (await admin(ctx, 'GET', '/api/v1/cloudflare/dns')).json.routes;
        const site = dns.find((r) => r.domain === 'site.test');
        assert.deepEqual([site.wildcard.name, site.wildcard.state], ['*.site.test', 'ok']);
        assert.equal(dns.find((r) => r.domain === 'kept.test').wildcard, undefined);
        // Sync of a catch-all route fixes the wildcard too.
        cf.records.splice(cf.records.indexOf(wild), 1);
        const fix = await admin(ctx, 'POST', '/api/v1/cloudflare/dns/sync', { domain: 'site.test' });
        assert.equal(fix.status, 200, fix.text);
        assert.ok(fix.json.result.some((r) => r.wildcard && r.action === 'created'));
        assert.equal(fix.json.status.wildcard.state, 'ok');
        // Saving the route again (dashboard dialog) puts a missing wildcard back.
        cf.records.splice(cf.records.findIndex((r) => r.name === '*.site.test'), 1);
        assert.equal((await admin(ctx, 'POST', '/api/vhosts/add', { domain: 'site.test', port: '3000' })).status, 200);
        await until(() => has('*.site.test'), 'wildcard restored when a catch-all route is saved');
        // Catch-all off: the wildcard goes, the domain record stays.
        assert.equal((await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'site.test', catchAll: null })).status, 200);
        await until(() => !has('*.site.test'), 'wildcard removed when catch-all is turned off');
        assert.ok(has('site.test'));
        // A change that does not switch catch-all makes no Cloudflare call.
        const n = cf.calls.length;
        assert.equal((await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'site.test', compress: true })).status, 200);
        await new Promise((r) => setTimeout(r, 100));
        assert.equal(cf.calls.length, n);
        // A routes:write token may switch it (the target IP stays the admin's setting); a read token may not.
        const reader = (await admin(ctx, 'POST', '/api/v1/tokens', { name: 'ro', scopes: ['read'] })).json.token;
        const writer = (await admin(ctx, 'POST', '/api/v1/tokens', { name: 'rw', scopes: ['routes:write'] })).json.token;
        const bearer = (tok, body) => request(ctx.ports.dashboard, { method: 'POST', path: '/api/v1/routes/upstreams', headers: { authorization: `Bearer ${tok}` }, body });
        assert.equal((await bearer(reader, { domain: 'site.test', catchAll: true })).status, 403);
        await new Promise((r) => setTimeout(r, 100));
        assert.ok(!has('*.site.test'));
        assert.equal((await bearer(writer, { domain: 'site.test', catchAll: true })).status, 200);
        await until(() => has('*.site.test'), 'wildcard created for a routes:write token');
        assert.equal(cf.records.find((r) => r.name === '*.site.test').content, '203.0.113.10');
        // Route deleted: its records and its wildcard go; the hand-made wildcard of another domain stays.
        assert.equal((await admin(ctx, 'POST', '/api/vhosts/delete', { domain: 'Site.Test.' })).status, 200);
        await until(() => !has('*.site.test') && !has('site.test'), 'records of the deleted route removed');
        assert.ok(has('*.kept.test'));
        // A hand-made wildcard is reported, never touched, when its domain turns catch-all on and off.
        assert.equal((await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'kept.test', catchAll: true })).status, 200);
        const kept = (await admin(ctx, 'POST', '/api/v1/cloudflare/dns/sync', { domain: 'kept.test' })).json;
        assert.equal(kept.status.wildcard.state, 'foreign');
        assert.equal((await admin(ctx, 'POST', '/api/v1/routes/upstreams', { domain: 'kept.test', catchAll: null })).status, 200);
        await new Promise((r) => setTimeout(r, 150));
        assert.deepEqual(cf.records.filter((r) => r.name === '*.kept.test').map((r) => [r.content, r.comment]), [['198.51.100.9', 'by hand']]);
        assert.ok(!cf.calls.some((c) => c.endsWith(id(700))), 'the hand-made wildcard was written to');
    } finally {
        await ctx.close();
        await cf.close();
    }
});

test('a hand-made A record keeps dasiiproxy off the whole name, also with IPv6 configured', async () => {
    const cf = await mockCloudflare();
    cf.records.push({ id: id(910), type: 'A', name: '*.v6.test', content: '198.51.100.7', proxied: false, comment: 'by hand' });
    cf.records.push({ id: id(911), type: 'A', name: 'hand.test', content: '198.51.100.8', proxied: true });
    const client = createCloudflareClient({ getConfig: () => config({ serverPublicIpv6: '2001:db8::10' }), log, baseUrl: cf.baseUrl });
    try {
        assert.deepEqual((await client.ensureWildcard('v6.test')).map((r) => `${r.type}:${r.action}`), ['A:foreign', 'AAAA:foreign']);
        assert.deepEqual((await client.ensureRecords('hand.test')).map((r) => `${r.type}:${r.action}`), ['A:foreign', 'AAAA:foreign']);
        const st = await client.dnsStatus('v6.test', { catchAll: true });
        assert.equal(st.wildcard.state, 'foreign');
        assert.equal(cf.records.filter((r) => r.type === 'AAAA').length, 0, 'an AAAA was added next to a hand-made A');
    } finally {
        await cf.close();
    }
});

test('calls for one name run in order: a delete issued right after an ensure wins', async () => {
    // A slow list makes the ensure's create land late if the two overlapped.
    let slow = true;
    const cf = await mockCloudflare();
    const realBase = cf.baseUrl;
    const proxy = http.createServer((req, res) => {
        const go = () => {
            const up = http.request(realBase.replace('/client/v4', '') + req.url, { method: req.method, headers: req.headers }, (r) => {
                res.writeHead(r.statusCode, r.headers);
                r.pipe(res);
            });
            req.pipe(up);
        };
        if (slow && req.method === 'GET') {
            slow = false;
            setTimeout(go, 150);
        } else go();
    });
    await new Promise((r) => proxy.listen(0, '127.0.0.1', r));
    const client = createCloudflareClient({ getConfig: () => config(), log, baseUrl: `http://127.0.0.1:${proxy.address().port}/client/v4` });
    try {
        await Promise.all([client.ensureWildcard('race.test'), client.deleteWildcard('race.test')]);
        assert.equal(cf.records.filter((r) => r.name === '*.race.test').length, 0);
    } finally {
        await new Promise((r) => proxy.close(r));
        await cf.close();
    }
});
