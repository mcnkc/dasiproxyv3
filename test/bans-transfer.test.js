'use strict';

// Bulk ban export and import: the file formats (src/security/ban-transfer.js),
// the store batch (bans.js importEntries), the API, the CLI.
// Workspace scoping of the API is walked in test/leak.test.js.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const transfer = require('../src/security/ban-transfer');
const { createBanStore } = require('../src/security/bans');
const { createLogger } = require('../src/logging/logger');
const { startApp, request, admin, makeDataDir } = require('./helpers');
const { IMPORT_BODY_BYTES } = require('../src/admin/ban-transfer-handlers');
const { DasiiClient } = require('../sdk/dasiiproxy');

const NOW = Date.UTC(2026, 0, 15, 12, 0, 0);
const HOUR = 3600000;
const quiet = createLogger({ silent: true });
const CLI = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
const runCli = (dir, args) => spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });

function tmpStore(now = () => NOW) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-bans-'));
    const store = createBanStore({ file: path.join(dir, 'blacklist.json'), log: quiet, now });
    return { dir, store, file: path.join(dir, 'blacklist.json') };
}

const SAMPLE = [
    { target: '203.0.113.7', reason: 'scanner', source: 'manual', createdAt: NOW - 2 * HOUR, expiresAt: null },
    { target: '198.51.100.0/24', reason: '=HYPERLINK("http://evil.example/","x")', source: 'rateLimit', createdAt: NOW - HOUR, expiresAt: NOW + HOUR },
    { target: '2001:db8::/48', reason: 'a, "quoted" reason', source: 'honeypot', createdAt: NOW - 30 * 60000, expiresAt: NOW + 2 * HOUR },
    { target: '192.0.2.9', reason: '+cmd|calc', source: 'score', createdAt: NOW - 10 * 60000, expiresAt: NOW + 10 * 60000 },
];

test('CSV cells: quoting and formula injection guard', () => {
    assert.equal(transfer.csvCell('plain'), 'plain');
    assert.equal(transfer.csvCell('a,b'), '"a,b"');
    assert.equal(transfer.csvCell('say "hi"'), '"say ""hi"""');
    assert.equal(transfer.csvCell('two\nlines'), '"two\nlines"');
    assert.equal(transfer.csvCell(' padded '), '" padded "');
    for (const bad of ['=1+1', '+1', '-1', '@SUM(A1)', '\tx', '\rx']) {
        const cell = transfer.csvCell(bad);
        assert.match(cell, /^"?'/, `${JSON.stringify(bad)} -> ${cell}`);
    }
    assert.equal(transfer.csvCell('=HYPERLINK("x")'), `"'=HYPERLINK(""x"")"`);
    assert.equal(transfer.csvCell(null), '');
});

test('CSV export: header, ISO times, BOM, guarded cells, expired bans left out', () => {
    const csv = transfer.exportCsv([...SAMPLE, { target: '192.0.2.200', reason: 'old', source: 'manual', createdAt: 0, expiresAt: NOW - 1 }], { now: NOW });
    assert.ok(csv.startsWith('﻿target,reason,source,created_at,expires_at\r\n'));
    assert.equal(csv.includes('192.0.2.200'), false);
    const lines = csv.slice(1).trim().split('\r\n');
    assert.equal(lines.length, 5);
    assert.equal(lines[1], `203.0.113.7,scanner,manual,${new Date(NOW - 2 * HOUR).toISOString()},`);
    // No data cell of the file starts with a formula character.
    for (const rec of transfer.parseCsv(csv.slice(1), 100)) for (const cell of rec.cells) assert.doesNotMatch(cell, /^[=+\-@\t\r]/, cell);
    assert.ok(csv.includes(`"'=HYPERLINK(""http://evil.example/"",""x"")"`));
    assert.ok(csv.includes(`'+cmd|calc`));
});

test('round trip: JSON and CSV exports import back to the same bans', () => {
    for (const format of ['json', 'csv']) {
        const text = format === 'csv' ? transfer.exportCsv(SAMPLE, { now: NOW }) : transfer.exportJson(SAMPLE, { now: NOW });
        const read = transfer.readImport(text);
        assert.equal(read.format, format);
        const plan = transfer.planImport(read.rows, [], { now: NOW });
        assert.deepEqual(plan.counts, { total: 4, added: 4, skipped: 0, invalid: 0, duplicates: 0, removed: 0 });
        const { store, dir } = tmpStore();
        try {
            store.importEntries(plan.entries);
            const byTarget = (a, z) => (a.target < z.target ? -1 : 1);
            assert.deepEqual(store.list().sort(byTarget), [...SAMPLE].sort(byTarget), format);
            assert.ok(store.isBanned('198.51.100.77'), 'imported range is enforced');
            assert.ok(store.isBanned('2001:db8:0:1::5'));
        } finally {
            fs.rmSync(dir, { recursive: true, force: true });
        }
    }
});

test('import rows: invalid rows reported, expired skipped, duplicates in the file and against current bans', () => {
    const csv = [
        'ip,expires_at,reason,extra',
        '203.0.113.1,,first,x',
        'not-an-ip,,bad,x',
        '203.0.113.0/33,,bad prefix,x',
        `203.0.113.2,${new Date(NOW - 1000).toISOString()},expired,x`,
        '203.0.113.1,,again,x',
        '203.0.113.3,tomorrow,bad time,x',
        '::ffff:203.0.113.4,,mapped,x',
        '198.51.100.1,,already banned,x',
        '',
        '"203.0.113.5",,"multi',
        'line reason",x',
    ].join('\n');
    const read = transfer.readImport(csv);
    const current = [{ target: '198.51.100.1', reason: 'old', source: 'manual', createdAt: 1, expiresAt: null }];
    const plan = transfer.planImport(read.rows, current, { now: NOW });
    assert.deepEqual(plan.counts, { total: 9, added: 3, skipped: 1, invalid: 3, duplicates: 2, removed: 0 });
    assert.deepEqual(plan.errors, [
        { row: 3, code: 'ban.import.target' },
        { row: 4, code: 'ban.import.target' },
        { row: 7, code: 'ban.import.expires' },
    ]);
    assert.deepEqual(plan.entries.map((e) => e.target), ['203.0.113.1', '203.0.113.4', '203.0.113.5']);
    assert.equal(plan.entries[2].reason, 'multi line reason');
    assert.equal(plan.entries[0].source, 'manual');
    assert.equal(plan.entries[0].createdAt, NOW);

    // JSON: bare v2 / v3 arrays (blacklist.json) and wrong field types.
    const json = JSON.stringify(['203.0.113.10', { target: '203.0.113.11', source: 'bad source!' }, { target: '203.0.113.12', reason: 42 }, 7, { target: '203.0.113.13', createdAt: NOW + HOUR, expiresAt: NOW + HOUR }]);
    const p2 = transfer.planImport(transfer.readImport(json).rows, [], { now: NOW });
    assert.deepEqual(p2.counts, { total: 5, added: 2, skipped: 0, invalid: 3, duplicates: 0, removed: 0 });
    assert.deepEqual(p2.errors.map((e) => [e.row, e.code]), [[2, 'ban.import.source'], [3, 'ban.import.reason'], [4, 'ban.import.row']]);
    assert.equal(p2.entries[1].createdAt, NOW, 'a creation time in the future is clamped to now');
});

test('import: replace mode counts what goes away; only the first 100 row errors are listed', () => {
    const current = [{ target: '203.0.113.1', expiresAt: null }, { target: '203.0.113.2', expiresAt: null }, { target: '203.0.113.3', expiresAt: NOW - 1 }];
    const plan = transfer.planImport(transfer.readImport('target\n203.0.113.1\n203.0.113.9\n').rows, current, { mode: 'replace', now: NOW });
    assert.deepEqual(plan.counts, { total: 2, added: 2, skipped: 0, invalid: 0, duplicates: 0, removed: 1 });
    assert.throws(() => transfer.planImport([], [], { mode: 'wipe' }), { code: 'ban.import.mode' });

    const many = transfer.readImport(['target', ...Array.from({ length: 150 }, (_, i) => `bad-${i}`)].join('\n'));
    const p = transfer.planImport(many.rows, [], { now: NOW });
    assert.equal(p.counts.invalid, 150);
    assert.equal(p.errors.length, transfer.MAX_ROW_ERRORS);
    assert.equal(p.errorsTruncated, true);
});

test('import limits and broken files', () => {
    const rows = (n) => ['target', ...Array.from({ length: n }, (_, i) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`)].join('\n');
    assert.equal(transfer.readImport(rows(transfer.MAX_IMPORT_ROWS)).rows.length, transfer.MAX_IMPORT_ROWS);
    assert.throws(() => transfer.readImport(rows(transfer.MAX_IMPORT_ROWS + 1)), { code: 'ban.import.tooManyRows', status: 413 });
    assert.throws(() => transfer.readImport(JSON.stringify(Array.from({ length: transfer.MAX_IMPORT_ROWS + 1 }, () => '10.0.0.1'))), { code: 'ban.import.tooManyRows' });
    assert.throws(() => transfer.readImport(`target\n${'x'.repeat(transfer.MAX_IMPORT_BYTES)}`), { code: 'ban.import.tooLarge', status: 413 });
    assert.throws(() => transfer.readImport('   \n'), { code: 'ban.import.empty' });
    assert.throws(() => transfer.readImport('reason,source\nx,y'), { code: 'ban.import.header' });
    assert.throws(() => transfer.readImport('target\n"203.0.113.1'), { code: 'ban.import.csv' });
    assert.throws(() => transfer.readImport('target\n"203.0.113.1"x'), { code: 'ban.import.csv' });
    assert.throws(() => transfer.readImport('{"bans": 5}'), { code: 'ban.import.json' });
    assert.throws(() => transfer.readImport('[1,'), { code: 'ban.import.json' });
    assert.throws(() => transfer.readImport('target\n1.2.3.4', 'xml'), { code: 'ban.import.format' });
    assert.throws(() => transfer.readImport(undefined), { code: 'ban.import.content' });
    // Every code has its Turkish text.
    for (const code of ['format', 'content', 'tooLarge', 'tooManyRows', 'empty', 'json', 'csv', 'header', 'mode', 'row', 'target', 'reason', 'source', 'created', 'expires']) {
        assert.notEqual(transfer.describe(`ban.import.${code}`), `errors.banImport.${code}`, code);
    }
});

test('store batch: one save, never shortens a live ban, extends it, replace drops the rest', async () => {
    const { store, dir, file } = tmpStore();
    try {
        store.ban('203.0.113.1', { reason: 'keep me', durationMs: HOUR });
        store.ban('203.0.113.2', { reason: 'short', durationMs: HOUR });
        const r = store.importEntries([
            { target: '203.0.113.1', reason: 'shorter', source: 'manual', createdAt: NOW, expiresAt: NOW + 60000 },
            { target: '203.0.113.2', reason: 'longer', source: 'manual', createdAt: NOW, expiresAt: null },
            { target: '10.0.0.0/8', reason: 'r', source: 'manual', createdAt: NOW, expiresAt: null },
        ]);
        assert.deepEqual(r, { added: 2, removed: [] });
        assert.equal(store.get('203.0.113.1').reason, 'keep me');
        assert.equal(store.get('203.0.113.1').expiresAt, NOW + HOUR);
        assert.equal(store.get('203.0.113.2').expiresAt, null, 'a longer ban in the file extends the live one');
        store.remove('203.0.113.2');
        assert.ok(store.isBanned('10.1.2.3'));
        await store.flush();
        assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).length, 2);
        const rep = store.importEntries([{ target: '10.0.0.0/8', reason: 'r', source: 'manual', createdAt: NOW, expiresAt: null }], { replace: true });
        assert.deepEqual(rep, { added: 1, removed: ['203.0.113.1'] });
        assert.equal(store.isBanned('203.0.113.1'), false);
        assert.ok(store.isBanned('10.9.9.9'));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('API: export, preview without change, import, audit, CSRF and token scope', async () => {
    const sent = [];
    const ctx = await startApp({
        config: { webhooks: [{ id: 'siem', url: 'https://siem.example.com/x' }] },
        appOptions: { healthChecks: false, webhookSend: (url, body, headers, done) => (sent.push(JSON.parse(body)), done(null, 200)) },
    });
    try {
        await admin(ctx, 'POST', '/api/bans/add', { target: '203.0.113.50', reason: '=cmd' });
        const exp = await admin(ctx, 'GET', '/api/bans/export?format=csv');
        assert.equal(exp.status, 200);
        assert.match(exp.headers['content-type'], /^text\/csv/);
        assert.match(exp.headers['content-disposition'], /^attachment; filename="dasiiproxy-bans-\d{4}-\d{2}-\d{2}\.csv"$/);
        assert.ok(exp.text.includes(`203.0.113.50,'=cmd,manual,`));
        const expJson = await admin(ctx, 'GET', '/api/bans/export');
        assert.equal(expJson.json.dasiiproxy, 'bans');
        assert.deepEqual(expJson.json.bans.map((b) => b.target), ['203.0.113.50']);
        assert.equal((await admin(ctx, 'GET', '/api/bans/export?format=xml')).status, 400);

        const content = 'target,reason,expires_at\n203.0.113.50,dup,\n203.0.113.51,new,\nbogus,bad,\n198.51.100.0/24,range,\n';
        const before = JSON.stringify((await admin(ctx, 'GET', '/api/bans')).json);
        const pre = await admin(ctx, 'POST', '/api/bans/import/preview', { content });
        assert.equal(pre.status, 200, pre.text);
        assert.deepEqual([pre.json.dryRun, pre.json.format, pre.json.total, pre.json.added, pre.json.duplicates, pre.json.invalid, pre.json.skipped], [true, 'csv', 4, 2, 1, 1, 0]);
        assert.equal(pre.json.errors[0].row, 4);
        assert.ok(pre.json.errors[0].message.length > 5);
        assert.equal(JSON.stringify((await admin(ctx, 'GET', '/api/bans')).json), before, 'the preview changed the ban list');

        // A session needs the CSRF token like every other write.
        const noCsrf = await request(ctx.ports.dashboard, { method: 'POST', path: '/api/bans/import', headers: { cookie: ctx.authHeaders.cookie }, body: { content } });
        assert.equal(noCsrf.status, 403);
        assert.equal(noCsrf.json.code, 'csrf');

        const done = await admin(ctx, 'POST', '/api/bans/import', { content });
        assert.equal(done.status, 200, done.text);
        assert.deepEqual([done.json.dryRun, done.json.added, done.json.removed], [false, 2, 0]);
        const targets = (await admin(ctx, 'GET', '/api/bans')).json.map((b) => b.target).sort();
        assert.deepEqual(targets, ['198.51.100.0/24', '203.0.113.50', '203.0.113.51']);

        // One audit entry with the outcome (never the file), one webhook, no ban.created per row.
        const entry = (await admin(ctx, 'GET', '/api/audit')).json.find((e) => e.event === 'ban.imported');
        assert.deepEqual(entry.detail, { mode: 'merge', format: 'csv', total: 4, added: 2, removed: 0, skipped: 0, invalid: 1, duplicates: 1 });
        assert.equal((await admin(ctx, 'GET', '/api/audit')).json.filter((e) => e.event === 'ban.imported').length, 1, 'the preview was audited');
        assert.deepEqual(sent.map((s) => s.event).filter((e) => e.startsWith('ban.')), ['ban.created', 'ban.imported']);

        // Replace: the file becomes the list.
        const rep = await admin(ctx, 'POST', '/api/bans/import', { content: JSON.stringify(['192.0.2.1']), mode: 'replace' });
        assert.deepEqual([rep.json.format, rep.json.added, rep.json.removed], ['json', 1, 3]);
        assert.deepEqual((await admin(ctx, 'GET', '/api/bans')).json.map((b) => b.target), ['192.0.2.1']);

        // Bad requests.
        assert.equal((await admin(ctx, 'POST', '/api/bans/import', {})).json.code, 'ban.import.content');
        assert.equal((await admin(ctx, 'POST', '/api/bans/import', { content, mode: 'wipe' })).json.code, 'ban.import.mode');
        const big = await admin(ctx, 'POST', '/api/bans/import/preview', { content: `target\n${'1'.repeat(transfer.MAX_IMPORT_BYTES)}` });
        assert.deepEqual([big.status, big.json.code], [413, 'ban.import.tooLarge']);
        const huge = await admin(ctx, 'POST', '/api/bans/import/preview', { content: 'x'.repeat(IMPORT_BODY_BYTES + 1024) });
        assert.equal(huge.status, 413);

        // Tokens: a read token may export but not import; bans:write may import.
        const readTok = (await admin(ctx, 'POST', '/api/v1/tokens', { name: 'ro', scopes: ['read'] })).json.token;
        const banTok = (await admin(ctx, 'POST', '/api/v1/tokens', { name: 'bans', scopes: ['bans:write'] })).json.token;
        const bearer = (tok, method, p, body) => request(ctx.ports.dashboard, { method, path: p, headers: { authorization: `Bearer ${tok}` }, body });
        assert.equal((await bearer(readTok, 'GET', '/api/bans/export?format=csv')).status, 200);
        assert.equal((await bearer(readTok, 'POST', '/api/bans/import', { content: 'target\n192.0.2.2' })).status, 403);
        assert.equal((await bearer(banTok, 'POST', '/api/bans/import', { content: 'target\n192.0.2.2' })).status, 200);
        assert.ok((await admin(ctx, 'GET', '/api/bans')).json.some((b) => b.target === '192.0.2.2'));

        // The SDK wraps the same endpoints.
        const sdk = new DasiiClient({ baseUrl: `http://127.0.0.1:${ctx.ports.dashboard}`, token: banTok });
        assert.equal((await sdk.bans.previewImport('target\n192.0.2.3', { format: 'csv' })).added, 1);
        assert.equal((await sdk.bans.import('["192.0.2.3"]')).added, 1);
        const sdkRead = new DasiiClient({ baseUrl: `http://127.0.0.1:${ctx.ports.dashboard}`, token: readTok });
        assert.ok((await sdkRead.bans.exportJson()).bans.some((b) => b.target === '192.0.2.3'));
    } finally {
        await ctx.close();
    }
});

test('CLI: bans export to stdout and file, import --dry-run changes nothing, import, bad file', () => {
    const now = Date.now();
    const dir = makeDataDir({ blacklist: [{ target: '203.0.113.60', reason: '@evil', source: 'manual', createdAt: now - 1000, expiresAt: null }] });
    try {
        const csv = runCli(dir, ['bans', 'export', '--format', 'csv']);
        assert.equal(csv.status, 0, csv.stderr);
        assert.ok(csv.stdout.startsWith('﻿target,reason,source,created_at,expires_at'));
        assert.ok(csv.stdout.includes("203.0.113.60,'@evil,manual"));
        const out = path.join(dir, 'export.json');
        const js = runCli(dir, ['bans', 'export', '--out', out]);
        assert.equal(js.status, 0, js.stderr);
        assert.match(js.stdout, /1 yasak/);
        assert.equal(JSON.parse(fs.readFileSync(out, 'utf8')).bans[0].reason, '@evil');

        const file = path.join(dir, 'in.csv');
        fs.writeFileSync(file, 'target,reason\n203.0.113.60,dup\n203.0.113.61,new\nnope,bad\n');
        const before = fs.readFileSync(path.join(dir, 'blacklist.json'), 'utf8');
        const dry = runCli(dir, ['bans', 'import', file, '--dry-run']);
        assert.equal(dry.status, 2, dry.stderr);
        assert.match(dry.stdout, /1 eklenecek, 1 yinelenen, 0 süresi dolmuş, 1 geçersiz/);
        assert.match(dry.stdout, /satır 4:/);
        assert.equal(fs.readFileSync(path.join(dir, 'blacklist.json'), 'utf8'), before, '--dry-run wrote the ban file');

        // Exit 2: imported, but some rows were invalid.
        const real = runCli(dir, ['bans', 'import', file]);
        assert.equal(real.status, 2, real.stderr);
        assert.match(real.stdout, /1 eklendi/);
        const stored = JSON.parse(fs.readFileSync(path.join(dir, 'blacklist.json'), 'utf8')).map((b) => b.target).sort();
        assert.deepEqual(stored, ['203.0.113.60', '203.0.113.61']);

        // Round trip through the CLI: export, replace with it, same list.
        const rt = runCli(dir, ['bans', 'import', out, '--replace']);
        assert.equal(rt.status, 0, rt.stderr);
        assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, 'blacklist.json'), 'utf8')).map((b) => b.target), ['203.0.113.60']);

        fs.writeFileSync(file, 'reason\nx\n');
        const bad = runCli(dir, ['bans', 'import', file]);
        assert.equal(bad.status, 1);
        assert.match(bad.stderr, /target/);
        const missing = runCli(dir, ['bans', 'import', path.join(dir, 'nope.csv')]);
        assert.equal(missing.status, 1);
        assert.match(missing.stderr, /okunamad/);
        assert.equal(runCli(dir, ['bans', 'export', '--format', 'xml']).status, 1);
        assert.equal(runCli(dir, ['bans']).status, 1);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('review fixes: full-size round trip, unsafe replace, wide ranges, loopback, sources, times', async () => {
    // An export of MAX_IMPORT_ROWS bans can be imported again, in both formats.
    const list = Array.from({ length: transfer.MAX_IMPORT_ROWS }, (_, i) => ({
        target: `10.${i >> 8}.${i & 255}.1`,
        reason: 'rate limit exceeded on /api/login',
        source: 'rateLimit',
        createdAt: NOW - HOUR,
        expiresAt: NOW + 24 * HOUR,
    }));
    for (const text of [transfer.exportJson(list, { now: NOW }), transfer.exportCsv(list, { now: NOW })]) {
        const plan = transfer.planImport(transfer.readImport(text).rows, [], { now: NOW });
        assert.equal(plan.counts.added, transfer.MAX_IMPORT_ROWS);
    }
    // A replace that would empty the list from a broken file is marked unsafe.
    const current = [{ target: '203.0.113.9', reason: 'x', source: 'manual', createdAt: NOW, expiresAt: null }];
    assert.equal(transfer.planImport(transfer.readImport('target\n999.1.1.1').rows, current, { mode: 'replace', now: NOW }).unsafe, true);
    assert.equal(transfer.planImport(transfer.readImport('target\n192.0.2.1\nbad').rows, current, { mode: 'replace', now: NOW }).unsafe, true);
    assert.equal(transfer.planImport(transfer.readImport('target\n192.0.2.1').rows, current, { mode: 'replace', now: NOW }).unsafe, false);
    // Targets that would take every site down, and foreign sources.
    for (const [target, code] of [['0.0.0.0/0', 'rangeTooWide'], ['::/0', 'rangeTooWide'], ['10.0.0.0/7', 'rangeTooWide'], ['127.0.0.1', 'loopback'], ['::1', 'loopback']]) {
        assert.deepEqual(transfer.checkRow({ target }, NOW), { error: `ban.import.${code}` }, target);
    }
    assert.ok(transfer.checkRow({ target: '10.0.0.0/8' }, NOW).entry);
    assert.deepEqual(transfer.checkRow({ target: '192.0.2.1', source: 'cloudflare' }, NOW), { error: 'ban.import.source' });
    // Epoch seconds and zone-less times.
    assert.equal(transfer.checkRow({ target: '192.0.2.1', expiresAt: 1999999999 }, NOW).entry.expiresAt, 1999999999000);
    assert.equal(transfer.checkRow({ target: '192.0.2.1', expiresAt: '2030-01-01T00:00' }, NOW).entry.expiresAt, Date.UTC(2030, 0, 1));
    assert.equal(transfer.checkRow({ target: '192.0.2.1', expiresAt: '2030-01-01 03:00+03:00' }, NOW).entry.expiresAt, Date.UTC(2030, 0, 1));
    // Merge: a longer ban in the file extends a live one, a shorter one is a duplicate.
    const live = [{ target: '192.0.2.5', reason: 'x', source: 'manual', createdAt: NOW, expiresAt: NOW + HOUR }];
    assert.equal(transfer.planImport([{ row: 1, value: { target: '192.0.2.5' } }], live, { now: NOW }).counts.added, 1);
    assert.equal(transfer.planImport([{ row: 1, value: { target: '192.0.2.5', expiresAt: NOW + 60000 } }], live, { now: NOW }).counts.duplicates, 1);
    // Duplicate header columns, guarded values round trip.
    assert.throws(() => transfer.readImport('ip,target\n1.2.3.4,5.6.7.8'), { code: 'ban.import.header' });
    const csv = transfer.exportCsv([{ target: '192.0.2.7', reason: "'=x", source: 'manual', createdAt: NOW, expiresAt: null }], { now: NOW });
    assert.equal(transfer.planImport(transfer.readImport(csv).rows, [], { now: NOW }).entries[0].reason, "'=x");

    // API and CLI refuse an unsafe replace unless forced.
    const ctx = await startApp({ appOptions: { healthChecks: false } });
    try {
        await admin(ctx, 'POST', '/api/bans/add', { target: '203.0.113.70' });
        const pre = await admin(ctx, 'POST', '/api/bans/import/preview', { content: 'target\nbogus', mode: 'replace' });
        assert.deepEqual([pre.json.unsafe, pre.json.removed], [true, 1]);
        const refused = await admin(ctx, 'POST', '/api/bans/import', { content: 'target\nbogus', mode: 'replace' });
        assert.deepEqual([refused.status, refused.json.code], [409, 'ban.import.replaceUnsafe']);
        assert.ok((await admin(ctx, 'GET', '/api/bans')).json.some((b) => b.target === '203.0.113.70'));
        const forced = await admin(ctx, 'POST', '/api/bans/import', { content: 'target\nbogus', mode: 'replace', force: true });
        assert.deepEqual([forced.status, forced.json.removed], [200, 1]);
    } finally {
        await ctx.close();
    }
    const dir = makeDataDir({ blacklist: [{ target: '203.0.113.80', reason: 'x', source: 'manual', createdAt: Date.now(), expiresAt: null }] });
    try {
        const file = path.join(dir, 'bad.csv');
        fs.writeFileSync(file, 'target\nnope\n');
        const r = runCli(dir, ['bans', 'import', file, '--replace']);
        assert.equal(r.status, 1);
        assert.match(r.stderr, /--force/);
        assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'blacklist.json'), 'utf8')).length, 1);
        const stdin = spawnSync(process.execPath, [CLI, 'bans', 'import', '-'], { env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8', input: 'target\n192.0.2.90\n' });
        assert.equal(stdin.status, 0, stdin.stderr);
        fs.writeFileSync(file, Buffer.from('\ufefftarget\n', 'utf16le'));
        assert.match(runCli(dir, ['bans', 'import', file]).stderr, /UTF-16/);
        // Larger than the cap: refused from the bytes read, nothing imported.
        fs.writeFileSync(file, 'target\n' + '192.0.2.1\n'.repeat(Math.ceil(transfer.MAX_IMPORT_BYTES / 10) + 1));
        const big = runCli(dir, ['bans', 'import', file]);
        assert.equal(big.status, 1);
        assert.match(big.stderr + big.stdout, /MiB/);
        // Exactly at the cap still reads (the size check is not off by one).
        fs.writeFileSync(file, 'target\n192.0.2.91\n'.padEnd(transfer.MAX_IMPORT_BYTES, ' '));
        assert.doesNotMatch(runCli(dir, ['bans', 'import', file, '--dry-run']).stderr, /MiB/);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
