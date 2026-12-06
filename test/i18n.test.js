'use strict';

const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { t, has, loadLocale, setLocale, getLocale, dictionary, LOCALES } = require('../src/i18n');
const { startApp, admin, request } = require('./helpers');

// Every string of a locale as [key, value].
function entries(node, prefix = '', out = []) {
    for (const [k, v] of Object.entries(node)) {
        const key = prefix ? `${prefix}.${k}` : k;
        if (v && typeof v === 'object') entries(v, key, out);
        else out.push([key, v]);
    }
    return out;
}
const placeholders = (s) => [...String(s).matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort();

after(() => setLocale('tr'));

test('t() resolves nested keys and fills variables', () => {
    assert.equal(t('errors.ipInvalid', { ip: '1.2.3.4' }), 'Geçersiz IP adresi: 1.2.3.4');
});

test('t() returns the key for a missing string so gaps are visible', () => {
    assert.equal(t('does.not.exist'), 'does.not.exist');
    assert.equal(has('does.not.exist'), false);
    assert.equal(t('does.not.exist', {}, 'en'), 'does.not.exist');
});

test('tr.json is valid and every value is a non-empty string', () => {
    for (const [key, v] of entries(loadLocale('tr'))) assert.ok(typeof v === 'string' && v.length > 0, `empty string at ${key}`);
});

// A key added to tr.json must be translated too: same key set, same
// {{placeholders}} per key, no empty strings, in every locale.
for (const locale of LOCALES.filter((l) => l !== 'tr')) {
    test(`${locale}.json has exactly the keys and placeholders of tr.json`, () => {
        const tr = new Map(entries(loadLocale('tr')));
        const other = new Map(entries(JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', `${locale}.json`), 'utf8'))));
        const missing = [...tr.keys()].filter((k) => !other.has(k));
        const extra = [...other.keys()].filter((k) => !tr.has(k));
        assert.deepEqual(missing, [], `keys missing in ${locale}.json`);
        assert.deepEqual(extra, [], `keys in ${locale}.json that tr.json does not have`);
        for (const [key, v] of other) {
            assert.ok(typeof v === 'string' && v.trim().length > 0, `empty string at ${key}`);
            assert.deepEqual(placeholders(v), placeholders(tr.get(key)), `placeholders differ at ${key}`);
        }
    });
}

test('setLocale() picks the default language of t(); unknown values fall back to Turkish', () => {
    assert.equal(setLocale('en'), 'en');
    assert.equal(t('errors.ipInvalid', { ip: '1.2.3.4' }), 'Invalid IP address: 1.2.3.4');
    assert.equal(t('errors.ipInvalid', { ip: '1.2.3.4' }, 'tr'), 'Geçersiz IP adresi: 1.2.3.4');
    assert.equal(setLocale('xx'), 'tr');
    assert.equal(getLocale(), 'tr');
    assert.equal(t('errors.ipInvalid', { ip: '1.2.3.4' }), 'Geçersiz IP adresi: 1.2.3.4');
});

test('a key missing in English falls back to Turkish, then to the key', () => {
    const en = loadLocale('en');
    const saved = en.errors.ipInvalid;
    delete en.errors.ipInvalid;
    try {
        assert.equal(t('errors.ipInvalid', { ip: '1.2.3.4' }, 'en'), 'Geçersiz IP adresi: 1.2.3.4');
        assert.equal(has('errors.ipInvalid', 'en'), true);
        assert.equal(dictionary('en').errors.ipInvalid, loadLocale('tr').errors.ipInvalid);
        assert.equal(dictionary('en').errors.ipRequired, en.errors.ipRequired);
    } finally {
        en.errors.ipInvalid = saved;
    }
});

test('the language setting is validated and sets the locale of the process', () => {
    const { createSettings, ValidationError } = require('../src/config/settings');
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-lang-'));
    try {
        const s = createSettings({ dataDir });
        s.load();
        assert.equal(s.get().language, 'tr');
        assert.throws(() => s.update({ language: 'de' }), ValidationError);
        assert.throws(() => s.update({ language: 1 }), ValidationError);
        s.update({ language: 'en' });
        assert.equal(getLocale(), 'en');
        assert.equal(JSON.parse(fs.readFileSync(path.join(dataDir, 'config.json'), 'utf8')).language, 'en');
        // A hand-edited unknown value is ignored, not fatal.
        fs.writeFileSync(path.join(dataDir, 'config.json'), JSON.stringify({ language: 'xx' }));
        s.load();
        assert.equal(s.get().language, 'tr');
        assert.equal(getLocale(), 'tr');
    } finally {
        setLocale('tr');
        fs.rmSync(dataDir, { recursive: true, force: true });
    }
});

test('language end to end: setting -> dashboard strings, <html lang> and API errors', async () => {
    const ctx = await startApp();
    try {
        const port = ctx.ports.dashboard;
        // Default: Turkish.
        let page = await request(port, { path: '/' });
        assert.match(page.text, /<html lang="tr"/);
        let strings = await request(port, { path: '/assets/locale.json' });
        assert.equal(strings.headers['content-language'], 'tr');
        assert.equal(strings.json.ui.titles.settings, 'Ayarlar');
        let err = await admin(ctx, 'POST', '/api/bans/add', { target: 'nope' });
        assert.equal(err.status, 400);
        assert.equal(err.json.error, loadLocale('tr').errors.ipRequired);

        // Switched to English from the settings API (what Ayarlar calls).
        assert.equal((await admin(ctx, 'POST', '/api/config', { language: 'en' })).status, 200);
        page = await request(port, { path: '/' });
        assert.match(page.text, /<html lang="en"/);
        assert.equal(page.headers['content-language'], 'en');
        strings = await request(port, { path: '/assets/locale.json' });
        assert.equal(strings.headers['content-language'], 'en');
        assert.equal(strings.json.ui.titles.settings, 'Settings');
        assert.equal(strings.json.ui.settings.language, 'Language');
        err = await admin(ctx, 'POST', '/api/bans/add', { target: 'nope' });
        assert.equal(err.status, 400);
        assert.equal(err.json.error, 'An IP address is required.');
        const bad = await admin(ctx, 'POST', '/api/config', { language: 'de' });
        assert.equal(bad.status, 400);
        assert.equal(bad.json.error, 'Invalid value: language');
        // The Turkish dictionary stays reachable as a file; English is
        // served only through locale.json.
        assert.equal((await request(port, { path: '/assets/tr.json' })).json.ui.titles.settings, 'Ayarlar');
        assert.equal((await request(port, { path: '/assets/en.json' })).status, 404);

        // And back.
        await admin(ctx, 'POST', '/api/config', { language: 'tr' });
        assert.equal((await request(port, { path: '/assets/locale.json' })).json.ui.titles.settings, 'Ayarlar');
    } finally {
        await ctx.close();
        setLocale('tr');
    }
});

test('the public status page follows the language', () => {
    const { createStatusPage } = require('../src/status/page');
    const { normalizeHost } = require('../src/config/vhosts');
    const p = createStatusPage({ getConfig: () => ({ statusPage: { enabled: true, host: 'status.test', routes: [] } }), stateOf: () => 'up', normalizeHost, now: () => 0 });
    const render = () => {
        let body = '';
        p.handle({ method: 'GET', url: '/' }, { writeHead() {}, end: (b) => (body = String(b)) });
        return body;
    };
    try {
        setLocale('en');
        const en = render();
        assert.match(en, /<html lang="en">/);
        assert.ok(en.includes(loadLocale('en').status.noRoutes));
        setLocale('tr');
        assert.match(render(), /<html lang="tr">/);
        // Uptime in the page's own number format.
        const up = createStatusPage({ getConfig: () => ({ statusPage: { enabled: true, host: 'status.test', routes: ['a.test'] } }), stateOf: () => 'up', normalizeHost, now: () => 0 });
        up.tick();
        const page = () => {
            let body = '';
            up.handle({ method: 'GET', url: '/' }, { writeHead() {}, end: (b) => (body = String(b)) });
            return body;
        };
        assert.ok(page().includes('%100,00'));
        setLocale('en');
        assert.ok(page().includes('100.00%'));
    } finally {
        setLocale('tr');
    }
});

test('the dashboard loads the configured dictionary and sets <html lang>', () => {
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    assert.match(js, /fetch\('\/assets\/locale\.json'/);
    assert.match(js, /document\.documentElement\.lang = lang/);
    assert.doesNotMatch(js, /Format\('tr|toLocale\w*Case\('tr/, 'number and date formats follow the language');
    assert.match(js, /saveConfig\(\{ language: language\.value \}\)/);
});

test('en.json is English: no Turkish letters outside the language names', () => {
    for (const [key, v] of entries(loadLocale('en'))) {
        if (key.startsWith('ui.settings.languages.')) continue;
        assert.doesNotMatch(v, /[\u00e7\u011f\u0131\u00f6\u015f\u00fc\u00c7\u011e\u0130\u00d6\u015e\u00dc]/, key);
    }
});

test('the CLI and setup.js speak the configured language from the first line', () => {
    const { execFileSync } = require('child_process');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dp-lang-'));
    const run = (file, args) => execFileSync(process.execPath, [path.join(__dirname, '..', file), ...args], { env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });
    try {
        fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ language: 'en' }));
        assert.equal(run('bin/dasiiproxy.js', ['--help']).trim(), loadLocale('en').cli.usage.trim());
        assert.equal(run('setup.js', ['--help']).trim(), loadLocale('en').setup.help.trim());
        // --language wins over the file, before the help is printed.
        assert.equal(run('setup.js', ['--language', 'tr', '--help']).trim(), loadLocale('tr').setup.help.trim());
        fs.writeFileSync(path.join(dir, 'config.json'), '{ broken');
        assert.equal(run('bin/dasiiproxy.js', ['--help']).trim(), loadLocale('tr').cli.usage.trim());
        assert.throws(() => run('setup.js', ['--language', 'de', '--help']), (e) => e.status === 1 && /tr, en/.test(e.stdout));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
        setLocale('tr');
    }
});
