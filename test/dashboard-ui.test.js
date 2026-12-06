'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startApp, request } = require('./helpers');

const ROOT = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'dashboard.html'), 'utf8');
const js = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.js'), 'utf8');

test('dashboard.html has no inline styles, scripts, event handlers or third-party URLs', () => {
    assert.doesNotMatch(html, /\sstyle\s*=/i, 'inline style attribute');
    assert.doesNotMatch(html, /<style[\s>]/i, 'inline style block');
    assert.doesNotMatch(html, /https?:\/\/(?!www\.w3\.org)/i, 'third-party URL');
    assert.match(html, /<html lang="tr"/);
    const scripts = html.match(/<script\b[^>]*>/gi) || [];
    for (const tag of scripts) assert.match(tag, /\ssrc="\/assets\//, `inline script: ${tag}`);
    assert.doesNotMatch(html, /<script\b[^>]*>[^<\s]/i, 'script tag with inline body');
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'inline event handler attribute');
    assert.doesNotMatch(html, /javascript:/i);
});

test('dashboard.js never writes HTML strings into the DOM', () => {
    for (const sink of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function']) {
        assert.equal(js.includes(sink), false, `forbidden sink in dashboard.js: ${sink}`);
    }
});

test('no CSS text-transform on Turkish UI text', () => {
    const css = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.css'), 'utf8');
    assert.doesNotMatch(css, /text-transform\s*:\s*(lowercase|uppercase)/);
});

test('every ui.* key used by dashboard.js exists in tr.json', () => {
    const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));
    const keys = new Set([...js.matchAll(/t\('(ui\.[a-zA-Z.]+)'/g)].map((m) => m[1]));
    assert.ok(keys.size > 20);
    for (const key of keys) {
        const v = key.split('.').reduce((n, k) => (n ? n[k] : undefined), dict);
        assert.equal(typeof v, 'string', `missing locale key ${key}`);
    }
});

let ctx;
before(async () => {
    ctx = await startApp();
});
after(async () => ctx.close());

test('the page is served with a strict script CSP and security headers', async () => {
    const res = await request(ctx.ports.dashboard, { path: '/' });
    assert.equal(res.status, 200);
    const csp = res.headers['content-security-policy'];
    const scriptSrc = csp.split(';').map((s) => s.trim()).find((s) => s.startsWith('script-src'));
    assert.equal(scriptSrc, "script-src 'self'");
    const styleSrc = csp.split(';').map((s) => s.trim()).find((s) => s.startsWith('style-src'));
    assert.equal(styleSrc, "style-src 'self'");
    // Only images may come from elsewhere (a user's own profile picture link,
    // https only); scripts, styles and connections stay same-origin.
    const directives = csp.split(';').map((s) => s.trim());
    assert.equal(directives.find((s) => s.startsWith('img-src')), "img-src 'self' https:");
    for (const d of directives.filter((s) => !s.startsWith('img-src'))) assert.doesNotMatch(d, /https?:/, `no third-party origins in ${d}`);
    assert.doesNotMatch(csp, /http:/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-frame-options'], 'DENY');
});

test('static assets are served; anything else is 404', async () => {
    for (const p of ['/assets/dashboard.js', '/assets/dashboard.css', '/assets/tr.json', '/assets/icon.svg']) {
        assert.equal((await request(ctx.ports.dashboard, { path: p })).status, 200, p);
    }
    for (const p of ['/assets/../config.json', '/config.json', '/secrets.json', '/classic', '/assets/x.js']) {
        assert.equal((await request(ctx.ports.dashboard, { path: p })).status, 404, p);
    }
});

// Found by scripts/ui-smoke.mjs in a real browser (v3.2 V0).
test('layers: the focus trap ignores SVG <use href> and never focuses a disabled control', () => {
    assert.doesNotMatch(js, /querySelectorAll\('button, \[href\]/, 'a bare [href] also matches <use href="#icon">, which breaks the Tab wrap');
    assert.match(js, /querySelectorAll\('button, a\[href\], input/);
    assert.match(js, /input:not\(\[disabled\]\), select:not\(\[disabled\]\)/);
});

test('status page: a long title without spaces wraps instead of widening the page', () => {
    const { createStatusPage } = require('../src/status/page');
    const { normalizeHost } = require('../src/config/vhosts');
    const p = createStatusPage({ getConfig: () => ({ statusPage: { enabled: true, host: 'status.test', title: 'x'.repeat(80), routes: [] } }), stateOf: () => 'up', normalizeHost, now: () => 0 });
    let body = '';
    p.handle({ method: 'GET', url: '/' }, { writeHead() {}, end: (b) => (body = String(b)) });
    assert.match(body, /h1\{[^}]*overflow-wrap:anywhere/);
});

// v3.3 domains page: the grouping of routes into domains and subdomains.
test('domains page: routes are grouped under their nearest listed parent domain', () => {
    const vm = require('node:vm');
    const slice = (from, to) => js.slice(js.indexOf(from), js.indexOf(to));
    const src = slice('    function routeInfo(', '    function hostStats(') + slice('    function groupDomains(', '    function domainGroup(');
    const groupDomains = vm.runInNewContext(`${src}; groupDomains`);
    const groups = groupDomains({
        'shop.test': { port: 3000, catchAll: true },
        'www.shop.test': '3001',
        'eu.api.shop.test': 'maintenance',
        'api.other.test': '4000',
        'x.api.other.test': '4001',
        'notshop.test': '5000',
    });
    const view = JSON.parse(JSON.stringify(groups.map((g) => [g.base.domain, g.subs.map((r) => r.domain)])));
    assert.deepEqual(view, [
        ['api.other.test', ['x.api.other.test']],
        ['notshop.test', []],
        ['shop.test', ['eu.api.shop.test', 'www.shop.test']],
    ]);
    assert.equal(groups[2].base.options.catchAll, true);
    assert.equal(groups[2].subs[0].maintenance, true);
});

test('domains page: adding a subdomain types only the prefix; catch-all goes through the upstreams endpoint', () => {
    const dialog = js.slice(js.indexOf('    function routeDialog('), js.indexOf('    // --------------------------------------------------- decision drawer'));
    assert.match(dialog, /host = `\$\{host\}\.\$\{parent\}`/);
    assert.match(dialog, /\/api\/v1\/routes\/upstreams', \{ domain: host, catchAll: catchAll\.checked \? true : null \}/);
});

// The audit log is paged on the server: 5/10/15/25/50 rows per page, the
// choice kept in localStorage (an unknown stored value falls back to 10);
test('new list chrome sits on the spacing scale (audit filters, countries, ban import)', () => {
    const css = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.css'), 'utf8');
    const block = (sel) => css.slice(css.indexOf(`${sel} {`), css.indexOf('}', css.indexOf(`${sel} {`)));
    for (const sel of ['.audit-filters', '.audit-filters__date', '.country', '.import-warn']) {
        assert.doesNotMatch(block(sel), /(?:gap|padding|margin)(?:-\w+)?:[^;]*\b(?:6|10|14)px/, sel);
    }
});

test('audit log paging: the shared server pager, one request per page', () => {
    const page = js.slice(js.indexOf('    function renderAudit(root) {'), js.indexOf('    // ------------------------------------------------------- rule engine'));
    assert.match(page, /serverPager\(\{ storageKey: 'auditPageSize', sizes: PAGE_SIZES, fallback: 10,/);
    // No page window of its own, no second request for a page past the end (the server clamps).
    assert.doesNotMatch(js, /function pageWindow|AUDIT_PAGE_SIZES|auditPageSize\(\)/);
    assert.equal((page.match(/api\('GET'/g) || []).length, 1);
    assert.doesNotMatch(js, /\/api\/audit\?limit=500/, 'no client-side paging of the latest 500');
    const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));
    assert.equal(dict.ui.audit.rows, undefined, 'one rows label for every pager: ui.common.rows');
});

// Form grids: every item is a subgrid spanning label, control and hint rows.
// A subgrid whose row gap differs from the parent's gets half the difference
// as extra margin, so items with different row gaps put their controls on
// different lines (Firefox: a .form-actions button 5px below the input
// beside it, because .form-actions { gap: 10px } overrode the 6px row gap).
// This resolves the cascade for the items dashboard.js puts in a form grid
// and requires one row gap for all of them.
test('form grids: every kind of item gets the same subgrid row gap', () => {
    const css = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    // Plain rules only (the regex skips at-rule preludes and matches the rules inside them).
    const rules = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m, order) => ({
        selectors: m[1].split(',').map((s) => s.trim().replace(/\s+/g, ' ')),
        decls: Object.fromEntries(
            m[2]
                .split(';')
                .map((d) => d.split(':'))
                .filter((p) => p.length >= 2)
                .map(([k, ...v]) => [k.trim(), v.join(':').trim()])
        ),
        order,
    }));
    // Selectors that can match a direct child of .form-grid with the given
    // class ('' = no class), with their specificity (classes and pseudo-classes).
    const matching = (cls) => {
        const out = ['.form-grid > *'];
        if (cls) out.push(`.${cls}`, `.form-grid > .${cls}`);
        if (cls !== 'field') out.push('.form-grid > :not(.field)');
        return out;
    };
    const specificity = (sel) => (sel.match(/\.[\w-]+/g) || []).length;
    const rowGap = (cls) => {
        let best = null;
        for (const r of rules) {
            for (const sel of r.selectors) {
                if (!matching(cls).includes(sel)) continue;
                const value = r.decls['row-gap'] ?? (r.decls.gap && r.decls.gap.split(/\s+(?![^(]*\))/)[0]);
                if (value === undefined) continue;
                const rank = [specificity(sel), r.order];
                if (!best || rank[0] > best.rank[0] || (rank[0] === best.rank[0] && rank[1] > best.rank[1])) best = { value, rank, sel };
            }
        }
        return best && best.value;
    };
    // The kinds of items dashboard.js puts straight into a form grid.
    assert.match(js, /h\('div', \{ class: 'form-grid' \}, \[[^\n]*h\('div', \{ class: 'form-actions' \}/);
    assert.match(js, /h\('div', \{ class: 'form-grid' \}, \[[^\n]*h\('div', \{\}, \[h\('button'/);
    const gaps = Object.fromEntries(['field', 'form-actions', ''].map((cls) => [cls || '(plain)', rowGap(cls)]));
    // Equal to the grid's own row gap: no difference for a browser to split.
    assert.deepEqual(new Set(Object.values(gaps)), new Set(['var(--form-gap)']), JSON.stringify(gaps));
    assert.match(css, /\.form-grid \{[^}]*--form-gap: var\(--space-4\);[^}]*gap: var\(--form-gap\);/);
    // The label and the hint still sit --form-row-gap from the control.
    assert.match(css, /\.form-grid > \.field > :first-child \{\s*margin-bottom: calc\(var\(--form-row-gap\) - var\(--form-gap\)\);/);
    assert.match(css, /\.form-grid > \.field > :nth-child\(3\) \{\s*margin-top: calc\(var\(--form-row-gap\) - var\(--form-gap\)\);/);
});

// Audit filters: the query string the page sends, with the date inputs
// read as whole days in the dashboard's time zone (Europe/Istanbul, UTC+3).
test('audit log filters: query string and zone-aware day range', () => {
    const vm = require('vm');
    const grab = (name) => {
        const m = js.match(new RegExp(`^ {4}function ${name}\\([^)]*\\) \\{[\\s\\S]*?^ {4}\\}$`, 'm'));
        assert.ok(m, `${name} not found`);
        return m[0].trim();
    };
    const auditQuery = vm.runInNewContext(`${grab('zoneDayStart')}\n(${grab('auditQuery')})`, { URLSearchParams, Intl, Date, Number, String });
    const qs = new URLSearchParams(auditQuery({ page: 2, size: 15, q: 'giriş', event: 'auth.login', from: '2026-03-01', to: '2026-03-31' }, 'Europe/Istanbul'));
    assert.equal(qs.get('page'), '2');
    assert.equal(qs.get('pageSize'), '15');
    assert.equal(qs.get('search'), 'giriş');
    assert.equal(qs.get('event'), 'auth.login');
    assert.equal(new Date(Number(qs.get('from'))).toISOString(), '2026-02-28T21:00:00.000Z');
    assert.equal(new Date(Number(qs.get('to'))).toISOString(), '2026-03-31T20:59:59.999Z');
    // Across a DST change (Berlin: last Sunday of March).
    const berlin = new URLSearchParams(auditQuery({ page: 1, size: 10, from: '2026-03-29', to: '2026-03-29' }, 'Europe/Berlin'));
    assert.equal(new Date(Number(berlin.get('from'))).toISOString(), '2026-03-28T23:00:00.000Z');
    assert.equal(new Date(Number(berlin.get('to'))).toISOString(), '2026-03-29T21:59:59.999Z');
    // Empty filters are left out; a malformed day is ignored.
    assert.equal(auditQuery({ page: 1, size: 10, q: '', event: '', from: '', to: 'x' }, 'UTC'), 'page=1&pageSize=10');
    // The page has the controls and sends a filter change back to page 1.
    const page = js.slice(js.indexOf('    function renderAudit(root) {'), js.indexOf('    // ------------------------------------------------------- rule engine'));
    for (const key of ['ui.audit.search', 'ui.audit.eventAll', 'ui.audit.from', 'ui.audit.to', 'ui.audit.clear', 'ui.audit.noMatch']) assert.ok(page.includes(`t('${key}')`), key);
    assert.match(page, /for \(const el of \[eventSelect, fromInput, toInput\]\) el\.addEventListener\('change', reload\);/);
    // A "to" day before "from" cannot be picked.
    assert.match(page, /toInput\.min = fromInput\.value/);
});

// Overview: the countries card (traffic by visitor country).
test('countries card: no emoji flags, Turkish names with a fallback, bars from the API', () => {
    const vm = require('node:vm');
    const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));
    const src = js.slice(js.indexOf('    const COUNTRY_CODE = '), js.indexOf('    // Sorted horizontal bars'));
    const tr = (key) => key.split('.').reduce((n, k) => (n ? n[k] : undefined), dict);
    const run = (intl) => vm.runInNewContext(`${src}; ({ countryName, COUNTRY_CODE })`, { t: tr, Intl: intl, String });
    const { countryName, COUNTRY_CODE } = run(Intl);
    // Regional-indicator flags render as letters on Windows: none are drawn.
    assert.doesNotMatch(src, /fromCodePoint|country__flag/);
    assert.equal(countryName('DE'), 'Almanya');
    assert.equal(countryName('XX'), dict.ui.countries.unknown);
    assert.equal(countryName('T1'), dict.ui.countries.tor);
    // Without Intl.DisplayNames the code itself is shown.
    const bare = run({
        DisplayNames: function () {
            throw new Error('no ICU');
        },
    });
    assert.equal(bare.countryName('DE'), 'DE');
    assert.equal(COUNTRY_CODE.test('T1') && COUNTRY_CODE.test('TR') && !COUNTRY_CODE.test('tr') && !COUNTRY_CODE.test('TRK'), true);

    const overview = js.slice(js.indexOf('    function renderOverview('), js.indexOf('    function eventButton('));
    assert.match(overview, /api\('GET', `\/api\/metrics\/countries\?range=\$\{range\}&limit=10`\)/, 'the card follows the traffic range');
    assert.match(overview, /sectionHead\(t\('ui\.countries\.title'\)/);
    // A click only for those who may write rules; it opens the rule editor prefilled.
    assert.match(overview, /roleAtLeast\('editor'\) && !defaultMember\(\)/);
    assert.match(overview, /sessionStorage\.setItem\('ruleCountry', code\)/);
    // XX and T1 are not countries in the count; the XX row is no rule button; only-XX explains why.
    assert.match(overview, /c\.code !== 'XX' && c\.code !== 'T1'/);
    assert.match(js.slice(js.indexOf('    function countryList('), js.indexOf('    // ------------------------------------------------------ stat cards')), /if \(onPick && c\.code !== 'XX'\)/);
    assert.ok(dict.ui.countries.needsCloudflare);
    const rules = js.slice(js.indexOf('    function renderRules('), js.indexOf('    // ====================================================== multi-user mode'));
    assert.match(rules, /sessionStorageGet\('ruleCountry'\)/);
    assert.match(rules, /COUNTRY_CODE\.test\(country\)/);
    assert.match(rules, /when: \{ all: \[\{ field: 'country', op: 'eq', value: country \}\] \}/);
    // Bars and colours come from the theme tokens (both themes).
    const css = fs.readFileSync(path.join(ROOT, 'public', 'dashboard.css'), 'utf8');
    const block = css.slice(css.indexOf('.countries {'), css.indexOf('.countries + p {'));
    assert.ok(block.length > 100);
    assert.doesNotMatch(block, /#[0-9a-f]{3,8}\b|rgba?\(/i, 'hard-coded colour in the countries card');
    assert.match(block, /\.country__fill \{[^}]*var\(--brand-1\)/);
    assert.match(block, /\.country__blocked \{[^}]*var\(--status-warn\)/);
});
