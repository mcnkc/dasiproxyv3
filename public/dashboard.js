'use strict';

// dasiiproxy dashboard (Nightgauge design). Plain browser JavaScript, no
// build step. Rules this file keeps:
//   - every user-visible string comes from locales/<language>.json through t();
//   - DOM is built with createElement/textContent only (no HTML strings),
//     so data values (IPs, user agents, paths) can never become markup;
//   - all numbers shown come from the API; lists have loading, empty and
//     error states;
//   - live data arrives over Server-Sent Events, paused while the tab is
//     hidden.

(() => {
    // ---------------------------------------------------------------- i18n
    // The server sends the dictionary of the configured language (the
    // `language` setting) with Turkish filling any gap, and names the
    // language in Content-Language.
    let dict = {};
    let lang = 'tr';
    const LANGUAGES = { tr: 'tr-TR', en: 'en-GB' };
    const intl = () => LANGUAGES[lang] || LANGUAGES.tr;
    function lookup(key) {
        return key.split('.').reduce((node, k) => (node && typeof node === 'object' ? node[k] : undefined), dict);
    }
    function t(key, vars) {
        const v = lookup(key);
        if (typeof v !== 'string') return key;
        return v.replace(/\{\{(\w+)\}\}/g, (m, name) => (vars && vars[name] !== undefined ? String(vars[name]) : ''));
    }
    // Event and reason codes contain dots; locale keys use underscores.
    const codeKey = (code) => String(code || '').replace(/\./g, '_');
    function tCode(section, code) {
        const v = lookup(`ui.${section}.${codeKey(code)}`);
        return typeof v === 'string' ? v : String(code);
    }

    // ---------------------------------------------------------- formatting
    const state = {
        tz: 'Europe/Istanbul',
        csrf: null,
        // Multi-user mode: who is signed in, the selected workspace and the role in it.
        multiUser: false,
        me: null,
        ws: null,
        role: null,
        summary: null,
        live: null,
        config: null,
        page: null,
        pageApi: null,
        events: null,
    };
    const num = (n, digits = 0) =>
        Number.isFinite(n) ? new Intl.NumberFormat(intl(), { maximumFractionDigits: digits, minimumFractionDigits: 0 }).format(n) : t('ui.common.none');
    const pct = (ratio) => (Number.isFinite(ratio) ? new Intl.NumberFormat(intl(), { style: 'percent', maximumFractionDigits: 1 }).format(ratio) : t('ui.common.none'));
    function when(ms) {
        if (!ms) return t('ui.common.none');
        try {
            return new Intl.DateTimeFormat(intl(), { timeZone: state.tz, dateStyle: 'short', timeStyle: 'medium' }).format(new Date(ms));
        } catch {
            return new Date(ms).toISOString();
        }
    }
    function clock(ms) {
        try {
            return new Intl.DateTimeFormat(intl(), { timeZone: state.tz, timeStyle: 'medium' }).format(new Date(ms));
        } catch {
            return new Date(ms).toISOString().slice(11, 19);
        }
    }
    function bytes(n) {
        if (!Number.isFinite(n)) return t('ui.common.none');
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let i = 0;
        while (n >= 1024 && i < units.length - 1) {
            n /= 1024;
            i++;
        }
        return `${num(n, i ? 1 : 0)} ${units[i]}`;
    }
    function duration(seconds) {
        const d = Math.floor(seconds / 86400);
        const h = Math.floor((seconds % 86400) / 3600);
        const m = Math.floor((seconds % 3600) / 60);
        if (d) return t('ui.common.daysHours', { d, h });
        if (h) return t('ui.common.hoursMinutes', { h, m });
        return t('ui.common.minutes', { m });
    }
    const ms = (v) => (v === null || v === undefined ? t('ui.common.none') : t('ui.common.ms', { v: num(v) }));

    // ----------------------------------------------------------------- DOM
    // h('div', { class, text, data, attrs, on }, children)
    function h(tag, opts = {}, children = []) {
        const node = document.createElement(tag);
        if (opts.class) node.className = opts.class;
        if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
        if (opts.data) for (const [k, v] of Object.entries(opts.data)) node.dataset[k] = v;
        if (opts.attrs) {
            for (const [k, v] of Object.entries(opts.attrs)) {
                if (v === false || v === null || v === undefined) continue;
                node.setAttribute(k, v === true ? '' : String(v));
            }
        }
        if (opts.on) for (const [k, fn] of Object.entries(opts.on)) node.addEventListener(k, fn);
        for (const c of [].concat(children)) {
            if (c === null || c === undefined || c === false) continue;
            node.append(c instanceof Node ? c : document.createTextNode(String(c)));
        }
        return node;
    }
    const SVG = 'http://www.w3.org/2000/svg';
    function icon(name, cls = 'icon') {
        const svg = document.createElementNS(SVG, 'svg');
        svg.setAttribute('class', cls);
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(SVG, 'use');
        use.setAttribute('href', `#i-${name}`);
        svg.append(use);
        return svg;
    }
    const $ = (id) => document.getElementById(id);
    const clear = (node) => {
        while (node.firstChild) node.firstChild.remove();
        return node;
    };
    function chip(text, kind = '') {
        return h('span', { class: `chip${kind ? ` chip--${kind}` : ''}`, text });
    }
    function skeleton(lines = 3) {
        return h('div', { attrs: { 'aria-busy': 'true' } }, [
            h('span', { class: 'sr-only', text: t('ui.common.loading') }),
            ...Array.from({ length: lines }, () => h('span', { class: 'skeleton' })),
        ]);
    }
    function emptyState(text) {
        const box = h('div', { class: 'empty' });
        box.append(icon('empty', ''), h('p', { text }));
        return box;
    }
    const errorState = (err) => h('div', { class: 'state-error', attrs: { role: 'alert' }, text: (err && err.message) || t('ui.common.failed') });

    // ----------------------------------------------------------------- API
    class ApiError extends Error {
        constructor(status, message, code) {
            super(message);
            this.status = status;
            this.code = code;
        }
    }
    // Paths that are never rewritten: the account, multi-user management and
    // the platform-only routes. Everything else is a workspace route.
    const UNSCOPED = ['/api/login', '/api/logout', '/api/session', '/api/setup', '/api/password', '/api/2fa', '/api/v1/me', '/api/v1/workspaces', '/api/v1/users', '/api/v1/platform', '/api/reload', '/api/v1/atr', '/api/v1/plugins', '/api/v1/workers', '/api/v1/certs/origin-pull-ca', '/api/v1/certs/acme', '/api/dpsession/key', '/api/logs', '/api/v1/score/reset', '/api/v1/updates'];
    // In a workspace other than the default one, '/api/bans/add' becomes
    // '/api/v1/workspaces/<id>/bans/add': same request, that workspace's data.
    function scopedPath(path, method) {
        if (!state.multiUser || !state.ws || state.ws === 'default' || !path.startsWith('/api/')) return path;
        const bare = path.split('?')[0];
        if (UNSCOPED.some((p) => bare === p || bare.startsWith(`${p}/`))) return path;
        if (method !== 'GET' && bare === '/api/v1/attack') return path;
        return `/api/v1/workspaces/${state.ws}${path.replace(/^\/api(\/v1)?/, '')}`;
    }
    async function api(method, path, body) {
        const headers = {};
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        if (method !== 'GET' && state.csrf) headers['X-CSRF-Token'] = state.csrf;
        let res;
        try {
            res = await fetch(scopedPath(path, method), { method, headers, credentials: 'same-origin', body: body === undefined ? undefined : JSON.stringify(body) });
        } catch {
            throw new ApiError(0, t('ui.common.serverUnreachable'), 'network');
        }
        let data = null;
        try {
            data = await res.json();
        } catch {
            data = null;
        }
        if (!res.ok) {
            if (res.status === 401 && path !== '/api/login' && path !== '/api/password' && path !== '/api/2fa/disable') showLogin();
            const err = new ApiError(res.status, (data && data.error) || t('ui.common.failed'), data && data.code);
            err.path = data && data.path;
            throw err;
        }
        return data;
    }

    // ------------------------------------------------- toasts and overlays
    function toast(text, kind = 'ok') {
        const node = h('div', { class: `toast${kind === 'error' ? ' toast--error' : ''}` }, [icon(kind === 'error' ? 'alert' : 'check'), h('span', { text })]);
        $('toasts').append(node);
        setTimeout(() => node.remove(), 2600);
    }
    const fail = (err) => toast((err && err.message) || t('ui.common.failed'), 'error');

    // Modal layer with focus trap, Esc to close, focus restored on close.
    function openLayer(content, { drawer = false, onClose } = {}) {
        const previous = document.activeElement;
        const overlay = h('div', { class: `overlay${drawer ? ' overlay--drawer' : ''}` }, [content]);
        // guard: a function that must answer true before the layer may close
        // (the one-time password step); close.force() closes regardless.
        let guardFn = null;
        function close() {
            if (guardFn && !guardFn()) return;
            overlay.remove();
            document.removeEventListener('keydown', onKey, true);
            if (onClose) onClose();
            if (previous && previous.focus) previous.focus();
        }
        function onKey(e) {
            if (e.key === 'Escape') {
                e.preventDefault();
                close();
            } else if (e.key === 'Tab') {
                const items = [...content.querySelectorAll('button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])')].filter((n) => !n.disabled && n.getClientRects().length > 0);
                if (!items.length) {
                    e.preventDefault(); // nothing to move to: keep focus on the dialog
                    return;
                }
                const first = items[0];
                const last = items[items.length - 1];
                if (!content.contains(document.activeElement) || document.activeElement === content) {
                    e.preventDefault();
                    (e.shiftKey ? last : first).focus();
                } else if (e.shiftKey && document.activeElement === first) {
                    e.preventDefault();
                    last.focus();
                } else if (!e.shiftKey && document.activeElement === last) {
                    e.preventDefault();
                    first.focus();
                }
            }
        }
        overlay.addEventListener('mousedown', (e) => {
            if (e.target === overlay) close();
        });
        document.addEventListener('keydown', onKey, true);
        $('layer').append(overlay);
        // First enabled control; a disabled one (the domain of an existing
        // route) cannot take focus, and focus must never stay behind the layer.
        const focusable = content.querySelector('[data-autofocus]') || content.querySelector('input:not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled])');
        if (focusable) focusable.focus();
        if (!content.contains(document.activeElement)) {
            content.setAttribute('tabindex', '-1');
            content.focus();
        }
        close.guard = (fn) => {
            guardFn = fn;
        };
        close.force = () => {
            guardFn = null;
            close();
        };
        return close;
    }

    // ConfirmDialog: names exactly what will happen; resolves true/false.
    function confirmDialog({ title, body, confirm, danger = true }) {
        return new Promise((resolve) => {
            let result = false;
            const titleId = `dlg-${Math.random().toString(36).slice(2)}`;
            const dialog = h('div', { class: 'dialog', attrs: { role: 'alertdialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
                h('h2', { text: title, attrs: { id: titleId } }),
                h('p', { text: body }),
            ]);
            const actions = h('div', { class: 'dialog__actions' });
            const cancelBtn = h('button', { class: 'btn btn--secondary', text: t('ui.common.cancel'), attrs: { type: 'button', 'data-autofocus': true } });
            const okBtn = h('button', { class: `btn ${danger ? 'btn--danger' : 'btn--primary'}`, text: confirm, attrs: { type: 'button' } });
            actions.append(cancelBtn, okBtn);
            dialog.append(actions);
            const close = openLayer(dialog, { onClose: () => resolve(result) });
            cancelBtn.addEventListener('click', close);
            okBtn.addEventListener('click', () => {
                result = true;
                close();
            });
        });
    }

    // A value shown exactly once (new API key, metrics token, TOTP secret).
    function showOnce({ title, body, value }) {
        const titleId = `dlg-${Math.random().toString(36).slice(2)}`;
        const code = h('code', { class: 'data', text: value });
        const copy = h('button', { class: 'icon-btn', attrs: { type: 'button', 'aria-label': t('ui.common.copy') } }, [icon('copy')]);
        copy.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(value);
                toast(t('ui.common.copied'));
            } catch {
                toast(t('ui.common.copyFailed'), 'error');
            }
        });
        const done = h('button', { class: 'btn btn--primary', text: t('ui.common.done'), attrs: { type: 'button', 'data-autofocus': true } });
        const dialog = h('div', { class: 'dialog', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
            h('h2', { text: title, attrs: { id: titleId } }),
            h('p', { text: body }),
            h('div', { class: 'secret-box' }, [code, copy]),
            h('div', { class: 'dialog__actions' }, [done]),
        ]);
        const close = openLayer(dialog);
        done.addEventListener('click', close);
    }

    // ------------------------------------------- ban import and export
    // Buttons for the Yasaklar page head: download the ban list as JSON or
    // CSV, import a file (preview first, then confirm). After an import the
    // page is drawn again, whatever list view it has.
    const BAN_IMPORT_MAX_BYTES = 4 * 1024 * 1024; // ban-transfer.js MAX_IMPORT_BYTES
    const BAN_IMPORT_ERRORS_SHOWN = 20;
    function banTransferActions() {
        async function download(format) {
            let res;
            try {
                res = await fetch(scopedPath(`/api/bans/export?format=${format}`, 'GET'), { credentials: 'same-origin' });
            } catch {
                return fail(new ApiError(0, t('ui.common.serverUnreachable'), 'network'));
            }
            if (!res.ok) {
                let data = null;
                try {
                    data = await res.json();
                } catch {
                    data = null;
                }
                if (res.status === 401) showLogin();
                return fail(new ApiError(res.status, (data && data.error) || t('ui.common.failed'), data && data.code));
            }
            const blob = await res.blob();
            const name = (/filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '') || [])[1] || `dasiiproxy-bans.${format}`;
            const url = URL.createObjectURL(blob);
            const a = h('a', { attrs: { href: url, download: name } });
            document.body.append(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
        const jsonBtn = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.bans.transfer.exportJson'), attrs: { type: 'button' } });
        const csvBtn = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.bans.transfer.exportCsv'), attrs: { type: 'button' } });
        const importBtn = h('button', { class: 'btn btn--primary btn--compact', text: t('ui.bans.transfer.import'), attrs: { type: 'button', 'data-write': true } });
        jsonBtn.addEventListener('click', () => download('json'));
        csvBtn.addEventListener('click', () => download('csv'));
        importBtn.addEventListener('click', openBanImport);
        // Importing is an editor's job; the default workspace's extra members cannot change its bans.
        if (!roleAtLeast('editor') || defaultMember()) importBtn.hidden = true;
        return h('div', { class: 'page-head__actions' }, [jsonBtn, csvBtn, importBtn]);
    }

    function openBanImport() {
        const titleId = `dlg-${Math.random().toString(36).slice(2)}`;
        const fileInput = h('input', { class: 'input', attrs: { type: 'file', accept: '.json,.csv,application/json,text/csv' } });
        const mode = select([['merge', t('ui.bans.transfer.merge')], ['replace', t('ui.bans.transfer.replace')]], 'merge');
        const result = h('div', { attrs: { 'aria-live': 'polite' } });
        const cancelBtn = h('button', { class: 'btn btn--secondary', text: t('ui.common.cancel'), attrs: { type: 'button', 'data-autofocus': true } });
        const okBtn = h('button', { class: 'btn btn--primary', text: t('ui.bans.transfer.confirm'), attrs: { type: 'button', disabled: true } });
        const dialog = h('div', { class: 'dialog dialog--wide', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
            h('h2', { text: t('ui.bans.transfer.previewTitle'), attrs: { id: titleId } }),
            h('p', { text: t('ui.bans.transfer.desc') }),
            field('ui.bans.transfer.file', fileInput),
            field('ui.bans.transfer.mode', mode),
            result,
            h('p', { class: 'muted', text: t('ui.bans.transfer.cloudflareNote') }),
            h('div', { class: 'dialog__actions' }, [cancelBtn, okBtn]),
        ]);
        const close = openLayer(dialog);
        cancelBtn.addEventListener('click', close);
        // The request for the chosen file and mode; null until a file is read.
        let request = null;
        let seq = 0;
        async function preview() {
            const mine = ++seq;
            okBtn.disabled = true;
            request = null;
            clear(result);
            const file = fileInput.files && fileInput.files[0];
            if (!file) return;
            if (file.size > BAN_IMPORT_MAX_BYTES) return result.append(h('p', { text: t('ui.bans.transfer.fileTooLarge', { maxMb: BAN_IMPORT_MAX_BYTES / 1048576 }) }));
            const lower = file.name.toLowerCase();
            const body = { content: await file.text(), mode: mode.value, ...(lower.endsWith('.csv') ? { format: 'csv' } : lower.endsWith('.json') ? { format: 'json' } : {}) };
            let r;
            try {
                r = await api('POST', '/api/bans/import/preview', body);
            } catch (e) {
                if (mine === seq) result.append(h('p', { text: e.message }));
                return;
            }
            if (mine !== seq) return;
            result.append(h('p', { text: t('ui.bans.transfer.previewBody', r) }));
            if (r.mode === 'replace' && r.removed) result.append(h('p', { text: t('ui.bans.transfer.previewRemoved', r) }));
            if (r.errors.length) {
                const list = h('ul', { class: 'muted' });
                for (const e of r.errors.slice(0, BAN_IMPORT_ERRORS_SHOWN)) list.append(h('li', { text: t('ui.bans.transfer.rowError', { row: e.row, message: e.message }) }));
                if (r.invalid > BAN_IMPORT_ERRORS_SHOWN) list.append(h('li', { text: t('ui.bans.transfer.moreErrors') }));
                result.append(list);
            }
            if (!r.added && !r.removed) return result.append(h('p', { text: t('ui.bans.transfer.nothing') }));
            request = body;
            okBtn.className = `btn ${r.removed ? 'btn--danger' : 'btn--primary'}`;
            // A replace that would empty the list from a broken file needs an explicit tick.
            if (r.unsafe) {
                const tick = h('input', { attrs: { type: 'checkbox' } });
                result.append(h('p', { class: 'import-warn', attrs: { role: 'alert' }, text: t('ui.bans.transfer.unsafe', r) }), h('label', { class: 'check' }, [tick, h('span', { text: t('ui.bans.transfer.force', r) })]));
                tick.addEventListener('change', () => {
                    request = tick.checked ? { ...body, force: true } : body;
                    okBtn.disabled = !tick.checked;
                });
                return;
            }
            okBtn.disabled = false;
        }
        fileInput.addEventListener('change', preview);
        mode.addEventListener('change', preview);
        okBtn.addEventListener('click', async () => {
            if (!request) return;
            okBtn.disabled = true;
            try {
                const r = await api('POST', '/api/bans/import', request);
                toast(t('ui.bans.transfer.done', r));
                close();
                if (state.page === 'bans') route();
            } catch (e) {
                fail(e);
                okBtn.disabled = false;
            }
        });
    }

    // ---------------------------------------------------------- form bits
    function field(labelKey, input, hintKey) {
        return h('label', { class: 'field' }, [h('span', { text: t(labelKey) }), input, hintKey ? h('small', { text: t(hintKey) }) : null]);
    }
    const input = (attrs = {}) => h('input', { class: 'input', attrs: { type: 'text', ...attrs } });
    function select(options, value, attrs = {}) {
        const s = h('select', { class: 'select', attrs });
        for (const [v, label] of options) s.append(h('option', { text: label, attrs: { value: v, selected: String(v) === String(value) } }));
        return s;
    }
    function toggle({ labelKey, hintKey, checked, onChange, disabled = false }) {
        const box = h('input', { attrs: { type: 'checkbox', role: 'switch', checked: Boolean(checked), disabled } });
        const label = h('label', { class: 'toggle' }, [
            h('span', { class: 'toggle__text' }, [h('strong', { text: t(labelKey) }), hintKey ? h('small', { text: t(hintKey) }) : null]),
            box,
            h('span', { class: 'toggle__track', attrs: { 'aria-hidden': 'true' } }),
        ]);
        box.addEventListener('change', async () => {
            box.disabled = true;
            try {
                await onChange(box.checked);
            } catch (e) {
                box.checked = !box.checked;
                fail(e);
            } finally {
                box.disabled = disabled;
            }
        });
        return label;
    }
    function segmented(name, options, value, onChange, labelKey) {
        const group = h('div', { class: 'segmented', attrs: { role: 'radiogroup', 'aria-label': labelKey ? t(labelKey) : null } });
        for (const [v, label] of options) {
            const radio = h('input', { attrs: { type: 'radio', name, value: v, checked: v === value } });
            radio.addEventListener('change', () => onChange(v));
            group.append(h('label', {}, [radio, label]));
        }
        return group;
    }
    // Submit handler wrapper: disables the button while the request runs.
    function onSubmit(form, fn) {
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = form.querySelector('button[type="submit"]');
            if (btn) btn.disabled = true;
            try {
                await fn();
            } catch (err) {
                fail(err);
            } finally {
                if (btn) btn.disabled = false;
            }
        });
    }
    async function saveConfig(patch, okKey = 'ui.common.saved') {
        const data = await api('POST', '/api/config', patch);
        state.config = data.config;
        if (state.summary) state.summary.config = data.config;
        toast(t(okKey));
        return data.config;
    }

    // Page header: title block left, actions (search, buttons) in one row
    // on the right. actions: a node, a list of nodes, or an element that
    // already is the actions row (a form with class page-head__actions).
    function pageHead(titleNode, subtitle, actions) {
        const left = h('div', {}, [h('h1', {}, [].concat(titleNode)), subtitle ? h('p', { text: subtitle }) : null]);
        let right = null;
        if (actions) right = actions.classList && actions.classList.contains('page-head__actions') ? actions : h('div', { class: 'page-head__actions' }, [].concat(actions));
        return h('header', { class: 'page-head' }, [left, right]);
    }
    // A card that takes the full row of a card grid (lists, tables, wide forms).
    function wide(node) {
        node.classList.add('span-all');
        return node;
    }
    function sectionHead(title, count, extra) {
        return h('div', { class: 'section-head' }, [
            h('h2', { text: title }),
            count !== undefined && count !== null ? h('span', { class: 'count-pill', text: count }) : null,
            extra ? h('span', { class: 'spacer' }) : null,
            extra || null,
        ]);
    }
    // Panels that belong to the platform (hidden inside another workspace)
    // and panels only a workspace owner may use. Keyed by title or
    // description key.
    const PLATFORM_PANELS = new Set(['ui.security.wafTitle', 'ui.security.protectionTitle', 'ui.security.botsTitle', 'ui.security.honeypotTitle', 'ui.attack.desc', 'ui.score.settingsDesc', 'ui.certs.httpsTitle', 'ui.certs.acmeTitle', 'ui.certs.originPullTitle', 'ui.integrations.dpTitle', 'ui.integrations.metricsTitle', 'ui.cache.globalTitle', 'ui.atr.globalTitle', 'ui.workers.title', 'ui.automation.title', 'ui.settings.logsTitle', 'ui.settings.about']);
    const OWNER_PANELS = new Set(['ui.security.rateTitle', 'ui.tokens.title', 'ui.ascode.title', 'ui.statusPage.title', 'ui.integrations.cfTitle', 'ui.integrations.discordTitle', 'ui.notify.telegramTitle', 'ui.notify.webhookTitle', 'ui.cfsync.bansTitle', 'ui.wsSettings.title']);
    function panel(titleKey, descKey, children) {
        const node = h('section', { class: 'panel' }, [titleKey ? h('h3', { text: t(titleKey) }) : null, descKey ? h('p', { text: t(descKey) }) : null, ...[].concat(children)]);
        if (!platformScope()) {
            if (PLATFORM_PANELS.has(titleKey) || PLATFORM_PANELS.has(descKey)) node.hidden = true;
            else if ((OWNER_PANELS.has(titleKey) || OWNER_PANELS.has(descKey)) && state.role !== 'owner' && state.role !== 'platform') node.hidden = true;
        }
        return node;
    }

    // ------------------------------------------------------------- charts
    // Small inline SVG line chart: requests and blocked per bucket.
    function lineChart(points) {
        const W = 600;
        const H = 140;
        const svg = document.createElementNS(SVG, 'svg');
        svg.setAttribute('class', 'chart');
        svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
        svg.setAttribute('preserveAspectRatio', 'none');
        svg.setAttribute('role', 'img');
        const total = points.reduce((a, p) => a + p.requests, 0);
        const blocked = points.reduce((a, p) => a + p.blocked, 0);
        svg.setAttribute('aria-label', t('ui.overview.chartLabel', { total: num(total), blocked: num(blocked) }));
        const max = Math.max(1, ...points.map((p) => p.requests));
        const x = (i) => (points.length < 2 ? 0 : (i / (points.length - 1)) * W);
        const y = (v) => H - 6 - (v / max) * (H - 16);
        const path = (key) => points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p[key]).toFixed(1)}`).join(' ');
        const mk = (tag, attrs) => {
            const n = document.createElementNS(SVG, tag);
            for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
            svg.append(n);
            return n;
        };
        mk('line', { class: 'axis', x1: 0, y1: H - 6, x2: W, y2: H - 6 });
        if (points.length > 1) {
            mk('path', { class: 'area', d: `${path('requests')} L${W},${H - 6} L0,${H - 6} Z` });
            mk('path', { class: 'line', d: path('requests'), 'vector-effect': 'non-scaling-stroke' });
            mk('path', { class: 'line line--blocked', d: path('blocked'), 'vector-effect': 'non-scaling-stroke' });
        }
        return svg;
    }

    // ------------------------------------------------------- countries
    // No flags: regional-indicator emoji show as two letters on Windows,
    // and the code chip next to the name already identifies the country.
    const COUNTRY_CODE = /^(?:[A-Z]{2}|T1)$/;
    let regionNames;
    function countryName(code) {
        if (code === 'XX') return t('ui.countries.unknown');
        if (code === 'T1') return t('ui.countries.tor');
        try {
            if (regionNames === undefined) regionNames = new Intl.DisplayNames(['tr'], { type: 'region' });
            const name = regionNames ? regionNames.of(code) : null;
            return name && name !== code ? name : code;
        } catch {
            regionNames = null;
            return code;
        }
    }
    // Sorted horizontal bars: name, requests, share; the blocked part of each
    // bar in the warning colour. onPick(code) makes the rows buttons, except
    // XX: it also holds every request that did not come through Cloudflare,
    // so a "country = XX" rule would not match what the row counts.
    function countryList(r, onPick) {
        const list = h('ol', { class: 'countries', attrs: { 'aria-label': t('ui.countries.title') } });
        const max = Math.max(1, ...r.countries.map((c) => c.requests));
        for (const c of r.countries) {
            const name = countryName(c.code);
            const share = c.requests / r.total.requests;
            const blockedShare = c.requests ? c.blocked / c.requests : 0;
            const part = h('span', { class: 'country__blocked' });
            part.style.width = `${blockedShare * 100}%`;
            const fill = h('span', { class: 'country__fill' }, [part]);
            fill.style.width = `${(c.requests / max) * 100}%`;
            const label = t('ui.countries.rowLabel', { name, n: num(c.requests), share: pct(share), blocked: pct(blockedShare) });
            const parts = [
                h('span', { class: 'country__name' }, [h('span', { class: 'country__label', text: name }), h('span', { class: 'data', text: c.code })]),
                h('span', { class: 'country__bar', attrs: { 'aria-hidden': 'true' } }, [fill]),
                h('span', { class: 'country__nums data' }, [num(c.requests), h('small', { text: pct(share) })]),
                h('span', { class: 'country__rate', text: c.blocked ? t('ui.countries.blockedShare', { share: pct(blockedShare) }) : '' }),
            ];
            let row;
            if (onPick && c.code !== 'XX') {
                row = h('button', { class: 'country', attrs: { type: 'button', title: t('ui.countries.ruleHint'), 'aria-label': `${label}. ${t('ui.countries.ruleHint')}` } }, parts);
                row.addEventListener('click', () => onPick(c.code));
            } else row = h('div', { class: 'country', attrs: { role: 'group', 'aria-label': label } }, parts);
            list.append(h('li', {}, [row]));
        }
        const foot = r.other.countries ? h('p', { class: 'small muted', text: t('ui.countries.other', { n: num(r.other.countries), requests: num(r.other.requests) }) }) : null;
        // Only XX: no request came through Cloudflare (direct origin, tunnel
        // without its headers, requireCloudflare off), so there is no country.
        const only = r.countries.length === 1 && r.countries[0].code === 'XX' ? h('p', { class: 'small muted', text: t('ui.countries.needsCloudflare') }) : null;
        return h('div', {}, [list, foot, only]);
    }

    // ------------------------------------------------------ stat cards
    function statCard({ tile, iconName, labelKey, meter }) {
        const value = h('div', { class: 'stat__value', text: t('ui.common.none') });
        const ctx = h('div', { class: 'stat__context' });
        const bar = meter ? h('span') : null;
        const chips = h('div', { class: 'chips' });
        const t1 = h('span', { class: `tile tile--${tile}` }, [icon(iconName, 'icon icon--20')]);
        const node = h('div', { class: 'stat' }, [t1, h('div', { class: 'stat__label', text: t(labelKey) }), value, bar ? h('div', { class: `meter meter--${meter}` }, [bar]) : null, ctx, chips]);
        return {
            node,
            set({ text, unit, context, ratio, chipList, tileKind }) {
                clear(value).append(text === undefined ? t('ui.common.none') : text);
                if (unit) value.append(h('small', { text: unit }));
                ctx.textContent = context || '';
                if (bar) bar.style.width = `${Math.max(0, Math.min(1, ratio || 0)) * 100}%`;
                clear(chips);
                for (const c of chipList || []) chips.append(chip(c.text, c.kind));
                if (tileKind) t1.className = `tile tile--${tileKind}`;
            },
        };
    }

    // ------------------------------------------------------ routes (rows)
    function routeInfo(domain, value) {
        const obj = value && typeof value === 'object' ? value : { port: value };
        return { domain, port: obj.port, maintenance: obj.port === 'maintenance', options: obj };
    }
    function hostStats(domain) {
        const list = (state.live && state.live.metrics && state.live.metrics.hosts) || [];
        return list.find((x) => x.host === domain) || null;
    }
    function routeHealth(domain) {
        return (state.live && state.live.health && state.live.health[domain]) || null;
    }
    function healthChip(route) {
        if (route.maintenance) return chip(t('ui.routes.maintenance'), 'warn');
        const hs = routeHealth(route.domain);
        if (hs && hs.status === 'down') return chip(t('ui.routes.down'), 'alert');
        if (hs && hs.status === 'up') return chip(t('ui.routes.active'), 'ok');
        return chip(t('ui.routes.healthUnknown'), 'idle');
    }
    // opts.parent: the row is a subdomain of that domain (the name shows the
    // prefix strong and the parent faint); opts.base: the domain's own route,
    // the head of its domain block. Both are flat rows inside that block;
    // opts.facts and opts.actions add to the row's own.
    function routeRow(route, onChanged, opts = {}) {
        const st = hostStats(route.domain);
        const inDomain = Boolean(opts.base || opts.parent);
        const row = h('article', { class: `row${inDomain ? ' row--flat' : ''}${opts.parent ? ' row--sub' : ''}${opts.base ? ' row--base' : ''}`, data: { open: 'false' } });
        const bodyId = `route-${route.domain.replace(/[^a-z0-9]/gi, '-')}`;
        const label = opts.parent
            ? [h('span', { class: 'data row__host' }, [h('span', { class: 'row__prefix', text: route.domain.slice(0, -opts.parent.length - 1) }), h('span', { class: 'row__suffix', text: `.${opts.parent}` })])]
            : [h('span', { class: 'data', text: route.domain })];
        const name = h('button', { class: 'row__name', attrs: { type: 'button', 'aria-expanded': 'false', 'aria-controls': bodyId, 'aria-label': route.domain } }, [
            ...label,
            icon('chevron', 'icon icon--14 chev'),
        ]);
        const facts = h('div', { class: 'row__facts' }, [
            healthChip(route),
            route.maintenance ? null : h('span', { class: 'data', text: route.options.upstreams ? t('ui.upstreams.count', { n: route.options.upstreams.length }) : `127.0.0.1:${route.port}` }),
            route.options.canary ? chip(t('ui.upstreams.canaryTag', { p: route.options.canary.percent }), 'warn') : null,
            st ? h('span', { text: t('ui.routes.requests', { n: num(st.requests) }) }) : null,
            st && st.errors ? chip(t('ui.routes.errors', { n: num(st.errors) }), 'alert') : null,
            ...(opts.facts || []),
        ]);
        // Creating, deleting and re-targeting a route is the platform owner's (data-role).
        const btn = inDomain ? 'icon-btn' : 'icon-btn icon-btn--lg';
        const edit = h('button', { class: btn, data: { role: 'platform' }, attrs: { type: 'button', 'aria-label': t('ui.routes.editLabel', { domain: route.domain }) } }, [icon('edit')]);
        const del = h('button', { class: `${btn} icon-btn--danger`, data: { role: 'platform' }, attrs: { type: 'button', 'aria-label': t('ui.routes.deleteLabel', { domain: route.domain }) } }, [icon('trash')]);
        const ups = route.maintenance ? null : h('button', { class: btn, data: { role: 'platform' }, attrs: { type: 'button', 'aria-label': t('ui.upstreams.editLabel', { domain: route.domain }) } }, [icon('integrations')]);
        if (ups) ups.addEventListener('click', () => upstreamDialog(route, onChanged));
        // In a domain block the domain mark leads the base row and subdomains
        // hang off a tree line (CSS); elsewhere a tile leads every row.
        const lead = opts.base
            ? h('span', { class: 'domain__mark', attrs: { 'aria-hidden': 'true' } }, [icon('globe', 'icon icon--16')])
            : opts.parent
              ? null
              : h('span', { class: 'tile' }, [icon('routes', 'icon icon--20')]);
        const head = h('div', { class: 'row__head' }, [lead, h('div', { class: 'row__main' }, [name, facts]), h('div', { class: 'row__actions' }, [...(opts.actions || []), ups, edit, del])]);
        const body = h('div', { class: 'row__body', attrs: { id: bodyId, hidden: true } });
        row.append(head, body);

        name.addEventListener('click', () => {
            const open = row.dataset.open !== 'true';
            row.dataset.open = String(open);
            name.setAttribute('aria-expanded', String(open));
            body.hidden = !open;
            if (open) {
                const s = hostStats(route.domain);
                const o = route.options;
                clear(body).append(
                    card(t('ui.routes.cardTarget'), [
                        [t('ui.routes.address'), route.maintenance ? t('ui.routes.maintenance') : route.options.upstreams ? t('ui.upstreams.count', { n: route.options.upstreams.length }) : `127.0.0.1:${route.port}`],
                        [t('ui.routes.timeout'), o.timeoutMs ? ms(o.timeoutMs) : t('ui.routes.default')],
                        [t('ui.routes.methods'), o.methods ? o.methods.join(', ') : t('ui.routes.default')],
                        [t('ui.routes.honeypot'), o.honeypot === false ? t('ui.common.off') : t('ui.common.on')],
                        [t('ui.routes.lastCheck'), routeHealth(route.domain) && routeHealth(route.domain).lastCheck ? clock(routeHealth(route.domain).lastCheck) : t('ui.common.none')],
                        [t('ui.routes.probe'), routeHealth(route.domain) ? ms(routeHealth(route.domain).latencyMs) : t('ui.common.none')],
                    ]),
                    upstreamCard(route),
                    cacheCard(route, onChanged),
                    atrCard(route, onChanged),
                    card(t('ui.routes.cardTraffic'), [
                        [t('ui.routes.requestsLabel'), s ? num(s.requests) : t('ui.common.none')],
                        [t('ui.routes.errorsLabel'), s ? num(s.errors) : t('ui.common.none')],
                        [t('ui.routes.errorRate'), s && s.requests ? pct(s.errors / s.requests) : t('ui.common.none')],
                    ]),
                    card(t('ui.routes.cardLatency'), [
                        ['p50', s ? ms(s.latencyMs.p50) : t('ui.common.none')],
                        ['p95', s ? ms(s.latencyMs.p95) : t('ui.common.none')],
                        ['p99', s ? ms(s.latencyMs.p99) : t('ui.common.none')],
                    ])
                );
            }
        });
        edit.addEventListener('click', () => (opts.base ? domainDialog(route, onChanged) : routeDialog(route, onChanged, opts.parent)));
        del.addEventListener('click', async () => {
            const ok = await confirmDialog({
                title: t('ui.routes.deleteTitle', { domain: route.domain }),
                body: opts.subCount ? `${t('ui.routes.deleteBody', { domain: route.domain })} ${t('ui.domains.deleteWithSubs', { domain: route.domain, n: opts.subCount })}` : t('ui.routes.deleteBody', { domain: route.domain }),
                confirm: t('ui.routes.deleteConfirm'),
            });
            if (!ok) return;
            try {
                const data = await api('POST', '/api/vhosts/delete', { domain: route.domain });
                toast(t('ui.routes.deleted', { domain: route.domain }));
                onChanged(data.vhosts);
            } catch (e) {
                fail(e);
            }
        });
        return row;
    }
    // Live upstream list of a route (health badges, weights, canary).
    function upstreamCard(route) {
        const box = h('div', { class: 'card' }, [h('div', { class: 'card__title', text: t('ui.upstreams.title') }), skeleton(2)]);
        if (route.maintenance) return box;
        api('GET', '/api/v1/routes').then(
            (all) => {
                const r = all[route.domain];
                box.lastChild.remove();
                if (!r) return;
                const list = h('ul', { class: 'list' });
                for (const u of r.upstreams) {
                    const badge = u.drain ? chip(t('ui.upstreams.draining'), 'warn') : u.down ? chip(t('ui.routes.down'), 'alert') : chip(t('ui.routes.active'), 'ok');
                    const tags = [u.canary ? t('ui.upstreams.canaryTag', { p: r.canary.percent }) : null, u.backup ? t('ui.upstreams.backupTag') : null, t('ui.upstreams.weightTag', { w: u.weight }), u.protocol === 'https' ? 'HTTPS' : null].filter(Boolean).join(' · ');
                    list.append(h('li', {}, [h('span', { class: 'grow' }, [h('div', { class: 'data', text: u.label }), h('div', { class: 'muted', text: tags })]), badge]));
                }
                box.append(h('p', { class: 'small muted', text: t('ui.upstreams.balanceIs', { b: tCode('upstreams.balance', r.balance) }) }), list);
            },
            (e) => box.append(errorState(e))
        );
        return box;
    }

    // Public status page: switch, host, title, listed routes.
    function statusPageForm() {
        const sp = state.config.statusPage || {};
        const host = input({ value: sp.host || '', spellcheck: 'false', placeholder: 'durum.ornek.com', 'aria-label': t('ui.statusPage.host') });
        const title = input({ value: sp.title || '', maxlength: 80, 'aria-label': t('ui.statusPage.pageTitle') });
        const routes = input({ value: (sp.routes || []).map((r) => (typeof r === 'string' ? r : `${r.domain}=${r.label}`)).join(', '), spellcheck: 'false', 'aria-label': t('ui.statusPage.routes') });
        const form = h('form', { attrs: { novalidate: true } }, [
            toggle({ labelKey: 'ui.statusPage.enable', hintKey: 'ui.statusPage.enableHint', checked: sp.enabled === true, onChange: (v) => saveConfig({ statusPage: { ...(state.config.statusPage || {}), enabled: v } }) }),
            h('div', { class: 'form-grid' }, [field('ui.statusPage.host', host, 'ui.statusPage.hostHint'), field('ui.statusPage.pageTitle', title), field('ui.statusPage.routes', routes, 'ui.statusPage.routesHint')]),
            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })]),
        ]);
        onSubmit(form, () => {
            const list = routes.value
                .split(',')
                .map((x) => x.trim())
                .filter(Boolean)
                .map((x) => {
                    const [domain, label] = x.split('=').map((y) => y.trim());
                    return label ? { domain: domain.toLowerCase(), label } : domain.toLowerCase();
                });
            return saveConfig({ statusPage: { ...(state.config.statusPage || {}), host: host.value.trim().toLowerCase(), title: title.value.trim(), routes: list } });
        });
        return form;
    }

    // API tokens: create (shown once), list, revoke.
    function tokensBox() {
        const box = h('div', {}, [skeleton(1)]);
        async function draw() {
            let r;
            try {
                r = await api('GET', '/api/v1/tokens');
            } catch (e) {
                return clear(box).append(errorState(e));
            }
            clear(box);
            if (!r.tokens.length) box.append(h('p', { class: 'muted', text: t('ui.tokens.empty') }));
            for (const tk of r.tokens) {
                const rm = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.tokens.revoke', { name: tk.name }) } }, [icon('trash')]);
                rm.addEventListener('click', async () => {
                    if (!(await confirmDialog({ title: t('ui.tokens.revokeTitle'), body: t('ui.tokens.revokeBody', { name: tk.name }), confirm: t('ui.common.remove') }))) return;
                    try {
                        await api('POST', '/api/v1/tokens/revoke', { id: tk.id });
                        draw();
                    } catch (e) {
                        fail(e);
                    }
                });
                box.append(
                    h('div', { class: 'cert-row' }, [
                        h('div', { class: 'grow' }, [h('strong', { text: tk.name }), h('div', { class: 'muted data', text: tk.scopes.join(', ') })]),
                        chip(tk.expired ? t('ui.tokens.expired') : tk.expiresAt ? t('ui.tokens.expires', { when: when(tk.expiresAt) }) : t('ui.tokens.noExpiry'), tk.expired ? 'alert' : ''),
                        h('span', { class: 'muted', text: tk.lastUsedAt ? t('ui.tokens.lastUsed', { when: when(tk.lastUsedAt) }) : t('ui.tokens.neverUsed') }),
                        rm,
                    ])
                );
            }
            const name = input({ spellcheck: 'false', placeholder: 'ci-deploy', 'aria-label': t('ui.tokens.name') });
            // A workspace token also has a role: the most it may do, whatever its scopes.
            const wsRole = state.multiUser && state.ws && state.ws !== 'default' ? select(['viewer', 'editor', 'owner'].map((r) => [r, t(`ui.ws.roles.${r}`)]), 'viewer') : null;
            const days = input({ type: 'number', min: 1, max: 3650, placeholder: '90', 'aria-label': t('ui.tokens.days') });
            const boxes = r.scopes.map((sc) => {
                const cb = h('input', { attrs: { type: 'checkbox', value: sc, checked: sc === 'read' } });
                return h('label', { class: 'check' }, [cb, h('span', { class: 'data', text: sc }), h('small', { class: 'muted', text: t(`ui.tokens.scopes.${sc.replace(':', '_')}`) })]);
            });
            const form = h('form', { attrs: { novalidate: true } }, [
                h('div', { class: 'form-grid' }, [field('ui.tokens.name', name), field('ui.tokens.days', days, 'ui.tokens.daysHint'), wsRole ? field('ui.tokens.role', wsRole, 'ui.tokens.roleHint') : null]),
                h('fieldset', { class: 'checks' }, [h('legend', { text: t('ui.tokens.scopesTitle') }), ...boxes]),
                h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.tokens.create'), attrs: { type: 'submit' } })]),
            ]);
            onSubmit(form, async () => {
                const scopes = boxes.map((b) => b.querySelector('input')).filter((cb) => cb.checked).map((cb) => cb.value);
                const res = await api('POST', '/api/v1/tokens', { name: name.value.trim(), scopes, expiresDays: days.value ? Number(days.value) : undefined, ...(wsRole ? { role: wsRole.value } : {}) });
                showOnce({ title: t('ui.tokens.createdTitle'), body: t('ui.tokens.createdBody'), value: res.token });
                draw();
            });
            box.append(form);
        }
        draw();
        return box;
    }

    // Config as code: download the current document; apply happens via API/CLI.
    function ascodeBox() {
        const dl = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.ascode.export'), attrs: { type: 'button' } });
        dl.addEventListener('click', async () => {
            try {
                const doc = await api('GET', '/api/v1/config/export');
                const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
                const a = h('a', { attrs: { href: URL.createObjectURL(blob), download: 'dasiiproxy-config.json' } });
                document.body.append(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(a.href), 1000);
            } catch (e) {
                fail(e);
            }
        });
        return h('div', {}, [h('p', { class: 'muted data', text: t('ui.ascode.commands') }), h('div', { class: 'form-actions' }, [dl])]);
    }

    // Outbound webhooks and plugins: read-only status.
    function automationBox() {
        const box = h('div', {}, [skeleton(2)]);
        Promise.all([api('GET', '/api/v1/webhooks'), api('GET', '/api/v1/plugins')])
            .then(([w, p]) => {
                clear(box);
                box.append(h('h3', { class: 'card__title', text: t('ui.automation.webhooks') }));
                if (!w.hooks.length) box.append(h('p', { class: 'muted', text: t('ui.automation.noWebhooks') }));
                for (const hk of w.hooks) box.append(h('div', { class: 'cert-row' }, [h('strong', { class: 'grow data', text: hk.id }), h('span', { class: 'muted data', text: hk.events.join(', ') })]));
                if (w.hooks.length) box.append(h('div', { class: 'chips' }, [chip(t('ui.automation.deliveries', { ok: num(w.delivered || 0), failed: num(w.failed || 0), queued: num(w.queued || 0) }), w.failed ? 'warn' : 'ok')]));
                box.append(h('h3', { class: 'card__title', text: t('ui.automation.plugins') }));
                if (!p.enabled || !p.plugins.length) box.append(h('p', { class: 'muted', text: t('ui.automation.noPlugins') }));
                for (const pl of p.plugins) {
                    box.append(
                        h('div', { class: 'cert-row' }, [
                            h('strong', { class: 'grow data', text: `${pl.name}${pl.version ? ` ${pl.version}` : ''}` }),
                            chip(pl.loaded ? (pl.disabled ? t('ui.automation.pluginOff') : t('ui.automation.pluginOn')) : t(`ui.automation.pluginErrors.${(pl.error || 'plugins.setup').split('.')[1]}`), pl.loaded && !pl.disabled ? 'ok' : 'alert'),
                        ])
                    );
                }
            })
            .catch((e) => clear(box).append(errorState(e)));
        return box;
    }

    // Cluster workers: one line per worker and a rolling restart button.
    function workersBox() {
        const box = h('div', {}, [skeleton(1)]);
        api('GET', '/api/v1/workers')
            .then((r) => {
                clear(box);
                if (!r.cluster) return box.append(h('p', { class: 'muted', text: t('ui.workers.single') }));
                const list = h('ul', { class: 'rule-list' });
                for (const w of r.workers) list.append(h('li', { class: 'data', text: t('ui.workers.row', { slot: w.slot, role: t(`ui.workers.roles.${w.role}`), pid: w.pid, requests: num(w.requests), rss: bytes(w.rssBytes) }) }));
                const restart = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.workers.restart'), attrs: { type: 'button' } });
                restart.addEventListener('click', async () => {
                    if (!(await confirmDialog({ title: t('ui.workers.restart'), body: t('ui.workers.restartConfirm'), confirm: t('ui.workers.restart'), danger: false }))) return;
                    try {
                        await api('POST', '/api/v1/workers/restart', {});
                        toast(t('ui.workers.restarting'));
                    } catch (e) {
                        fail(e);
                    }
                });
                box.append(list, h('div', { class: 'form-actions' }, [restart]));
            })
            .catch((e) => clear(box).append(errorState(e)));
        return box;
    }

    // Global dasiiATR settings: switch, capacity, reservation, wait.
    function atrSettings(c) {
        const a = c.atr || {};
        const cap = input({ type: 'number', min: 1, max: 1000000, value: a.capacity || 512, 'aria-label': t('ui.atr.capacity') });
        const res = input({ type: 'number', min: 0, max: 1000000, value: a.reservedCritical === undefined ? '' : a.reservedCritical, 'aria-label': t('ui.atr.reserved') });
        const wait = input({ type: 'number', min: 0, max: 60000, value: a.maxWaitMs === undefined ? 2000 : a.maxWaitMs, 'aria-label': t('ui.atr.maxWait') });
        const save = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.common.save'), attrs: { type: 'button' } });
        save.addEventListener('click', () => {
            const next = { ...(state.config.atr || {}), capacity: Number(cap.value), maxWaitMs: Number(wait.value) };
            if (res.value === '') delete next.reservedCritical;
            else next.reservedCritical = Number(res.value);
            saveConfig({ atr: next }).catch(fail);
        });
        return h('div', {}, [
            toggle({ labelKey: 'ui.atr.globalEnable', hintKey: 'ui.atr.globalHint', checked: a.enabled === true, onChange: (v) => saveConfig({ atr: { ...(state.config.atr || {}), enabled: v } }) }),
            field('ui.atr.capacity', cap),
            field('ui.atr.reserved', res),
            field('ui.atr.maxWait', wait),
            h('div', { class: 'form-actions' }, [save]),
        ]);
    }

    // dasiiATR priority class and concurrency quota of a route.
    function atrCard(route, onChanged) {
        const box = h('div', { class: 'card' }, [h('div', { class: 'card__title', text: t('ui.atr.title') })]);
        if (route.maintenance) return box;
        const cls = select(['critical', 'normal', 'low'].map((c) => [c, t(`ui.atr.classes.${c}`)]), route.options.priority || 'normal', { 'aria-label': t('ui.atr.priority') });
        const quota = input({ type: 'number', min: 1, max: 100000, value: route.options.maxConcurrent || '', 'aria-label': t('ui.atr.quota') });
        const save = (patch) =>
            api('POST', '/api/v1/routes/upstreams', { domain: route.domain, ...patch })
                .then((r) => {
                    toast(t('ui.common.saved'));
                    onChanged(r.vhosts);
                })
                .catch(fail);
        cls.addEventListener('change', () => save({ priority: cls.value === 'normal' ? null : cls.value }));
        quota.addEventListener('change', () => save({ maxConcurrent: quota.value ? Number(quota.value) : null }));
        box.append(field('ui.atr.priority', cls, 'ui.atr.priorityHint'), field('ui.atr.quota', quota, 'ui.atr.quotaHint'));
        return box;
    }

    // Microcache and compression switches of a route, with purge.
    function cacheCard(route, onChanged) {
        const box = h('div', { class: 'card' }, [h('div', { class: 'card__title', text: t('ui.cache.title') })]);
        if (route.maintenance) return box;
        const mc = route.options.microcache || { enabled: false, ttl: 5 };
        const ttl = input({ type: 'number', min: 1, max: 10, value: mc.ttl || 5, 'aria-label': t('ui.cache.ttl') });
        const save = (patch) =>
            api('POST', '/api/v1/routes/upstreams', { domain: route.domain, ...patch }).then((r) => {
                toast(t('ui.common.saved'));
                onChanged(r.vhosts);
            });
        const purge = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.cache.purge'), attrs: { type: 'button' } });
        purge.addEventListener('click', async () => {
            try {
                const r = await api('POST', '/api/v1/cache/purge', { domain: route.domain });
                toast(t('ui.cache.purged', { n: num(r.removed) }));
            } catch (e) {
                fail(e);
            }
        });
        ttl.addEventListener('change', () => save({ microcache: { ...mc, enabled: true, ttl: Number(ttl.value) } }).catch(fail));
        box.append(
            toggle({ labelKey: 'ui.cache.enable', hintKey: 'ui.cache.enableHint', checked: mc.enabled === true, onChange: (v) => save({ microcache: v ? { ...mc, enabled: true, ttl: Number(ttl.value) || 5 } : null }) }),
            field('ui.cache.ttl', ttl),
            toggle({ labelKey: 'ui.cache.compress', hintKey: 'ui.cache.compressHint', checked: route.options.compress !== false, onChange: (v) => save({ compress: v ? null : false }) }),
            h('div', { class: 'form-actions' }, [purge])
        );
        return box;
    }

    // Editor for the upstreams of a route: rows, balance, canary.
    function upstreamDialog(route, onChanged) {
        const titleId = 'upstream-dlg';
        const o = route.options || {};
        const rows = (o.upstreams || [{ host: '127.0.0.1', port: route.port }]).map((u) => ({ target: u.socket ? `unix:${u.socket}` : `${u.host.includes(':') ? `[${u.host}]` : u.host}:${u.port}`, weight: u.weight || 1, backup: Boolean(u.backup), drain: Boolean(u.drain), https: u.protocol === 'https', servername: u.servername || '', insecure: u.rejectUnauthorized === false }));
        const canary = o.canary ? { target: o.canary.upstream.socket ? `unix:${o.canary.upstream.socket}` : `${o.canary.upstream.host}:${o.canary.upstream.port}`, percent: o.canary.percent, stickyBy: o.canary.stickyBy || 'ip' } : { target: '', percent: 10, stickyBy: 'ip' };
        let balance = o.balance || 'round-robin';
        const errorBox = h('div', { attrs: { role: 'alert' } });
        const listBox = h('div', { class: 'cond-rows' });
        const toUpstream = (r) => {
            const m = /^unix:(.+)$/.exec(r.target.trim());
            const tcp = /^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$/.exec(r.target.trim()) || /^([^:[\]]+):(\d{1,5})$/.exec(r.target.trim());
            const u = m ? { socket: m[1] } : tcp ? { host: tcp[1], port: Number(tcp[2]) } : { host: r.target.trim(), port: 0 };
            if (Number(r.weight) !== 1) u.weight = Number(r.weight);
            if (r.backup) u.backup = true;
            if (r.drain) u.drain = true;
            if (r.https) {
                u.protocol = 'https';
                if (r.servername) u.servername = r.servername.trim();
                if (r.insecure) u.rejectUnauthorized = false;
            }
            return u;
        };
        function drawRows() {
            clear(listBox);
            rows.forEach((r, i) => {
                const target = input({ value: r.target, spellcheck: 'false', placeholder: '10.0.0.5:3000', 'aria-label': t('ui.upstreams.target') });
                target.addEventListener('input', () => (r.target = target.value));
                const weight = input({ type: 'number', min: 1, max: 100, value: r.weight, 'aria-label': t('ui.upstreams.weight') });
                weight.addEventListener('input', () => (r.weight = weight.value));
                const flags = h('div', { class: 'chips' });
                for (const [k, label] of [['backup', 'ui.upstreams.backup'], ['drain', 'ui.upstreams.drain'], ['https', 'ui.upstreams.https'], ['insecure', 'ui.upstreams.insecure']]) {
                    const cb = h('input', { attrs: { type: 'checkbox', checked: r[k] } });
                    cb.addEventListener('change', () => {
                        r[k] = cb.checked;
                        if (k === 'https') drawRows();
                    });
                    if (k === 'insecure' && !r.https) continue;
                    flags.append(h('label', { class: 'chip chip--plain' }, [cb, t(label)]));
                }
                const rm = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', disabled: rows.length === 1, 'aria-label': t('ui.upstreams.remove') } }, [icon('trash')]);
                rm.addEventListener('click', () => {
                    rows.splice(i, 1);
                    drawRows();
                });
                const cells = [target, weight];
                if (r.https) {
                    const sn = input({ value: r.servername, spellcheck: 'false', placeholder: 'api.ornek.com', 'aria-label': t('ui.upstreams.servername') });
                    sn.addEventListener('input', () => (r.servername = sn.value));
                    cells.push(sn);
                }
                listBox.append(h('div', { class: 'cond-row' }, [...cells, rm]), flags);
            });
            const add = h('button', { class: 'btn btn--secondary btn--compact', attrs: { type: 'button' } }, [icon('plus'), t('ui.upstreams.add')]);
            add.addEventListener('click', () => {
                rows.push({ target: '', weight: 1, backup: false, drain: false, https: false, servername: '', insecure: false });
                drawRows();
            });
            listBox.append(add);
        }
        const bal = select(['round-robin', 'weighted', 'least-conn', 'ip-hash'].map((b) => [b, tCode('upstreams.balance', b)]), balance);
        bal.addEventListener('change', () => (balance = bal.value));
        const cTarget = input({ value: canary.target, spellcheck: 'false', placeholder: '10.0.0.9:3000' });
        const cPercent = input({ type: 'number', min: 0, max: 100, value: canary.percent });
        const cSticky = select([['ip', t('ui.upstreams.stickyIp')], ['session', t('ui.upstreams.stickySession')]], canary.stickyBy);
        const canaryActions = h('div', { class: 'form-actions' });
        const finish = async (action) => {
            if (!(await confirmDialog({ title: t(`ui.upstreams.${action}Title`), body: t(`ui.upstreams.${action}Body`), confirm: t(`ui.upstreams.${action}`), danger: action === 'abort' }))) return;
            try {
                const r = await api('POST', '/api/v1/routes/canary', { domain: route.domain, action });
                toast(t('ui.common.saved'));
                close();
                onChanged(r.vhosts);
            } catch (e) {
                fail(e);
            }
        };
        if (o.canary) {
            const promote = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.upstreams.promote'), attrs: { type: 'button' } });
            const abort = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.upstreams.abort'), attrs: { type: 'button' } });
            promote.addEventListener('click', () => finish('promote'));
            abort.addEventListener('click', () => finish('abort'));
            canaryActions.append(promote, abort);
        }
        const save = h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'button' } });
        const cancel = h('button', { class: 'btn btn--secondary', text: t('ui.common.cancel'), attrs: { type: 'button' } });
        const dialog = h('div', { class: 'dialog dialog--wide', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
            h('h2', { text: t('ui.upstreams.dialogTitle', { domain: route.domain }), attrs: { id: titleId } }),
            h('p', { text: t('ui.upstreams.dialogHelp') }),
            errorBox,
            listBox,
            field('ui.upstreams.balanceLabel', bal, 'ui.upstreams.balanceHint'),
            h('h3', { class: 'small', text: t('ui.upstreams.canary') }),
            h('p', { class: 'small muted', text: t('ui.upstreams.canaryHelp') }),
            h('div', { class: 'form-grid' }, [field('ui.upstreams.canaryTarget', cTarget), field('ui.upstreams.canaryPercent', cPercent), field('ui.upstreams.sticky', cSticky)]),
            canaryActions,
            h('div', { class: 'dialog__actions' }, [cancel, save]),
        ]);
        const close = openLayer(dialog);
        cancel.addEventListener('click', close);
        save.addEventListener('click', async () => {
            clear(errorBox);
            save.disabled = true;
            try {
                const body = { domain: route.domain, upstreams: rows.map(toUpstream), balance, canary: null };
                if (cTarget.value.trim()) body.canary = { upstream: toUpstream({ target: cTarget.value, weight: 1 }), percent: Number(cPercent.value), stickyBy: cSticky.value };
                const r = await api('POST', '/api/v1/routes/upstreams', body);
                toast(t('ui.common.saved'));
                close();
                onChanged(r.vhosts);
            } catch (e) {
                clear(errorBox).append(errorState(e));
            } finally {
                save.disabled = false;
            }
        });
        drawRows();
    }

    function card(title, facts) {
        const dl = h('dl', { class: 'card__facts' });
        for (const [k, v] of facts) dl.append(h('dt', { text: k }), h('dd', { class: 'data', text: v }));
        return h('div', { class: 'card' }, [h('div', { class: 'card__title', text: title }), dl]);
    }
    // Maintenance switch shared by the route dialogs.
    function maintenanceToggle(checked) {
        const box = h('input', { attrs: { type: 'checkbox', checked: Boolean(checked) } });
        const node = h('label', { class: 'toggle' }, [h('span', { class: 'toggle__text' }, [h('strong', { text: t('ui.routes.maintenanceToggle') }), h('small', { text: t('ui.routes.maintenanceHint') })]), box, h('span', { class: 'toggle__track', attrs: { 'aria-hidden': 'true' } })]);
        return { box, node };
    }
    function routeForm(titleText, fields, extra, onSave) {
        const titleId = 'route-dlg';
        const form = h('form', { attrs: { novalidate: true } }, [h('div', { class: 'form-grid' }, fields), ...extra]);
        const cancel = h('button', { class: 'btn btn--secondary', text: t('ui.common.cancel'), attrs: { type: 'button' } });
        const save = h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } });
        form.append(h('div', { class: 'dialog__actions' }, [cancel, save]));
        const dialog = h('div', { class: 'dialog', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [h('h2', { text: titleText, attrs: { id: titleId } }), form]);
        const close = openLayer(dialog);
        cancel.addEventListener('click', close);
        onSubmit(form, async () => {
            await onSave();
            close();
        });
    }
    // A route under a domain (parent) or a stand-alone one. For a new
    // subdomain only the prefix is typed; the parent is fixed.
    function routeDialog(route, onChanged, parent) {
        const domain = input({ value: route ? (parent ? route.domain.slice(0, -parent.length - 1) : route.domain) : '', required: true, autocomplete: 'off', spellcheck: 'false', disabled: Boolean(route), placeholder: parent ? 'api' : 'ornek.com' });
        const port = input({ value: route && !route.maintenance ? route.port : '', inputmode: 'numeric', placeholder: '3000' });
        const maint = maintenanceToggle(route && route.maintenance);
        const nameField = parent
            ? h('label', { class: 'field' }, [h('span', { text: t('ui.domains.sub') }), h('span', { class: 'input-affix' }, [domain, h('span', { class: 'input-affix__text data', text: `.${parent}` })]), h('small', { text: t('ui.domains.subHint') })])
            : field('ui.routes.domain', domain);
        const title = route ? t('ui.routes.editTitle', { domain: route.domain }) : parent ? t('ui.domains.addSubTitle', { domain: parent }) : t('ui.routes.addTitle');
        routeForm(title, [nameField, field('ui.routes.port', port, 'ui.routes.portHint')], [maint.node], async () => {
            let host = route ? route.domain : domain.value.trim().toLowerCase();
            if (!route && parent) {
                if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(host)) throw new Error(t('ui.domains.subInvalid'));
                host = `${host}.${parent}`;
            }
            const data = await api('POST', '/api/vhosts/add', { domain: host, port: maint.box.checked ? 'maintenance' : port.value.trim() });
            toast(t('ui.routes.saved', { domain: host }));
            onChanged(data.vhosts);
        });
    }
    // A domain and its base route, with the catch-all switch (v3.3).
    function domainDialog(route, onChanged) {
        const domain = input({ value: route ? route.domain : '', required: true, autocomplete: 'off', spellcheck: 'false', disabled: Boolean(route), placeholder: 'ornek.com' });
        const port = input({ value: route && !route.maintenance ? route.port : '', inputmode: 'numeric', placeholder: '3000' });
        const maint = maintenanceToggle(route && route.maintenance);
        const catchAll = h('input', { attrs: { type: 'checkbox', checked: Boolean(route && route.options.catchAll) } });
        const catchHint = h('small');
        const catchNode = h('label', { class: 'toggle' }, [h('span', { class: 'toggle__text' }, [h('strong', { text: t('ui.domains.catchAll') }), catchHint]), catchAll, h('span', { class: 'toggle__track', attrs: { 'aria-hidden': 'true' } })]);
        const sync = () => {
            const name = domain.value.trim() || 'ornek.com';
            // Deeper than a registrable domain (a guess: three labels or more,
            // two for a two-letter TLD like .com.tr counts too): the wildcard
            // is outside Cloudflare's free edge certificate.
            const labels = name.split('.');
            const deep = labels.length > 3 || (labels.length === 3 && !(labels[2].length === 2 && labels[1].length <= 3));
            catchHint.textContent = deep ? `${t('ui.domains.catchAllHint', { domain: name })} ${t('ui.domains.catchAllDeep', { domain: name })}` : t('ui.domains.catchAllHint', { domain: name });
            // A maintenance route has no target for subdomains to share.
            catchAll.disabled = maint.box.checked;
            if (maint.box.checked) catchAll.checked = false;
        };
        domain.addEventListener('input', sync);
        maint.box.addEventListener('change', sync);
        sync();
        routeForm(route ? t('ui.routes.editTitle', { domain: route.domain }) : t('ui.domains.addTitle'), [field('ui.routes.domain', domain, 'ui.domains.domainHint'), field('ui.domains.baseRoute', port, 'ui.routes.portHint')], [maint.node, catchNode], async () => {
            const host = route ? route.domain : domain.value.trim().toLowerCase();
            let data = await api('POST', '/api/vhosts/add', { domain: host, port: maint.box.checked ? 'maintenance' : port.value.trim() });
            const was = Boolean(route && route.options.catchAll);
            if (!maint.box.checked && catchAll.checked !== was) data = await api('POST', '/api/v1/routes/upstreams', { domain: host, catchAll: catchAll.checked ? true : null });
            toast(t('ui.routes.saved', { domain: host }));
            onChanged(data.vhosts);
        });
    }

    // --------------------------------------------------- decision drawer
    const resultKind = { pass: 'ok', match: 'alert', skip: 'idle', monitor: 'warn' };
    async function openDecision(id) {
        const titleId = 'decision-title';
        const closeBtn = h('button', { class: 'icon-btn', attrs: { type: 'button', 'aria-label': t('ui.common.close') } }, [icon('close')]);
        const content = h('div', {}, [skeleton(6)]);
        const drawer = h('aside', { class: 'drawer', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
            h('div', { class: 'drawer__head' }, [h('div', {}, [h('div', { class: 'figure', text: t('ui.decision.figure') }), h('h2', { text: t('ui.decision.title'), attrs: { id: titleId } })]), closeBtn]),
            content,
        ]);
        const close = openLayer(drawer, { drawer: true });
        closeBtn.addEventListener('click', close);
        try {
            const d = await api('GET', `/api/decision?id=${encodeURIComponent(id)}`);
            clear(content).append(renderDecision(d, close));
        } catch (e) {
            clear(content).append(h('div', { class: 'panel' }, [errorState(e)]));
        }
    }
    function renderDecision(d, close) {
        const blocked = d.action === 'reject';
        const wrap = h('div');
        wrap.append(
            h('div', { class: 'chips' }, [
                blocked ? chip(t('ui.decision.blocked', { status: d.status }), 'alert') : chip(t('ui.decision.allowed'), 'ok'),
                d.websocket ? chip(t('ui.decision.websocket'), 'plain') : null,
            ])
        );
        if (blocked) {
            wrap.append(h('p', { class: 'small', text: tCode('reasons', d.reason) }));
            if (d.rule) wrap.append(h('p', { class: 'small muted', text: t('ui.decision.rule', { rule: tCode('rules', d.rule) }) }));
        }
        wrap.append(
            card(t('ui.decision.request'), [
                [t('ui.decision.time'), when(d.time)],
                [t('ui.decision.id'), d.id || t('ui.common.none')],
                [t('ui.decision.ip'), d.ip || t('ui.common.none')],
                [t('ui.decision.host'), d.host || t('ui.common.none')],
                [t('ui.decision.path'), `${d.method || ''} ${d.path || ''}`.trim()],
                [t('ui.decision.userAgent'), d.userAgent || t('ui.common.none')],
            ])
        );
        wrap.append(h('h3', { class: 'small', text: t('ui.decision.steps') }), traceList(d.trace || []));
        // A user rule decided: offer to open it in the rule editor.
        if (d.rule && String(d.reason || '').startsWith('rule.')) {
            const open = h('button', { class: 'btn btn--secondary btn--compact', attrs: { type: 'button' } }, [icon('rules'), t('ui.decision.openRule', { rule: d.rule })]);
            open.addEventListener('click', () => {
                try {
                    sessionStorage.setItem('openRule', d.rule);
                } catch {
                    // storage blocked: the page still opens
                }
                if (close) close();
                location.hash = '#/rules';
                if (state.page === 'rules') route();
            });
            wrap.append(h('div', { class: 'form-actions' }, [open]));
        }
        if (d.ip) {
            const banBtn = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.decision.ban'), attrs: { type: 'button' } });
            const allowBtn = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.decision.whitelist'), attrs: { type: 'button' } });
            banBtn.addEventListener('click', () => banIp(d.ip).then((ok) => ok && close && close()));
            allowBtn.addEventListener('click', () => whitelistIp(d.ip).then((ok) => ok && close && close()));
            wrap.append(h('div', { class: 'form-actions' }, [banBtn, allowBtn]));
        }
        return wrap;
    }
    function traceList(trace) {
        const list = h('ol', { class: 'trace' });
        for (const s of trace) {
            list.append(
                h('li', {}, [
                    h('span', { class: 'grow' }, [tCode('checks', s.check), s.detail ? h('span', { class: 'muted data', text: ` · ${s.detail}` }) : null]),
                    chip(tCode('results', s.result), resultKind[s.result] || ''),
                ])
            );
        }
        return list;
    }
    async function banIp(ip) {
        const ok = await confirmDialog({ title: t('ui.bans.banTitle', { ip }), body: t('ui.bans.banBody', { ip }), confirm: t('ui.bans.banConfirm') });
        if (!ok) return false;
        try {
            await api('POST', '/api/bans/add', { target: ip, reason: t('ui.bans.fromDashboard'), durationMinutes: 0 });
            toast(t('ui.bans.banned', { ip }));
            return true;
        } catch (e) {
            fail(e);
            return false;
        }
    }
    // Threat score drawer: score, top signals, reset and whitelist.
    async function openScore(ip, session) {
        const titleId = 'score-title';
        const closeBtn = h('button', { class: 'icon-btn', attrs: { type: 'button', 'aria-label': t('ui.common.close') } }, [icon('close')]);
        const content = h('div', {}, [skeleton(4)]);
        const drawer = h('aside', { class: 'drawer', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
            h('div', { class: 'drawer__head' }, [h('div', {}, [h('div', { class: 'figure', text: t('ui.score.figure') }), h('h2', { text: t('ui.score.title'), attrs: { id: titleId } })]), closeBtn]),
            content,
        ]);
        const close = openLayer(drawer, { drawer: true });
        closeBtn.addEventListener('click', close);
        try {
            const q = `/api/v1/score?ip=${encodeURIComponent(ip)}${session ? `&session=${encodeURIComponent(session)}` : ''}`;
            const e = await api('GET', q);
            clear(content).append(h('p', { class: 'small muted data', text: ip }));
            if (!e.enabled) return content.append(h('p', { class: 'small', text: t('ui.score.disabled') }));
            const kind = e.score >= 75 ? 'alert' : e.score >= 25 ? 'warn' : 'ok';
            content.append(
                h('div', { class: 'score', text: num(e.score, 1) }, [h('small', { text: '/100' })]),
                h('div', { class: `meter meter--${kind}` }, [h('span')]),
                h('p', { class: 'small muted', text: t('ui.score.halfLife', { m: num(e.halfLifeMinutes) }) }),
                h('h3', { class: 'small', text: t('ui.score.signalsTitle') })
            );
            content.querySelector('.meter > span').style.width = `${Math.min(100, e.score)}%`;
            if (!e.signals.length) content.append(h('p', { class: 'small muted', text: t('ui.score.noSignals') }));
            else {
                const tbody = h('tbody');
                for (const sg of e.signals) tbody.append(h('tr', {}, [h('td', { text: t(`ui.score.signals.${sg.name}`) }), h('td', { text: num(sg.value, 1) }), h('td', { text: t('ui.score.signalLine', { count: num(sg.count) }) })]));
                content.append(h('div', { class: 'table-wrap' }, [h('table', { class: 'table' }, [h('thead', {}, [h('tr', {}, ['signal', 'value', 'count'].map((k) => h('th', { text: t(`ui.score.col.${k}`), attrs: { scope: 'col' } })))]), tbody])]));
            }
            const reset = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.score.reset'), attrs: { type: 'button' } });
            const allow = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.decision.whitelist'), attrs: { type: 'button' } });
            reset.addEventListener('click', async () => {
                try {
                    await api('POST', '/api/v1/score/reset', { ip });
                    toast(t('ui.score.resetDone'));
                    close();
                } catch (err) {
                    fail(err);
                }
            });
            allow.addEventListener('click', () => whitelistIp(ip).then((ok) => ok && close()));
            content.append(h('div', { class: 'form-actions' }, [reset, allow]));
        } catch (err) {
            clear(content).append(errorState(err));
        }
    }
    function scoreButton(ip, session) {
        const b = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.score.button'), attrs: { type: 'button', 'aria-label': t('ui.score.open', { ip }) } });
        b.addEventListener('click', () => openScore(ip, session));
        return b;
    }
    async function whitelistIp(ip) {
        const ok = await confirmDialog({ title: t('ui.whitelist.addTitle', { ip }), body: t('ui.whitelist.addBody', { ip }), confirm: t('ui.whitelist.addConfirm'), danger: false });
        if (!ok) return false;
        try {
            await api('POST', '/api/whitelist/add', { ip });
            toast(t('ui.whitelist.added', { ip }));
            return true;
        } catch (e) {
            fail(e);
            return false;
        }
    }

    // ================================================================ pages
    const PAGES = [
        { id: 'overview', icon: 'overview', render: renderOverview },
        { id: 'routes', icon: 'routes', render: renderRoutes },
        { id: 'security', icon: 'security', render: renderSecurity },
        { id: 'rules', icon: 'rules', render: renderRules },
        { id: 'sessions', icon: 'sessions', render: renderSessions },
        { id: 'bans', icon: 'bans', render: renderBans },
        { id: 'logs', icon: 'logs', render: renderLogs },
        // Notification channels, Cloudflare and certificates of the default workspace are the platform's.
        { id: 'integrations', icon: 'integrations', render: renderIntegrations, when: () => !defaultMember() },
        { id: 'certs', icon: 'key', render: renderCerts, when: () => !defaultMember() },
        { sep: true },
        { id: 'settings', icon: 'settings', render: renderSettings },
        { id: 'audit', icon: 'audit', render: renderAudit, when: () => roleAtLeast('owner') },
        // Version updates: machine-wide, the platform owner's.
        { id: 'updates', icon: 'update', render: renderUpdates, when: () => platformScope() && isPlatformAdmin() },
        // Multi-user mode: workspace pages (owner) and platform pages (platform owner).
        { sep: true, when: () => state.multiUser },
        // Users page: the workspace's members (its owner) and, for the
        // platform owner, every account on the same page (3.4.2; it was two
        // pages, members and users).
        { id: 'users', icon: 'sessions', render: (root) => renderUsers(root), when: () => Boolean(state.multiUser) && (isPlatformAdmin() || (Boolean(state.ws) && roleAtLeast('owner'))) },
        { id: 'access', icon: 'audit', render: (root) => renderAccess(root), when: () => inWorkspace() && roleAtLeast('owner') },
        { id: 'workspaces', icon: 'routes', render: (root) => renderWorkspaces(root), when: () => state.multiUser && isPlatformAdmin() },
        { id: 'platformaudit', icon: 'audit', render: (root) => renderPlatformAudit(root), when: () => state.multiUser && isPlatformAdmin() },
    ];
    const visiblePages = () => PAGES.filter((p) => !p.when || p.when());

    // ---------------------------------------------------------- overview
    function renderOverview(root) {
        const search = h('input', { attrs: { type: 'search', placeholder: t('ui.overview.searchPlaceholder'), 'aria-label': t('ui.overview.searchLabel') } });
        const searchBox = h('label', { class: 'search' }, [icon('search'), search, h('span', { class: 'kbd', text: t('ui.common.ctrlK') })]);
        root.append(
            pageHead([t('ui.overview.greeting'), ' ', h('span', { class: 'accent-name', text: t('ui.overview.greetingName') })], t('ui.overview.subtitle'), searchBox)
        );

        const cards = {
            rps: statCard({ tile: 'ok', iconName: 'pulse', labelKey: 'ui.overview.rps' }),
            blocked: statCard({ tile: 'warn', iconName: 'shield-x', labelKey: 'ui.overview.blocked', meter: 'warn' }),
            latency: statCard({ tile: 'blue', iconName: 'clock', labelKey: 'ui.overview.latency' }),
            memory: statCard({ tile: 'lilac', iconName: 'memory', labelKey: 'ui.overview.memory', meter: 'lilac' }),
            posture: statCard({ tile: 'ok', iconName: 'security', labelKey: 'ui.overview.posture', meter: 'ok' }),
        };
        root.append(h('div', { class: 'stats-panel' }, [h('div', { class: 'stats' }, Object.values(cards).map((c) => c.node))]));

        // Traffic chart
        let range = '1h';
        const chartBox = h('div', {}, [skeleton(4)]);
        const legend = h('div', { class: 'legend' }, [h('span', {}, [h('i'), t('ui.overview.legendRequests')]), h('span', {}, [h('i', { class: 'blocked' }), t('ui.overview.legendBlocked')])]);
        const ranges = segmented('range', [['1h', t('ui.overview.range1h')], ['24h', t('ui.overview.range24h')], ['7d', t('ui.overview.range7d')], ['30d', t('ui.overview.range30d')]], range, (v) => {
            range = v;
            loadChart();
            loadCountries();
        }, 'ui.overview.rangeLabel');
        root.append(sectionHead(t('ui.overview.traffic'), null, ranges), h('div', { class: 'panel' }, [chartBox, legend]));
        async function loadChart() {
            try {
                const points = await api('GET', `/api/metrics/history?range=${range}`);
                const total = points.reduce((a, p) => a + p.requests + p.blocked, 0);
                clear(chartBox).append(total ? lineChart(points) : emptyState(t('ui.overview.noTraffic')));
            } catch (e) {
                clear(chartBox).append(errorState(e));
            }
        }
        loadChart();

        // Countries over the same range (CF-IPCountry, trusted only via Cloudflare).
        const countriesHead = h('div', {}, [sectionHead(t('ui.countries.title'))]);
        const countriesBox = h('div', {}, [skeleton(4)]);
        root.append(countriesHead, h('div', { class: 'panel' }, [countriesBox]));
        // Editors may turn a country into a rule: the rule editor opens prefilled.
        const pickCountry =
            roleAtLeast('editor') && !defaultMember()
                ? (code) => {
                      try {
                          sessionStorage.setItem('ruleCountry', code);
                      } catch {
                          // storage blocked: the rules page still opens
                      }
                      location.hash = '#/rules';
                  }
                : null;
        async function loadCountries() {
            try {
                const r = await api('GET', `/api/metrics/countries?range=${range}&limit=10`);
                // Real countries only: XX (unknown) and T1 (Tor) are not ones.
                const n = r.countries.filter((c) => c.code !== 'XX' && c.code !== 'T1').length + r.other.countries;
                clear(countriesHead).append(sectionHead(t('ui.countries.title'), n ? t('ui.countries.count', { n: num(n) }) : null));
                clear(countriesBox).append(r.total.requests ? countryList(r, pickCountry) : emptyState(t('ui.overview.noTraffic')));
            } catch (e) {
                clear(countriesBox).append(errorState(e));
            }
        }
        loadCountries();
        const chartTimer = setInterval(() => {
            loadChart();
            loadCountries();
        }, 60000);

        // Routes
        const routesHead = h('div');
        const rowsBox = h('div', { class: 'rows' }, [skeleton(3)]);
        const more = h('button', { class: 'btn btn--secondary', attrs: { type: 'button', hidden: true } }, [t('ui.common.showMore'), icon('chevron', 'icon icon--14')]);
        let showAll = false;
        more.addEventListener('click', () => {
            showAll = true;
            drawRoutes();
        });
        root.append(routesHead, rowsBox, h('div', { class: 'pager' }, [more]));
        function drawRoutes() {
            const vh = (state.summary && state.summary.vhosts) || {};
            const q = search.value.trim().toLowerCase();
            const all = Object.entries(vh)
                .map(([d, v]) => routeInfo(d, v))
                .filter((r) => !q || r.domain.includes(q) || String(r.port).includes(q));
            clear(routesHead).append(sectionHead(t('ui.overview.routes'), t('ui.overview.routeCount', { n: all.length })));
            clear(rowsBox);
            if (!Object.keys(vh).length) rowsBox.append(emptyState(t('ui.routes.empty')));
            else if (!all.length) rowsBox.append(emptyState(t('ui.common.noMatch', { q: search.value.trim() })));
            const list = showAll || q ? all : all.slice(0, 4);
            for (const r of list) rowsBox.append(routeRow(r, onVhosts));
            more.hidden = showAll || q || all.length <= 4;
        }
        function onVhosts(v) {
            state.summary.vhosts = v;
            drawRoutes();
        }
        search.addEventListener('input', drawRoutes);
        search.addEventListener('keydown', (e) => {
            const q = search.value.trim();
            if (e.key === 'Enter' && /^[0-9a-f-]{36}$/i.test(q)) openDecision(q);
        });

        // Load state (dasiiATR), shown only when capacity management is on.
        const loadLine = h('p', { class: 'muted', attrs: { hidden: true } });
        root.append(loadLine);

        // Recent security events
        const eventsBox = h('div', {}, [skeleton(3)]);
        root.append(sectionHead(t('ui.overview.events')), h('div', { class: 'panel' }, [eventsBox]));

        function update(live) {
            if (!live) return;
            const m = live.metrics;
            const w = m.window;
            const reqs = w.requestsPerSecond * w.seconds;
            const blocked = w.blockedPerSecond * w.seconds;
            cards.rps.set({ text: num(w.requestsPerSecond, 1), context: t('ui.overview.rpsContext', { total: num(m.totals.requests), conns: num(m.connections) }) });
            cards.blocked.set({
                text: reqs ? pct(blocked / reqs) : t('ui.common.none'),
                ratio: reqs ? blocked / reqs : 0,
                context: t('ui.overview.blockedContext', { n: num(m.totals.blocked) }),
            });
            cards.latency.set({
                text: w.latencyMs.p95 === null ? t('ui.common.none') : `≤${num(w.latencyMs.p95)}`,
                unit: w.latencyMs.p95 === null ? '' : t('ui.common.msUnit'),
                context: t('ui.overview.latencyContext', { p50: ms(w.latencyMs.p50), p99: ms(w.latencyMs.p99) }),
            });
            // Machine memory is a platform fact: a workspace summary has none.
            cards.memory.node.hidden = !live.memory;
            if (live.memory) {
                const used = live.memory.total ? (live.memory.total - live.memory.free) / live.memory.total : 0;
                cards.memory.set({ text: pct(used), ratio: used, context: t('ui.overview.memoryContext', { rss: bytes(live.memory.rss), total: bytes(live.memory.total) }) });
            }
            // No score for the default workspace's extra members (the checks are the platform's).
            const p = state.summary && state.summary.posture;
            if (p && p.score === null) cards.posture.set({});
            else if (p) {
                const kind = p.score >= 80 ? 'ok' : p.score >= 50 ? 'warn' : 'alert';
                const failing = p.checks.filter((c) => c.ok === false).length;
                cards.posture.set({
                    text: num(p.score),
                    unit: '/100',
                    ratio: p.score / 100,
                    tileKind: kind,
                    chipList: failing ? [{ text: t('ui.overview.postureOpen', { n: failing }), kind: 'warn' }] : [{ text: t('ui.overview.postureAllGood'), kind: 'ok' }],
                });
            }
            const atr = live.atr;
            loadLine.hidden = !(atr && atr.enabled);
            if (atr && atr.enabled) {
                const queued = atr.queued.critical + atr.queued.normal + atr.queued.low;
                loadLine.textContent = `${t('ui.atr.load')}: ${t('ui.atr.loadLine', { inFlight: num(atr.inFlight), queued: num(queued), shed: num(atr.shed) })}`;
            }
            clear(eventsBox);
            if (!live.recentBlocks.length) eventsBox.append(emptyState(t('ui.overview.noEvents')));
            for (const ev of live.recentBlocks) eventsBox.append(eventButton(ev));
        }
        drawRoutes();
        update(state.live);
        return {
            onLive(live) {
                update(live);
            },
            destroy() {
                clearInterval(chartTimer);
            },
        };
    }
    function eventButton(ev) {
        const b = h('button', { class: 'event', attrs: { type: 'button' } }, [
            h('time', { text: clock(ev.time) }),
            chip(tCode('reasonsShort', ev.reason), 'alert'),
            h('span', { class: 'grow data', text: `${ev.ip || ''} → ${ev.host || ''}${ev.path || ''}` }),
            icon('chevron', 'icon icon--14'),
        ]);
        b.setAttribute('aria-label', t('ui.overview.eventLabel', { ip: ev.ip || '', reason: tCode('reasonsShort', ev.reason) }));
        b.addEventListener('click', () => openDecision(ev.id));
        return b;
    }

    // ------------------------------------------------------------ routes
    // Groups routes into domains: a host is a domain unless a shorter host
    // in the list is its parent; then it is listed under that domain.
    function groupDomains(vh) {
        const hosts = Object.keys(vh).sort((a, b) => a.split('.').length - b.split('.').length || a.localeCompare(b));
        const groups = new Map();
        for (const host of hosts) {
            const parent = [...groups.keys()].find((d) => host.endsWith(`.${d}`));
            if (parent) groups.get(parent).subs.push(routeInfo(host, vh[host]));
            else groups.set(host, { base: routeInfo(host, vh[host]), subs: [] });
        }
        return [...groups.values()].sort((a, b) => a.base.domain.localeCompare(b.base.domain)).map((g) => ({ ...g, subs: g.subs.sort((a, b) => a.domain.localeCompare(b.domain)) }));
    }
    // One block per domain: its base route is the head row (name, health,
    // target, catch-all, actions), its subdomains are flat rows below.
    function domainGroup(g, onChanged) {
        const d = g.base.domain;
        const catchAll = Boolean(g.base.options.catchAll);
        const addSub = h('button', { class: 'btn btn--secondary btn--compact', data: { role: 'platform' }, attrs: { type: 'button', 'aria-label': t('ui.domains.addSubLabel', { domain: d }) } }, [icon('plus'), h('span', { class: 'hide-narrow', text: t('ui.domains.addSub') })]);
        addSub.addEventListener('click', () => routeDialog(null, onChanged, d));
        const base = routeRow(g.base, onChanged, {
            base: true,
            subCount: g.subs.length,
            facts: [catchAll ? chip(t('ui.domains.catchAllOn', { domain: d }), 'ok') : null],
            actions: [addSub],
        });
        const subs = h(
            'div',
            { class: 'domain__subs' },
            g.subs.length ? g.subs.map((r) => routeRow(r, onChanged, { parent: d })) : [h('p', { class: 'domain__empty', text: t(catchAll ? 'ui.domains.noSubsCatchAll' : 'ui.domains.noSubs', { domain: d }) })]
        );
        return h('section', { class: 'domain', attrs: { 'aria-label': d } }, [base, subs]);
    }
    function renderRoutes(root) {
        const search = h('input', { attrs: { type: 'search', placeholder: t('ui.routes.search'), 'aria-label': t('ui.routes.search') } });
        const add = h('button', { class: 'btn btn--primary', data: { role: 'platform' }, attrs: { type: 'button' } }, [icon('plus'), t('ui.domains.add')]);
        root.append(pageHead(t('ui.titles.routes'), t('ui.routes.subtitle'), [h('label', { class: 'search' }, [icon('search'), search]), add]));
        const list = h('div', { class: 'domains' });
        const head = h('div');
        root.append(head, list);
        function draw() {
            const vh = state.summary.vhosts || {};
            const q = search.value.trim().toLowerCase();
            const all = groupDomains(vh);
            const groups = all.filter((g) => !q || g.base.domain.includes(q) || g.subs.some((r) => r.domain.includes(q)));
            clear(head).append(h('p', { class: 'domains__count', text: t('ui.domains.count', { n: all.length, routes: Object.keys(vh).length }) }));
            clear(list);
            if (!Object.keys(vh).length) list.append(emptyState(t('ui.domains.empty')));
            else if (!groups.length) list.append(emptyState(t('ui.common.noMatch', { q: search.value.trim() })));
            for (const g of groups) list.append(domainGroup(g, onChanged));
        }
        function onChanged(v) {
            state.summary.vhosts = v;
            draw();
        }
        add.addEventListener('click', () => domainDialog(null, onChanged));
        search.addEventListener('input', draw);
        const initial = sessionStorageGet('routeSearch');
        if (initial) search.value = initial;
        draw();
        return {};
    }
    function sessionStorageGet(key) {
        try {
            const v = sessionStorage.getItem(key);
            sessionStorage.removeItem(key);
            return v;
        } catch {
            return null;
        }
    }

    // ---------------------------------------------------------- security
    function renderSecurity(root) {
        const c = state.config;
        root.append(pageHead(t('ui.titles.security'), t('ui.security.subtitle')));

        // Posture
        const postureBox = h('div', {}, [skeleton(4)]);
        // What-if tester
        const ip = input({ placeholder: '203.0.113.10', required: true, spellcheck: 'false', autocomplete: 'off' });
        const hosts = Object.keys(state.summary.vhosts || {});
        const host = hosts.length ? select(hosts.map((x) => [x, x]), hosts[0]) : input({ placeholder: 'ornek.com' });
        const path = input({ value: '/', spellcheck: 'false' });
        const ua = input({ value: navigator.userAgent, spellcheck: 'false' });
        const method = select(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => [m, m]), 'GET');
        const result = h('div', { attrs: { 'aria-live': 'polite' } });
        const whatIf = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.whatif.ip', ip), field('ui.whatif.host', host), field('ui.whatif.method', method)]),
            h('div', { class: 'form-grid' }, [field('ui.whatif.path', path), field('ui.whatif.userAgent', ua)]),
            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.whatif.run'), attrs: { type: 'submit' } })]),
            result,
        ]);
        onSubmit(whatIf, async () => {
            const r = await api('POST', '/api/decisions/test', { ip: ip.value.trim(), host: host.value.trim(), url: path.value.trim() || '/', userAgent: ua.value, method: method.value });
            clear(result).append(
                h('div', { class: 'chips' }, [r.action === 'reject' ? chip(t('ui.decision.blocked', { status: r.status }), 'alert') : chip(t('ui.decision.allowed'), 'ok')]),
                r.reason ? h('p', { class: 'small', text: tCode('reasons', r.reason) }) : null,
                traceList(r.trace)
            );
        });
        root.append(h('div', { class: 'grid-2' }, [panel('ui.security.postureTitle', 'ui.security.postureDesc', [postureBox]), panel('ui.whatif.title', 'ui.whatif.desc', [whatIf])]));
        api('GET', '/api/posture')
            .then((p) => {
                state.summary.posture = p;
                if (p.score === null) return void clear(postureBox).append(h('p', { class: 'muted', text: t('ui.common.none') }));
                clear(postureBox).append(h('div', { class: 'score', text: num(p.score) }, [h('small', { text: '/100' })]));
                const list = h('ul', { class: 'list' });
                for (const ch of p.checks) {
                    list.append(
                        h('li', {}, [
                            h('span', { class: 'grow' }, [h('div', { text: t(`ui.posture.${ch.id}.title`) }), ch.ok === false ? h('div', { class: 'muted', text: t(`ui.posture.${ch.id}.fix`) }) : null]),
                            ch.ok === null ? chip(t('ui.posture.unknown'), 'idle') : ch.ok ? chip(t('ui.posture.ok'), 'ok') : chip(t('ui.posture.fail'), 'alert'),
                        ])
                    );
                }
                postureBox.append(list);
            })
            .catch((e) => clear(postureBox).append(errorState(e)));

        // Rate limit
        const limit = input({ type: 'number', min: 1, value: c.rateLimit.limit });
        const windowS = input({ type: 'number', min: 1, value: Math.round(c.rateLimit.window / 1000) });
        const mult = input({ type: 'number', min: 0, value: c.rateLimitBanMultiplier });
        const rlForm = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.security.limit', limit), field('ui.security.window', windowS), field('ui.security.multiplier', mult, 'ui.security.multiplierHint')]),
            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })]),
        ]);
        onSubmit(rlForm, () =>
            saveConfig({ rateLimit: { limit: Number(limit.value), window: Number(windowS.value) * 1000 }, rateLimitBanMultiplier: Number(mult.value) })
        );

        const waf = segmented('waf', [['block', t('ui.security.wafBlock')], ['monitor', t('ui.security.wafMonitor')], ['off', t('ui.security.wafOff')]], c.wafMode, (v) => saveConfig({ wafMode: v }).catch(fail), 'ui.security.wafTitle');

        const policy = { ...(c.botPolicy || {}) };
        const botRows = h('div', { class: 'form-grid form-grid--2' });
        for (const cat of ['ai-training', 'ai-search', 'seo-tools', 'search-engines']) {
            const def = (cat === 'ai-training' || cat === 'ai-search') && c.blockAIBots ? 'block' : 'allow';
            const s = select([['allow', t('ui.security.botAllow')], ['block', t('ui.security.botBlock')]], policy[cat] || def);
            s.addEventListener('change', () => {
                policy[cat] = s.value;
                saveConfig({ botPolicy: policy }).catch(fail);
            });
            botRows.append(field(`ui.bots.${cat}`, s, `ui.bots.${cat}Hint`));
        }

        const hpMinutes = input({ type: 'number', min: 0, value: c.honeypotBanMinutes });
        const hpForm = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.security.honeypotMinutes', hpMinutes, 'ui.security.honeypotMinutesHint')]),
            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })]),
        ]);
        onSubmit(hpForm, () => saveConfig({ honeypotBanMinutes: Number(hpMinutes.value) }));

        root.append(
            h('div', { class: 'grid-2' }, [
                panel('ui.security.rateTitle', 'ui.security.rateDesc', [rlForm]),
                panel('ui.security.botsTitle', 'ui.security.botsDesc', [
                    botRows,
                    toggle({ labelKey: 'ui.security.verifyBots', hintKey: 'ui.security.verifyBotsHint', checked: c.verifySearchBots !== false, onChange: (v) => saveConfig({ verifySearchBots: v }) }),
                ]),
                panel('ui.security.wafTitle', 'ui.security.wafDesc', [waf]),
                panel('ui.security.honeypotTitle', 'ui.security.honeypotDesc', [
                    toggle({ labelKey: 'ui.security.honeypotOn', checked: c.honeypotEnabled !== false, onChange: (v) => saveConfig({ honeypotEnabled: v }) }),
                    hpForm,
                ]),
                panel('ui.security.protectionTitle', null, [
                    toggle({ labelKey: 'ui.security.requireCloudflare', hintKey: 'ui.security.requireCloudflareHint', checked: c.requireCloudflare !== false, onChange: (v) => saveConfig({ requireCloudflare: v }) }),
                    toggle({ labelKey: 'ui.security.maintenance', hintKey: 'ui.security.maintenanceHint', checked: c.maintenanceMode, onChange: (v) => saveConfig({ maintenanceMode: v }) }),
                ]),
            ])
        );

        // Attack mode (Saldiri Modu)
        const attackBox = h('div', {}, [skeleton(3)]);
        root.append(sectionHead(t('ui.attack.title')), panel(null, 'ui.attack.desc', [attackBox]));
        function drawAttack(st) {
            clear(attackBox);
            const kind = st.state === 'attack' ? 'alert' : st.state === 'normal' ? 'ok' : 'warn';
            attackBox.append(
                h('div', { class: 'chips' }, [chip(t(`ui.attack.states.${st.state}`), kind), st.override ? chip(t('ui.attack.override', { mode: st.override }), 'plain') : null]),
                h('p', { class: 'small muted', text: t('ui.attack.since', { when: when(st.since) }) })
            );
            const start = h('button', { class: 'btn btn--danger btn--compact', text: t('ui.attack.start'), attrs: { type: 'button', disabled: st.override === 'on' } });
            const stop = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.attack.stop'), attrs: { type: 'button', disabled: st.override === 'off' } });
            const auto = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.attack.release'), attrs: { type: 'button', disabled: !st.override } });
            const set = async (mode) => {
                try {
                    drawAttack(await api('POST', '/api/v1/attack', { mode }));
                    toast(t('ui.common.saved'));
                } catch (e) {
                    fail(e);
                }
            };
            start.addEventListener('click', async () => {
                if (await confirmDialog({ title: t('ui.attack.startTitle'), body: t('ui.attack.startBody'), confirm: t('ui.attack.start') })) set('on');
            });
            stop.addEventListener('click', () => set('off'));
            auto.addEventListener('click', () => set('auto'));
            attackBox.append(
                h('div', { class: 'form-actions' }, [start, stop, auto]),
                toggle({ labelKey: 'ui.attack.auto', hintKey: 'ui.attack.autoHint', checked: st.auto, onChange: (v) => saveConfig({ attackMode: { ...(state.config.attackMode || {}), enabled: v } }) }),
                h('h3', { class: 'small', text: st.state === 'attack' || st.state === 'recovering' ? t('ui.attack.effectsTitle') : t('ui.attack.effectsInactive') })
            );
            const fx = h('ul', { class: 'list' });
            for (const [k, v] of Object.entries(st.effects || {})) {
                if (v === false || (typeof v === 'number' && v >= 1)) continue;
                fx.append(h('li', { text: t(`ui.attack.effects.${k}`, { v: typeof v === 'number' ? num(v, 2) : '' }) }));
            }
            attackBox.append(fx, h('h3', { class: 'small', text: t('ui.attack.timeline') }));
            if (!st.history.length) attackBox.append(h('p', { class: 'small muted', text: t('ui.attack.timelineEmpty') }));
            const tl = h('ol', { class: 'list' });
            for (const e of st.history.slice(0, 10)) {
                tl.append(h('li', {}, [h('time', { class: 'muted', text: when(e.time) }), h('span', { class: 'grow', text: `${t(`ui.attack.states.${e.from}`)} → ${t(`ui.attack.states.${e.to}`)}` }), h('span', { class: 'muted', text: e.reasons.map((r) => tCode('attack.reasons', r)).join(', ') })]));
            }
            attackBox.append(tl);
        }
        // Attack mode is controlled by the platform owner; the panel is hidden in a workspace.
        if (!platformScope()) clear(attackBox);
        else api('GET', '/api/v1/attack').then(drawAttack, (e) => clear(attackBox).append(errorState(e)));

        // Threat scoring (dasiiShield)
        const ts = { ...(c.threatScore || {}) };
        const tp = { warn: 30, rateLimit: 50, rateLimitPerMinute: 20, ban: 80, ...(ts.policy || {}) };
        const half = input({ type: 'number', min: 1, max: 1440, value: ts.halfLifeMinutes || 30 });
        const warnIn = input({ type: 'number', min: 1, value: tp.warn });
        const rlIn = input({ type: 'number', min: 1, value: tp.rateLimit });
        const banIn = input({ type: 'number', min: 1, value: tp.ban });
        const perMin = input({ type: 'number', min: 1, value: tp.rateLimitPerMinute });
        const scoreForm = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.score.halfLife', half), field('ui.score.warn', warnIn), field('ui.score.rateLimit', rlIn), field('ui.score.ban', banIn), field('ui.score.perMinute', perMin)]),
            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })]),
        ]);
        const scoreSave = (patch) => saveConfig({ threatScore: { ...(state.config.threatScore || {}), ...patch } });
        onSubmit(scoreForm, () =>
            scoreSave({ halfLifeMinutes: Number(half.value), policy: { ...((state.config.threatScore || {}).policy || {}), warn: Number(warnIn.value), rateLimit: Number(rlIn.value), ban: Number(banIn.value), rateLimitPerMinute: Number(perMin.value) } })
        );
        root.append(
            sectionHead(t('ui.score.settingsTitle')),
            panel(null, 'ui.score.settingsDesc', [
                toggle({ labelKey: 'ui.score.enable', hintKey: 'ui.score.enableHint', checked: ts.enabled === true, onChange: (v) => scoreSave({ enabled: v }) }),
                toggle({ labelKey: 'ui.score.policyEnable', hintKey: 'ui.score.policyHint', checked: Boolean(tp.enabled), onChange: (v) => scoreSave({ policy: { ...((state.config.threatScore || {}).policy || {}), enabled: v } }) }),
                scoreForm,
            ])
        );

        // Whitelist
        const wlInput = input({ placeholder: t('ui.whitelist.placeholder'), spellcheck: 'false', autocomplete: 'off' });
        const wlList = h('ul', { class: 'list' });
        const wlForm = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.whitelist.input', wlInput), h('div', {}, [h('button', { class: 'btn btn--primary', text: t('ui.common.add'), attrs: { type: 'submit' } })])]),
        ]);
        function drawWl(list) {
            clear(wlList);
            if (!list.length) wlList.append(h('li', { class: 'muted', text: t('ui.whitelist.empty') }));
            for (const entry of list) {
                const rm = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.whitelist.remove', { ip: entry }) } }, [icon('trash')]);
                rm.addEventListener('click', async () => {
                    if (!(await confirmDialog({ title: t('ui.whitelist.removeTitle', { ip: entry }), body: t('ui.whitelist.removeBody'), confirm: t('ui.common.remove') }))) return;
                    try {
                        const r = await api('POST', '/api/whitelist/delete', { ip: entry });
                        state.config.ipWhitelist = r.whitelist;
                        drawWl(r.whitelist);
                    } catch (e) {
                        fail(e);
                    }
                });
                wlList.append(h('li', {}, [h('span', { class: 'grow data', text: entry }), rm]));
            }
        }
        onSubmit(wlForm, async () => {
            const r = await api('POST', '/api/whitelist/add', { ip: wlInput.value.trim() });
            wlInput.value = '';
            state.config.ipWhitelist = r.whitelist;
            drawWl(r.whitelist);
            toast(t('ui.common.saved'));
        });
        drawWl(c.ipWhitelist || []);
        root.append(sectionHead(t('ui.whitelist.title')), panel(null, 'ui.whitelist.desc', [wlForm, wlList]));
        return {};
    }

    // ---------------------------------------------------------- sessions
    function renderSessions(root) {
        const search = h('input', { attrs: { type: 'search', placeholder: t('ui.sessions.search'), 'aria-label': t('ui.sessions.search') } });
        root.append(pageHead(t('ui.titles.sessions'), t('ui.sessions.subtitle'), h('label', { class: 'search' }, [icon('search'), search])));
        const box = h('div', {}, [skeleton(5)]);
        const pager = h('div', { class: 'pager' });
        root.append(box, pager);
        let page = 1;
        let timer = null;
        async function load() {
            try {
                const data = await api('GET', `/api/sessions/list?page=${page}&search=${encodeURIComponent(search.value.trim())}`);
                clear(box);
                if (!data.items.length) {
                    box.append(emptyState(search.value.trim() ? t('ui.common.noMatch', { q: search.value.trim() }) : t('ui.sessions.empty')));
                } else {
                    const tbody = h('tbody');
                    for (const s of data.items) {
                        const parts = s.fingerprint.split('|');
                        const btn = h('button', { class: 'btn btn--secondary btn--compact', text: s.isBanned ? t('ui.sessions.unban') : t('ui.sessions.ban'), attrs: { type: 'button' } });
                        btn.addEventListener('click', async () => {
                            if (!s.isBanned && !(await confirmDialog({ title: t('ui.bans.banTitle', { ip: s.ip }), body: t('ui.bans.banBody', { ip: s.ip }), confirm: t('ui.bans.banConfirm') }))) return;
                            try {
                                await api('POST', s.isBanned ? '/api/sessions/unban' : '/api/sessions/ban', { ip: s.ip });
                                toast(s.isBanned ? t('ui.bans.unbanned', { ip: s.ip }) : t('ui.bans.banned', { ip: s.ip }));
                                load();
                            } catch (e) {
                                fail(e);
                            }
                        });
                        tbody.append(
                            h('tr', {}, [
                                h('td', { class: 'data', text: s.ip }),
                                h('td', { class: 'data', text: parts[1] || '' }),
                                h('td', { class: 'data', text: parts[2] || '' }),
                                h('td', { class: 'data', text: s.sid }),
                                h('td', {}, [s.isBanned ? chip(t('ui.sessions.banned'), 'alert') : chip(t('ui.sessions.active'), 'ok')]),
                                h('td', { class: 'actions' }, [scoreButton(s.ip, s.sid), btn]),
                            ])
                        );
                    }
                    box.append(
                        h('div', { class: 'table-wrap' }, [
                            h('table', { class: 'table' }, [
                                h('thead', {}, [h('tr', {}, ['ip', 'userAgent', 'language', 'sid', 'status', 'actions'].map((k) => h('th', { text: t(`ui.sessions.col.${k}`), attrs: { scope: 'col' } })))]),
                                tbody,
                            ]),
                        ])
                    );
                }
                clear(pager);
                if (data.totalPages > 1) {
                    const prev = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.common.prev'), attrs: { type: 'button', disabled: page <= 1 } });
                    const next = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.common.next'), attrs: { type: 'button', disabled: page >= data.totalPages } });
                    prev.addEventListener('click', () => {
                        page--;
                        load();
                    });
                    next.addEventListener('click', () => {
                        page++;
                        load();
                    });
                    pager.append(prev, h('span', { text: t('ui.common.pageOf', { page, total: data.totalPages, count: num(data.total) }) }), next);
                }
            } catch (e) {
                clear(box).append(errorState(e));
            }
        }
        search.addEventListener('input', () => {
            clearTimeout(timer);
            timer = setTimeout(() => {
                page = 1;
                load();
            }, 250);
        });
        load();
        return { destroy: () => clearTimeout(timer) };
    }

    // ------------------------------------------------------ server pager
    // Prev / next, "Sayfa x / y" and rows per page for a list the server
    // pages (?page=&pageSize=), like the audit log pager. The rows-per-page
    // choice is kept in this browser under `storageKey`.
    const BANS_PAGE_SIZES = [5, 10, 15, 25, 50];
    const LOGS_PAGE_SIZES = [25, 50, 100, 200];
    function storedPageSize(storageKey, sizes, fallback) {
        try {
            const n = Number(localStorage.getItem(storageKey));
            return sizes.includes(n) ? n : fallback;
        } catch {
            return fallback;
        }
    }
    function serverPager({ storageKey, sizes, fallback, onChange }) {
        const el = h('div', { class: 'pager' });
        const st = { page: 1, size: storedPageSize(storageKey, sizes, fallback) };
        const sizeSelect = select(
            sizes.map((n) => [n, t('ui.common.rows', { n })]),
            st.size
        );
        sizeSelect.addEventListener('change', () => {
            st.size = Number(sizeSelect.value);
            try {
                localStorage.setItem(storageKey, String(st.size));
            } catch {
                // storage blocked: the choice lasts for this page only
            }
            st.page = 1;
            onChange();
        });
        // The query string of the current page.
        const query = () => `page=${st.page}&pageSize=${st.size}`;
        // Draws the controls for a { total, page, totalPages } answer. An
        // unchanged answer (live refresh) keeps the controls, and their focus.
        let drawn = '';
        function draw(res) {
            const key = res && res.total ? `${res.page}/${res.totalPages}/${res.total}` : '';
            if (key) st.page = res.page;
            if (key === drawn) return;
            drawn = key;
            clear(el);
            if (!key) return;
            const prev = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.common.prev'), attrs: { type: 'button', disabled: res.page <= 1 } });
            const next = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.common.next'), attrs: { type: 'button', disabled: res.page >= res.totalPages } });
            prev.addEventListener('click', () => {
                st.page = Math.max(1, st.page - 1);
                onChange();
            });
            next.addEventListener('click', () => {
                st.page++;
                onChange();
            });
            el.append(
                prev,
                h('span', { text: t('ui.common.pageOf', { page: res.page, total: res.totalPages, count: num(res.total) }) }),
                next,
                h('label', { class: 'pager__size' }, [h('span', { text: t('ui.common.perPage') }), sizeSelect])
            );
        }
        return {
            el,
            state: st,
            query,
            draw,
            reset() {
                st.page = 1;
            },
        };
    }

    // -------------------------------------------------------------- bans
    function renderBans(root) {
        root.append(pageHead(t('ui.titles.bans'), t('ui.bans.subtitle'), banTransferActions()));
        const target = input({ placeholder: t('ui.bans.targetPlaceholder'), spellcheck: 'false', autocomplete: 'off', required: true });
        const reason = input({ placeholder: t('ui.bans.reasonPlaceholder'), maxlength: 200 });
        const dur = select([['10', t('ui.bans.d10m')], ['60', t('ui.bans.d1h')], ['1440', t('ui.bans.d24h')], ['10080', t('ui.bans.d7d')], ['0', t('ui.bans.dForever')]], '60');
        const form = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.bans.target', target), field('ui.bans.reason', reason), field('ui.bans.duration', dur), h('div', {}, [h('button', { class: 'btn btn--primary', text: t('ui.bans.add'), attrs: { type: 'submit' } })])]),
        ]);
        const filter = h('input', { attrs: { type: 'search', placeholder: t('ui.bans.search'), 'aria-label': t('ui.bans.search'), maxlength: 200, spellcheck: 'false', autocomplete: 'off' } });
        const box = h('div', {}, [skeleton(5)]);
        // Paged on the server, newest first; the search runs there too.
        const pager = serverPager({ storageKey: 'bansPageSize', sizes: BANS_PAGE_SIZES, fallback: 25, onChange: () => load() });
        root.append(panel('ui.bans.addTitle', 'ui.bans.addDesc', [form]), sectionHead(t('ui.bans.listTitle'), null, h('label', { class: 'search' }, [icon('search'), filter])), box, pager.el);
        onSubmit(form, async () => {
            await api('POST', '/api/bans/add', { target: target.value.trim(), reason: reason.value.trim() || undefined, durationMinutes: Number(dur.value) });
            toast(t('ui.bans.banned', { ip: target.value.trim() }));
            target.value = '';
            reason.value = '';
            pager.reset();
            await load();
        });
        // Only the answer to the latest request is drawn.
        let seq = 0;
        async function load() {
            const mine = ++seq;
            try {
                const res = await api('GET', `/api/bans?${pager.query()}&search=${encodeURIComponent(filter.value.trim())}`);
                if (mine === seq) draw(res);
            } catch (e) {
                if (mine === seq) {
                    clear(box).append(errorState(e));
                    pager.draw(null);
                }
            }
        }
        function draw(res) {
            clear(box);
            pager.draw(res);
            if (!res.items.length) return box.append(emptyState(filter.value.trim() ? t('ui.bans.noMatch') : t('ui.bans.empty')));
            const tbody = h('tbody');
            for (const b of res.items) {
                const rm = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.bans.removeLabel', { ip: b.target }) } }, [icon('trash')]);
                rm.addEventListener('click', async () => {
                    if (!(await confirmDialog({ title: t('ui.bans.removeTitle', { ip: b.target }), body: t('ui.bans.removeBody'), confirm: t('ui.common.remove') }))) return;
                    try {
                        await api('POST', '/api/bans/remove', { target: b.target });
                        toast(t('ui.bans.unbanned', { ip: b.target }));
                        await load();
                    } catch (e) {
                        fail(e);
                    }
                });
                tbody.append(
                    h('tr', {}, [
                        h('td', { class: 'data', text: b.target }),
                        h('td', { class: 'data', text: b.reason }),
                        h('td', {}, [chip(tCode('banSources', b.source), b.source === 'manual' ? 'plain' : 'warn')]),
                        h('td', { text: when(b.createdAt) }),
                        h('td', { text: b.expiresAt ? when(b.expiresAt) : t('ui.bans.permanent') }),
                        h('td', { class: 'actions' }, [b.target.includes('/') ? null : scoreButton(b.target), rm]),
                    ])
                );
            }
            box.append(
                h('div', { class: 'table-wrap' }, [
                    h('table', { class: 'table' }, [h('thead', {}, [h('tr', {}, ['target', 'reason', 'source', 'created', 'expires', 'actions'].map((k) => h('th', { text: t(`ui.bans.col.${k}`), attrs: { scope: 'col' } })))]), tbody]),
                ])
            );
        }
        let filterTimer = null;
        filter.addEventListener('input', () => {
            clearTimeout(filterTimer);
            filterTimer = setTimeout(() => {
                pager.reset();
                load();
            }, 250);
        });
        load();
        return { destroy: () => clearTimeout(filterTimer) };
    }

    // -------------------------------------------------------------- logs
    function renderLogs(root) {
        const idInput = input({ placeholder: t('ui.logs.lookupPlaceholder'), spellcheck: 'false', autocomplete: 'off' });
        const lookup = h('form', { class: 'page-head__actions', attrs: { novalidate: true } }, [h('label', { class: 'search' }, [icon('search'), idInput]), h('button', { class: 'btn btn--primary', text: t('ui.logs.lookup'), attrs: { type: 'submit' } })]);
        lookup.addEventListener('submit', (e) => {
            e.preventDefault();
            const id = idInput.value.trim();
            if (id) openDecision(id);
        });
        idInput.setAttribute('aria-label', t('ui.logs.lookupPlaceholder'));
        root.append(pageHead(t('ui.titles.logs'), t('ui.logs.subtitle'), lookup));

        let tab = 'events';
        let paused = false;
        let timer = null;
        const filter = h('input', { attrs: { type: 'search', placeholder: t('ui.logs.filter'), 'aria-label': t('ui.logs.filter') } });
        const pauseBtn = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.logs.pause'), attrs: { type: 'button', 'aria-pressed': 'false' } });
        const exportJson = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.logs.exportJson'), attrs: { type: 'button' } });
        const exportCsv = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.logs.exportCsv'), attrs: { type: 'button' } });
        // Every tab is paged on the server, newest first; the filter runs there too.
        const pager = serverPager({ storageKey: 'logsPageSize', sizes: LOGS_PAGE_SIZES, fallback: 50, onChange: () => load() });
        const tabs = segmented('logtab', [['events', t('ui.logs.tabEvents')], ['access', t('ui.logs.tabAccess')], ['system', t('ui.logs.tabSystem')]], tab, (v) => {
            tab = v;
            pager.reset();
            load();
        }, 'ui.logs.tabsLabel');
        const box = h('div', {}, [skeleton(6)]);
        root.append(
            h('div', { class: 'section-head' }, [tabs, h('span', { class: 'spacer' }), h('label', { class: 'search' }, [icon('search'), filter]), pauseBtn, exportJson, exportCsv]),
            box,
            pager.el
        );
        pauseBtn.addEventListener('click', () => {
            paused = !paused;
            pauseBtn.textContent = paused ? t('ui.logs.resume') : t('ui.logs.pause');
            pauseBtn.setAttribute('aria-pressed', String(paused));
        });
        function download(name, type, text) {
            const url = URL.createObjectURL(new Blob([text], { type }));
            const a = h('a', { attrs: { href: url, download: name } });
            document.body.append(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
        // Exports take the latest 200 matching events, not only the page shown.
        const exportEvents = () => api('GET', `/api/decisions?blocked=1&limit=200&search=${encodeURIComponent(filter.value.trim())}`);
        exportJson.addEventListener('click', async () => {
            try {
                download('dasiiproxy-olaylar.json', 'application/json', JSON.stringify(await exportEvents(), null, 2));
            } catch (e) {
                fail(e);
            }
        });
        exportCsv.addEventListener('click', async () => {
            try {
                const events = await exportEvents();
                const cols = ['id', 'time', 'ip', 'host', 'method', 'path', 'status', 'reason', 'rule', 'userAgent'];
                const esc = (v) => `"${String(v === null || v === undefined ? '' : v).replace(/"/g, '""')}"`;
                const rows = [cols.join(','), ...events.map((e) => cols.map((c) => esc(c === 'time' ? new Date(e.time).toISOString() : e[c])).join(','))];
                download('dasiiproxy-olaylar.csv', 'text/csv', rows.join('\n'));
            } catch (e) {
                fail(e);
            }
        });
        // Only the answer to the latest request is drawn.
        let seq = 0;
        async function load() {
            const mine = ++seq;
            const showExport = tab === 'events';
            exportJson.hidden = !showExport;
            exportCsv.hidden = !showExport;
            const q = `${pager.query()}&search=${encodeURIComponent(filter.value.trim())}`;
            try {
                if (tab === 'events') {
                    const res = await api('GET', `/api/decisions?blocked=1&${q}`);
                    if (mine !== seq) return;
                    clear(box);
                    pager.draw(res);
                    if (!res.items.length) return box.append(emptyState(t('ui.logs.noEvents')));
                    const tbody = h('tbody');
                    for (const e of res.items) {
                        const open = h('button', { class: 'link data', text: e.id.slice(0, 8), attrs: { type: 'button', 'aria-label': t('ui.logs.openTrace', { id: e.id }) } });
                        open.addEventListener('click', () => openDecision(e.id));
                        tbody.append(
                            h('tr', {}, [
                                h('td', {}, [open]),
                                h('td', { text: clock(e.time) }),
                                h('td', { class: 'data', text: e.ip || '' }),
                                h('td', { class: 'data', text: `${e.host || ''}${e.path || ''}` }),
                                h('td', {}, [chip(tCode('reasonsShort', e.reason), 'alert')]),
                            ])
                        );
                    }
                    box.append(h('div', { class: 'table-wrap' }, [h('table', { class: 'table' }, [h('thead', {}, [h('tr', {}, ['id', 'time', 'ip', 'target', 'reason'].map((k) => h('th', { text: t(`ui.logs.col.${k}`), attrs: { scope: 'col' } })))]), tbody])]));
                } else {
                    const res = await api('GET', `${tab === 'access' ? '/api/access-logs' : '/api/logs'}?${q}`);
                    if (mine !== seq) return;
                    const lines = tab === 'access' ? res.items : res.items.map((l) => `[${l.time}] ${tCode('levels', l.type)} ${l.message}`);
                    clear(box).append(lines.length ? h('pre', { class: 'log', text: lines.join('\n') }) : emptyState(t('ui.logs.noLines')));
                    pager.draw(res);
                }
            } catch (e) {
                if (mine !== seq) return;
                clear(box).append(errorState(e));
                pager.draw(null);
            }
        }
        let filterTimer = null;
        filter.addEventListener('input', () => {
            clearTimeout(filterTimer);
            filterTimer = setTimeout(() => {
                pager.reset();
                load();
            }, 250);
        });
        load();
        // Live refresh on the first page only: older pages would shift under the reader.
        timer = setInterval(() => {
            if (!paused && !document.hidden && pager.state.page === 1) load();
        }, 5000);
        return {
            destroy() {
                clearInterval(timer);
                clearTimeout(filterTimer);
            },
        };
    }

    // ------------------------------------------------------ integrations
    function secretStatus(key) {
        const s = state.config.secrets[key] || {};
        if (s.source === 'env') return chip(t('ui.secret.env'), 'ok');
        return s.set ? chip(t('ui.secret.set'), 'ok') : chip(t('ui.secret.unset'), 'idle');
    }
    function secretForm(key, labelKey, placeholderKey) {
        const box = h('div');
        function draw() {
            const fromEnv = state.config.secrets[key] && state.config.secrets[key].source === 'env';
            const inp = input({ type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: t(placeholderKey), disabled: fromEnv });
            const form = h('form', { attrs: { novalidate: true } }, [
                h('div', { class: 'chips' }, [secretStatus(key)]),
                h('div', { class: 'form-grid' }, [field(labelKey, inp, fromEnv ? 'ui.secret.envHint' : 'ui.secret.hint'), h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit', disabled: fromEnv } })])]),
            ]);
            if (state.config.secrets[key] && state.config.secrets[key].set && !fromEnv) {
                const rm = h('button', { class: 'btn btn--secondary', text: t('ui.secret.clear'), attrs: { type: 'button' } });
                rm.addEventListener('click', async () => {
                    if (!(await confirmDialog({ title: t('ui.secret.clearTitle'), body: t('ui.secret.clearBody'), confirm: t('ui.common.remove') }))) return;
                    try {
                        await saveConfig({ [key]: '' });
                        draw();
                    } catch (e) {
                        fail(e);
                    }
                });
                form.querySelector('.form-actions').append(rm);
            }
            onSubmit(form, async () => {
                if (!inp.value.trim()) return;
                await saveConfig({ [key]: inp.value.trim() });
                draw();
            });
            clear(box).append(form);
        }
        draw();
        return box;
    }
    // ------------------------------------------------------------ certificates
    function renderCerts(root) {
        root.append(pageHead(t('ui.titles.certs'), t('ui.certs.subtitle')));
        const listBox = h('div', {}, [skeleton(3)]);
        const httpsBox = h('div');
        const acmeBox = h('div');
        root.append(
            sectionHead(t('ui.certs.listTitle')),
            h('div', { class: 'panel' }, [listBox]),
            h('div', { class: 'grid-2' }, [
                panel('ui.certs.importTitle', 'ui.certs.importHint', [importForm()]),
                panel('ui.certs.acmeTitle', 'ui.certs.acmeHint', [acmeBox]),
                panel('ui.certs.httpsTitle', 'ui.certs.httpsHint', [httpsBox]),
                panel('ui.certs.originPullTitle', 'ui.certs.originPullHint', [originPullForm()]),
            ])
        );
        let status = null;
        async function load() {
            try {
                status = await api('GET', '/api/v1/certs');
                draw();
            } catch (e) {
                clear(listBox).append(errorState(e));
            }
        }
        function draw() {
            clear(listBox);
            if (!status.certs.length) listBox.append(emptyState(t('ui.certs.empty')));
            for (const c of status.certs) {
                const kind = c.expired ? 'alert' : c.daysLeft < 21 ? 'warn' : 'ok';
                const del = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.certs.delete', { name: c.name }) } }, [icon('trash')]);
                del.addEventListener('click', async () => {
                    if (!(await confirmDialog({ title: t('ui.certs.deleteTitle'), body: t('ui.certs.deleteBody', { name: c.name }), confirm: t('ui.common.remove') }))) return;
                    try {
                        await api('POST', '/api/v1/certs/delete', { name: c.name });
                        toast(t('ui.certs.deleted'));
                        load();
                    } catch (e) {
                        fail(e);
                    }
                });
                listBox.append(
                    h('div', { class: 'cert-row' }, [
                        h('div', { class: 'grow' }, [h('strong', { class: 'data', text: c.name }), h('div', { class: 'muted data', text: c.names.join(', ') })]),
                        chip(c.expired ? t('ui.certs.expired') : t('ui.certs.daysLeft', { n: num(c.daysLeft) }), kind),
                        c.cloudflareOrigin ? chip(t('ui.certs.cloudflareOrigin')) : chip(c.issuer || t('ui.common.none')),
                        h('span', { class: 'muted', text: when(c.validTo) }),
                        del,
                    ])
                );
            }
            drawHttps();
            drawAcme();
        }
        function drawHttps() {
            const s = status.https;
            const c = state.config.https || {};
            clear(httpsBox).append(
                h('div', { class: 'chips' }, [chip(s.listening ? t('ui.certs.listening', { port: s.port }) : t('ui.certs.notListening'), s.listening ? 'ok' : '')]),
                toggle({ labelKey: 'ui.certs.httpsEnable', hintKey: 'ui.certs.restartHint', checked: c.enabled === true, onChange: (v) => saveConfig({ https: { ...c, enabled: v } }) }),
                toggle({
                    labelKey: 'ui.certs.originPullEnable',
                    hintKey: status.originPullCa ? 'ui.certs.restartHint' : 'ui.certs.originPullNeedsCa',
                    checked: c.originPull === true,
                    disabled: !status.originPullCa && c.originPull !== true,
                    onChange: (v) => saveConfig({ https: { ...(state.config.https || {}), originPull: v } }),
                })
            );
        }
        function drawAcme() {
            const a = status.acme;
            const c = state.config.acme || {};
            const domains = input({ value: (c.domains || []).join(', '), spellcheck: 'false', placeholder: 'ornek.com, www.ornek.com', 'aria-label': t('ui.certs.acmeDomains') });
            const email = input({ type: 'email', value: c.email || '', 'aria-label': t('ui.certs.acmeEmail') });
            const save = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.common.save'), attrs: { type: 'button' } });
            save.addEventListener('click', () =>
                saveConfig({ acme: { ...(state.config.acme || {}), email: email.value.trim(), domains: domains.value.split(',').map((d) => d.trim().toLowerCase()).filter(Boolean) } })
                    .then(load)
                    .catch(fail)
            );
            const issue = h('button', { class: 'btn btn--primary btn--compact', text: t('ui.certs.acmeIssue'), attrs: { type: 'button', disabled: !a.enabled || !a.domains.length || a.running } });
            issue.addEventListener('click', async () => {
                try {
                    await api('POST', '/api/v1/certs/acme', {});
                    toast(t('ui.certs.acmeStarted'));
                    setTimeout(load, 3000);
                } catch (e) {
                    fail(e);
                }
            });
            const line = a.lastError ? chip(t('ui.certs.acmeError', { error: a.lastError }), 'alert') : a.lastIssued ? chip(t('ui.certs.acmeIssued', { when: when(a.lastIssued) }), 'ok') : chip(a.running ? t('ui.certs.acmeRunning') : t('ui.certs.acmeIdle'));
            clear(acmeBox).append(
                toggle({ labelKey: 'ui.certs.acmeEnable', hintKey: 'ui.certs.acmeEnableHint', checked: c.enabled === true, onChange: (v) => saveConfig({ acme: { ...(state.config.acme || {}), enabled: v } }).then(load) }),
                field('ui.certs.acmeDomains', domains, 'ui.certs.acmeDomainsHint'),
                field('ui.certs.acmeEmail', email),
                h('div', { class: 'chips' }, [line]),
                h('div', { class: 'form-actions' }, [save, issue])
            );
        }
        function importForm() {
            const name = input({ spellcheck: 'false', placeholder: 'ornek-com', 'aria-label': t('ui.certs.name') });
            const cert = h('textarea', { class: 'input textarea', attrs: { rows: 6, spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----', 'aria-label': t('ui.certs.cert') } });
            const key = h('textarea', { class: 'input textarea', attrs: { rows: 6, spellcheck: 'false', placeholder: '-----BEGIN PRIVATE KEY-----', 'aria-label': t('ui.certs.key') } });
            const form = h('form', { attrs: { novalidate: true } }, [field('ui.certs.name', name, 'ui.certs.nameHint'), field('ui.certs.cert', cert), field('ui.certs.key', key), h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.certs.import'), attrs: { type: 'submit' } })])]);
            onSubmit(form, async () => {
                await api('POST', '/api/v1/certs', { name: name.value.trim().toLowerCase(), cert: cert.value, key: key.value });
                key.value = '';
                cert.value = '';
                toast(t('ui.certs.imported'));
                load();
            });
            return form;
        }
        function originPullForm() {
            const pem = h('textarea', { class: 'input textarea', attrs: { rows: 5, spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----', 'aria-label': t('ui.certs.originPullCa') } });
            const form = h('form', { attrs: { novalidate: true } }, [field('ui.certs.originPullCa', pem), h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--secondary', text: t('ui.common.save'), attrs: { type: 'submit' } })])]);
            onSubmit(form, async () => {
                await api('POST', '/api/v1/certs/origin-pull-ca', { pem: pem.value });
                pem.value = '';
                toast(t('ui.certs.originPullSaved'));
                load();
            });
            return form;
        }
        load();
    }

    function renderIntegrations(root) {
        const c = state.config;
        root.append(pageHead(t('ui.titles.integrations'), t('ui.integrations.subtitle')));

        const zone = input({ value: c.cfZoneId || '', spellcheck: 'false', placeholder: t('ui.integrations.zonePlaceholder') });
        const pubIp = input({ value: c.serverPublicIp || '', spellcheck: 'false', placeholder: '203.0.113.10' });
        const pubIp6 = input({ value: c.serverPublicIpv6 || '', spellcheck: 'false', placeholder: '2001:db8::10' });
        const cfForm = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.integrations.zone', zone), field('ui.integrations.publicIp', pubIp), field('ui.integrations.publicIpv6', pubIp6)]),
            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })]),
        ]);
        onSubmit(cfForm, () => saveConfig({ cfZoneId: zone.value.trim(), serverPublicIp: pubIp.value.trim(), serverPublicIpv6: pubIp6.value.trim() }));

        const domain = input({ value: c.dpSessionApiDomain || '', spellcheck: 'false', placeholder: 'api.ornek.com' });
        const dpForm = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.integrations.dpDomain', domain, 'ui.integrations.dpDomainHint'), h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })])]),
        ]);
        onSubmit(dpForm, () => saveConfig({ dpSessionApiDomain: domain.value.trim() }));
        const rotate = h('button', { class: 'btn btn--secondary', attrs: { type: 'button' } }, [icon('key'), t('ui.integrations.dpRotate')]);
        const dpStatus = h('div', { class: 'chips' }, [secretStatus('dpSessionApiKey')]);
        rotate.addEventListener('click', async () => {
            const has = c.secrets.dpSessionApiKey && c.secrets.dpSessionApiKey.set;
            if (has && !(await confirmDialog({ title: t('ui.integrations.dpRotateTitle'), body: t('ui.integrations.dpRotateBody'), confirm: t('ui.integrations.dpRotate') }))) return;
            try {
                const r = await api('POST', '/api/dpsession/key', {});
                state.config.secrets.dpSessionApiKey = { set: true, source: 'file' };
                clear(dpStatus).append(secretStatus('dpSessionApiKey'));
                showOnce({ title: t('ui.integrations.dpKeyTitle'), body: t('ui.integrations.dpKeyBody'), value: r.key });
            } catch (e) {
                fail(e);
            }
        });

        const metricsStatus = h('div', { class: 'chips' }, [secretStatus('metricsToken')]);
        const genMetrics = h('button', { class: 'btn btn--secondary', attrs: { type: 'button' } }, [icon('key'), t('ui.integrations.metricsGenerate')]);
        genMetrics.addEventListener('click', async () => {
            const raw = new Uint8Array(32);
            crypto.getRandomValues(raw);
            const token = btoa(String.fromCharCode(...raw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
            try {
                await saveConfig({ metricsToken: token }, 'ui.integrations.metricsSaved');
                clear(metricsStatus).append(secretStatus('metricsToken'));
                showOnce({ title: t('ui.integrations.metricsTitle'), body: t('ui.integrations.metricsBody'), value: token });
            } catch (e) {
                fail(e);
            }
        });

        root.append(
            h('div', { class: 'grid-2' }, [
                panel('ui.integrations.cfTitle', 'ui.integrations.cfDesc', [
                    toggle({ labelKey: 'ui.integrations.cfEnable', hintKey: 'ui.integrations.cfEnableHint', checked: c.enableCloudflare, onChange: (v) => saveConfig({ enableCloudflare: v }) }),
                    cfForm,
                    secretForm('cfApiToken', 'ui.integrations.cfToken', 'ui.integrations.cfTokenPlaceholder'),
                ]),
                panel('ui.integrations.dpTitle', 'ui.integrations.dpDesc', [
                    toggle({ labelKey: 'ui.integrations.dpEnable', hintKey: 'ui.integrations.dpEnableHint', checked: c.enableDpSessionApi, onChange: (v) => saveConfig({ enableDpSessionApi: v }) }),
                    dpForm,
                    dpStatus,
                    h('div', { class: 'form-actions' }, [rotate]),
                ]),
                panel('ui.integrations.discordTitle', 'ui.integrations.discordDesc', [secretForm('discordWebhook', 'ui.integrations.discordUrl', 'ui.integrations.discordPlaceholder')]),
                panel('ui.integrations.metricsTitle', 'ui.integrations.metricsDesc', [metricsStatus, h('div', { class: 'form-actions' }, [genMetrics])]),
            ]),
            sectionHead(t('ui.notify.title')),
            h('div', { class: 'grid-2' }, [
                panel('ui.notify.channelsTitle', 'ui.notify.channelsHint', [notifyChannels()]),
                panel('ui.notify.rulesTitle', null, [notifyRules()]),
                panel('ui.notify.telegramTitle', 'ui.notify.telegramHint', [secretForm('telegramBotToken', 'ui.notify.telegramToken', 'ui.notify.telegramPlaceholder')]),
                panel('ui.notify.webhookTitle', 'ui.notify.webhookHint', [secretForm('notifyWebhookSecret', 'ui.notify.webhookSecret', 'ui.notify.webhookPlaceholder')]),
            ]),
            sectionHead(t('ui.cfsync.title')),
            h('div', { class: 'grid-2' }, [panel('ui.cfsync.bansTitle', 'ui.cfsync.bansHint', [banSyncBox()]), panel('ui.cfsync.dnsTitle', 'ui.cfsync.dnsHint', [dnsBox()])])
        );
        return {};
    }

    // Notification channels: list with switch, events, severity, test, remove; add form.
    function notifyChannels() {
        const box = h('div');
        const current = () => {
            const n = state.config.notifications || {};
            return Array.isArray(n.channels) ? n.channels.map((c) => ({ ...c })) : [{ id: 'discord', type: 'discord', enabled: true, events: ['*'] }];
        };
        const save = (channels) => saveConfig({ notifications: { ...(state.config.notifications || {}), channels } }).then(draw);
        function draw() {
            clear(box);
            const list = current();
            for (const [i, ch] of list.entries()) {
                const events = input({ value: (ch.events || ['*']).join(', '), spellcheck: 'false', 'aria-label': t('ui.notify.events') });
                const sev = select(['info', 'warning', 'critical'].map((s) => [s, t(`ui.notify.severity.${s}`)]), ch.minSeverity || 'info', { 'aria-label': t('ui.notify.minSeverity') });
                const testBtn = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.notify.test'), attrs: { type: 'button' } });
                testBtn.addEventListener('click', async () => {
                    try {
                        await api('POST', '/api/v1/notify/test', { channel: ch.id });
                        toast(t('ui.notify.testSent'));
                    } catch (e) {
                        fail(e);
                    }
                });
                const rm = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.notify.remove', { id: ch.id }) } }, [icon('trash')]);
                rm.addEventListener('click', () => save(list.filter((_, j) => j !== i)).catch(fail));
                const apply = () => {
                    list[i] = { ...ch, events: events.value.split(',').map((e) => e.trim()).filter(Boolean), minSeverity: sev.value };
                    save(list).catch(fail);
                };
                events.addEventListener('change', apply);
                sev.addEventListener('change', apply);
                box.append(
                    h('div', { class: 'cert-row' }, [
                        h('div', { class: 'grow' }, [h('strong', { class: 'data', text: ch.id }), h('div', { class: 'muted', text: t(`ui.notify.types.${ch.type}`) + (ch.chatId ? ` · ${ch.chatId}` : '') + (ch.url ? ` · ${ch.url}` : '') })]),
                        toggle({ labelKey: 'ui.notify.enabled', checked: ch.enabled !== false, onChange: (v) => ((list[i] = { ...ch, enabled: v }), save(list)) }),
                        field('ui.notify.events', events),
                        field('ui.notify.minSeverity', sev),
                        testBtn,
                        rm,
                    ])
                );
            }
            const type = select(['telegram', 'webhook', 'discord'].map((x) => [x, t(`ui.notify.types.${x}`)]), 'telegram', { 'aria-label': t('ui.notify.type') });
            const id = input({ spellcheck: 'false', placeholder: 'ops', 'aria-label': t('ui.notify.id') });
            const target = input({ spellcheck: 'false', placeholder: t('ui.notify.targetPlaceholder'), 'aria-label': t('ui.notify.target') });
            const add = h('button', { class: 'btn btn--primary btn--compact', text: t('ui.notify.add'), attrs: { type: 'button' } });
            add.addEventListener('click', () => {
                const ch = { id: id.value.trim().toLowerCase(), type: type.value, enabled: true, events: ['*'] };
                if (ch.type === 'telegram') ch.chatId = target.value.trim();
                if (ch.type === 'webhook') ch.url = target.value.trim();
                save([...current(), ch]).catch(fail);
            });
            box.append(h('div', { class: 'form-grid' }, [field('ui.notify.type', type), field('ui.notify.id', id), field('ui.notify.target', target, 'ui.notify.targetHint'), h('div', { class: 'form-actions' }, [add])]));
        }
        draw();
        return box;
    }

    // Shared rules: cooldown, quiet hours, digest.
    function notifyRules() {
        const n = state.config.notifications || {};
        const q = n.quietHours || {};
        const cooldown = input({ type: 'number', min: 0, max: 1440, value: n.cooldownMinutes === undefined ? 5 : n.cooldownMinutes, 'aria-label': t('ui.notify.cooldown') });
        const digest = input({ type: 'number', min: 0, max: 1440, value: n.digestMinutes === undefined ? 60 : n.digestMinutes, 'aria-label': t('ui.notify.digest') });
        const start = input({ type: 'number', min: 0, max: 23, value: q.start === undefined ? 23 : q.start, 'aria-label': t('ui.notify.quietStart') });
        const end = input({ type: 'number', min: 0, max: 23, value: q.end === undefined ? 7 : q.end, 'aria-label': t('ui.notify.quietEnd') });
        const form = h('form', { attrs: { novalidate: true } }, [
            toggle({ labelKey: 'ui.notify.quiet', hintKey: 'ui.notify.quietHint', checked: q.enabled === true, onChange: (v) => saveConfig({ notifications: { ...(state.config.notifications || {}), quietHours: { ...((state.config.notifications || {}).quietHours || {}), enabled: v } } }) }),
            h('div', { class: 'form-grid' }, [field('ui.notify.quietStart', start), field('ui.notify.quietEnd', end), field('ui.notify.cooldown', cooldown, 'ui.notify.cooldownHint'), field('ui.notify.digest', digest, 'ui.notify.digestHint')]),
            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })]),
        ]);
        onSubmit(form, () => {
            const cur = state.config.notifications || {};
            return saveConfig({ notifications: { ...cur, cooldownMinutes: Number(cooldown.value), digestMinutes: Number(digest.value), quietHours: { ...(cur.quietHours || {}), start: Number(start.value), end: Number(end.value) } } });
        });
        return form;
    }

    // Cloudflare ban sync: switch, mode, plan, run.
    function banSyncBox() {
        const box = h('div');
        async function draw(st) {
            const c = state.config.cloudflareBanSync || {};
            const mode = select([['dry-run', t('ui.cfsync.modeDry')], ['apply', t('ui.cfsync.modeApply')]], c.mode || 'dry-run', { 'aria-label': t('ui.cfsync.mode') });
            mode.addEventListener('change', () => saveConfig({ cloudflareBanSync: { ...(state.config.cloudflareBanSync || {}), mode: mode.value } }).catch(fail));
            const run = (apply) => async () => {
                try {
                    draw(await api('POST', '/api/v1/cloudflare/bans/sync', { apply }));
                } catch (e) {
                    fail(e);
                }
            };
            const plan = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.cfsync.plan'), attrs: { type: 'button' } });
            plan.addEventListener('click', run(false));
            const apply = h('button', { class: 'btn btn--primary btn--compact', text: t('ui.cfsync.apply'), attrs: { type: 'button', disabled: (c.mode || 'dry-run') !== 'apply' } });
            apply.addEventListener('click', run(true));
            const p = st && st.plan;
            clear(box).append(
                toggle({ labelKey: 'ui.cfsync.enable', hintKey: 'ui.cfsync.enableHint', checked: c.enabled === true, onChange: (v) => saveConfig({ cloudflareBanSync: { ...(state.config.cloudflareBanSync || {}), enabled: v } }).then(() => draw(st)) }),
                field('ui.cfsync.mode', mode, 'ui.cfsync.modeHint'),
                h('div', { class: 'chips' }, [
                    st && st.lastError ? chip(t('ui.cfsync.error', { error: st.lastError }), 'alert') : null,
                    p ? chip(t('ui.cfsync.planLine', { create: num(p.create.length), del: num(p.delete.length), foreign: num(p.foreign), skipped: num(p.skipped.length) }), p.drift ? 'warn' : 'ok') : chip(t('ui.cfsync.noRun')),
                    st && st.mode === 'apply' ? chip(t('ui.cfsync.applied', { created: num(st.applied.created), deleted: num(st.applied.deleted), failed: num(st.applied.failed) })) : null,
                ]),
                h('div', { class: 'form-actions' }, [plan, apply])
            );
        }
        api('GET', '/api/v1/cloudflare/bans').then(draw).catch((e) => clear(box).append(errorState(e)));
        return box;
    }

    // DNS state of every route with a fix button for missing records.
    function dnsBox() {
        const box = h('div', {}, [skeleton(2)]);
        const load = () =>
            api('GET', '/api/v1/cloudflare/dns')
                .then((r) => {
                    clear(box);
                    if (!r.routes.length) return box.append(emptyState(t('ui.routes.empty')));
                    // One row per DNS name; a catch-all route also has its
                    // "*.<domain>" wildcard. Fix syncs both names of the route.
                    const row = (domain, name, state) => {
                        const kind = state === 'ok' ? 'ok' : state === 'off' || state === 'foreign' ? '' : 'warn';
                        const fix = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.cfsync.fix'), attrs: { type: 'button', hidden: !['missing', 'differs'].includes(state) } });
                        fix.addEventListener('click', async () => {
                            try {
                                await api('POST', '/api/v1/cloudflare/dns/sync', { domain });
                                toast(t('ui.common.saved'));
                                load();
                            } catch (e) {
                                fail(e);
                            }
                        });
                        return h('div', { class: 'cert-row' }, [h('strong', { class: 'grow data', text: name }), chip(t(`ui.cfsync.dnsStates.${state}`), kind), fix]);
                    };
                    for (const d of r.routes) {
                        box.append(row(d.domain, d.domain, d.state));
                        if (d.wildcard) box.append(row(d.domain, d.wildcard.name, d.wildcard.state));
                    }
                })
                .catch((e) => clear(box).append(errorState(e)));
        load();
        return box;
    }

    // ---------------------------------------------------------- settings
    function renderSettings(root) {
        const c = state.config;
        root.append(pageHead(t('ui.titles.settings'), t('ui.settings.subtitle')));

        const cur = input({ type: 'password', autocomplete: 'current-password' });
        const next = input({ type: 'password', autocomplete: 'new-password', minlength: 12 });
        const again = input({ type: 'password', autocomplete: 'new-password' });
        const pwForm = h('form', { attrs: { novalidate: true } }, [
            h('input', { class: 'sr-only', attrs: { type: 'text', name: 'username', value: 'admin', autocomplete: 'username', tabindex: -1, 'aria-hidden': 'true', readonly: true } }),
            h('div', { class: 'form-grid' }, [field('ui.password.current', cur), field('ui.password.new', next, 'ui.password.rules'), field('ui.password.confirm', again)]),
            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.password.submit'), attrs: { type: 'submit' } })]),
        ]);
        onSubmit(pwForm, async () => {
            if (next.value !== again.value) throw new Error(t('ui.password.mismatch'));
            const r = await api('POST', '/api/password', { currentPassword: cur.value, newPassword: next.value });
            state.csrf = r.csrfToken;
            cur.value = next.value = again.value = '';
            toast(t('ui.password.changed'));
            startEvents();
        });

        const totpBox = h('div');
        function drawTotp(enabled) {
            clear(totpBox);
            if (enabled) {
                const pw = input({ type: 'password', autocomplete: 'current-password' });
                const code = input({ inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code' });
                const f = h('form', { attrs: { novalidate: true } }, [
                    h('div', { class: 'chips' }, [chip(t('ui.totp.enabled'), 'ok')]),
                    h('div', { class: 'form-grid' }, [field('ui.password.current', pw), field('ui.totp.code', code)]),
                    h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--secondary', text: t('ui.totp.disable'), attrs: { type: 'submit' } })]),
                ]);
                onSubmit(f, async () => {
                    await api('POST', '/api/2fa/disable', { password: pw.value, code: code.value.trim() });
                    toast(t('ui.totp.disabled'));
                    drawTotp(false);
                });
                totpBox.append(f);
            } else {
                const start = h('button', { class: 'btn btn--primary', text: t('ui.totp.setup'), attrs: { type: 'button' } });
                totpBox.append(h('div', { class: 'chips' }, [chip(t('ui.totp.off'), 'warn')]), h('div', { class: 'form-actions' }, [start]));
                start.addEventListener('click', async () => {
                    try {
                        const s = await api('POST', '/api/2fa/setup', {});
                        const code = input({ inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code' });
                        const f = h('form', { attrs: { novalidate: true } }, [
                            h('p', { class: 'small muted', text: t('ui.totp.instructions') }),
                            h('div', { class: 'secret-box' }, [h('code', { class: 'data', text: s.secret })]),
                            h('div', { class: 'secret-box' }, [h('code', { class: 'data', text: s.otpauthUrl })]),
                            h('div', { class: 'form-grid' }, [field('ui.totp.code', code)]),
                            h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.totp.enable'), attrs: { type: 'submit' } })]),
                        ]);
                        onSubmit(f, async () => {
                            await api('POST', '/api/2fa/enable', { code: code.value.trim() });
                            toast(t('ui.totp.enabledToast'));
                            drawTotp(true);
                        });
                        clear(totpBox).append(f);
                        code.focus();
                    } catch (e) {
                        fail(e);
                    }
                });
            }
        }
        drawTotp(Boolean(state.session && state.session.totpEnabled));

        const theme = segmented('theme', [['dark', t('ui.settings.themeDark')], ['light', t('ui.settings.themeLight')]], currentTheme(), (v) => setTheme(v), 'ui.settings.theme');
        const zones = ['Europe/Istanbul', 'UTC', 'Europe/London', 'Europe/Berlin', 'America/New_York', 'Asia/Dubai'];
        if (!zones.includes(c.timezone)) zones.unshift(c.timezone);
        const tz = select(zones.map((z) => [z, z]), c.timezone);
        tz.addEventListener('change', async () => {
            try {
                await saveConfig({ timezone: tz.value });
                state.tz = tz.value;
            } catch (e) {
                fail(e);
            }
        });

        // The language is the platform's; every string is drawn again by a reload.
        const language = select(Object.keys(LANGUAGES).map((l) => [l, t(`ui.settings.languages.${l}`)]), lang);
        language.addEventListener('change', async () => {
            try {
                await saveConfig({ language: language.value });
                location.reload();
            } catch (e) {
                language.value = lang;
                fail(e);
            }
        });

        const retention = input({ type: 'number', min: 0, value: c.accessLogRetentionDays });
        const retForm = h('form', { attrs: { novalidate: true } }, [
            h('div', { class: 'form-grid' }, [field('ui.settings.retention', retention, 'ui.settings.retentionHint'), h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })])]),
        ]);
        onSubmit(retForm, () => saveConfig({ accessLogRetentionDays: Number(retention.value) }));
        const reload = h('button', { class: 'btn btn--secondary', attrs: { type: 'button' } }, [icon('reload'), t('ui.settings.reload')]);
        reload.addEventListener('click', async () => {
            try {
                await api('POST', '/api/reload', {});
                await loadSummary();
                toast(t('ui.settings.reloaded'));
            } catch (e) {
                fail(e);
            }
        });

        // The time zone is the platform's.
        if (!platformScope()) tz.disabled = language.disabled = true;
        root.append(
            h('div', { class: 'grid-2' }, [
                panel('ui.password.title', 'ui.password.desc', [pwForm]),
                panel('ui.totp.title', 'ui.totp.desc', [totpBox]),
                panel('ui.settings.appearance', null, [h('div', { class: 'form-grid' }, [field('ui.settings.theme', theme), field('ui.settings.timezone', tz), field('ui.settings.language', language, 'ui.settings.languageHint')])]),
                isPlatformAdmin() && !inWorkspace() ? multiUserCard() : null,
                inWorkspace() ? workspaceSettingsCard() : null,
                panel('ui.cache.globalTitle', null, [
                    toggle({ labelKey: 'ui.cache.globalEnable', hintKey: 'ui.cache.globalHint', checked: Boolean(c.compression && c.compression.enabled), onChange: (v) => saveConfig({ compression: { ...(state.config.compression || {}), enabled: v } }) }),
                ]),
                panel('ui.atr.globalTitle', null, [atrSettings(c)]),
                panel('ui.workers.title', 'ui.workers.hint', [workersBox()]),
                panel('ui.settings.logsTitle', null, [
                    toggle({ labelKey: 'ui.settings.accessLogs', hintKey: 'ui.settings.accessLogsHint', checked: c.enableAccessLogs, onChange: (v) => saveConfig({ enableAccessLogs: v }) }),
                    toggle({ labelKey: 'ui.settings.hotReload', hintKey: 'ui.settings.hotReloadHint', checked: c.hotDomainDetect, onChange: (v) => saveConfig({ hotDomainDetect: v }) }),
                    toggle({ labelKey: 'ui.settings.staticPages', hintKey: 'ui.settings.staticPagesHint', checked: c.preferDefaultStaticPages !== false, onChange: (v) => saveConfig({ preferDefaultStaticPages: v }) }),
                    retForm,
                    h('div', { class: 'form-actions' }, [reload]),
                ]),
                panel('ui.ascode.title', 'ui.ascode.hint', [ascodeBox()]),
                panel('ui.automation.title', 'ui.automation.hint', [automationBox()]),
                panel('ui.settings.about', null, [
                    card(t('ui.settings.aboutCard'), [
                        [t('ui.settings.version'), state.summary.version],
                        [t('ui.settings.uptime'), duration(state.summary.uptime)],
                        [t('ui.settings.dashboard'), `${c.dashboardHost}:${c.dashboardPort}`],
                    ]),
                    platformScope() && isPlatformAdmin() ? h('div', { class: 'form-actions' }, [h('a', { class: 'btn btn--secondary btn--compact', attrs: { href: '#/updates' } }, [icon('update'), t('ui.updates.openPage')])]) : null,
                ]),
                wide(panel('ui.statusPage.title', 'ui.statusPage.hint', [statusPageForm()])),
                wide(panel('ui.tokens.title', 'ui.tokens.hint', [tokensBox()])),
            ])
        );
        return {};
    }

    // ------------------------------------------------------------- audit
    // Rows per page the audit log offers; the choice is kept in this browser.
    const AUDIT_PAGE_SIZES = [5, 10, 15, 25, 50];
    const AUDIT_PAGE_SIZE_DEFAULT = 10;
    // One page of `total` rows: page clamped to 1..pages, rows [start, end).
    function pageWindow(total, page, size) {
        const pages = Math.max(1, Math.ceil(total / size));
        const p = Math.min(Math.max(1, Math.floor(page) || 1), pages);
        return { page: p, pages, start: (p - 1) * size, end: Math.min(total, p * size) };
    }
    function auditPageSize() {
        try {
            const n = Number(localStorage.getItem('auditPageSize'));
            return AUDIT_PAGE_SIZES.includes(n) ? n : AUDIT_PAGE_SIZE_DEFAULT;
        } catch {
            return AUDIT_PAGE_SIZE_DEFAULT;
        }
    }
    // Epoch ms of midnight starting day (y, m 1-12, d) in time zone `tz`;
    // d may run past the month end (Date.UTC normalizes it).
    function zoneDayStart(y, m, d, tz) {
        const guess = Date.UTC(y, m - 1, d);
        const offset = (ms) => {
            try {
                const p = {};
                for (const part of new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).formatToParts(new Date(ms))) p[part.type] = Number(part.value);
                return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(ms / 1000) * 1000;
            } catch {
                return -new Date(ms).getTimezoneOffset() * 60000;
            }
        };
        const first = guess - offset(guess);
        // A DST change between the guess and the answer moves the offset once.
        return guess - offset(first);
    }
    // Query string of one audit page: filters from the form, days of the
    // date inputs read in the dashboard's time zone, `to` inclusive.
    function auditQuery({ page, size, q, event, from, to }, tz) {
        const sp = new URLSearchParams({ page: String(page), limit: String(size) });
        if (q) sp.set('q', q);
        if (event) sp.set('event', event);
        const day = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(v || '') ? v.split('-').map(Number) : null);
        const f = day(from);
        const e = day(to);
        if (f) sp.set('from', String(zoneDayStart(f[0], f[1], f[2], tz)));
        if (e) sp.set('to', String(zoneDayStart(e[0], e[1], e[2] + 1, tz) - 1));
        return sp.toString();
    }
    function renderAudit(root) {
        root.append(pageHead(t('ui.titles.audit'), t('ui.audit.subtitle')));
        // Filters and paging run on the server over the whole retained log.
        const search = h('input', { attrs: { type: 'search', placeholder: t('ui.audit.search'), 'aria-label': t('ui.audit.search'), maxlength: '200' } });
        const events = lookup('ui.events') || {};
        const eventSelect = select(
            [['', t('ui.audit.eventAll')]].concat(
                Object.keys(events)
                    .map((k) => [k.replace(/_/g, '.'), tCode('events', k)])
                    .sort((x, y) => x[1].localeCompare(y[1], 'tr'))
            ),
            '',
            { 'aria-label': t('ui.audit.eventLabel') }
        );
        const fromInput = input({ type: 'date', 'aria-label': t('ui.audit.from') });
        const toInput = input({ type: 'date', 'aria-label': t('ui.audit.to') });
        const clearBtn = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.audit.clear'), attrs: { type: 'button' } });
        root.append(
            h('div', { class: 'audit-filters', attrs: { role: 'search', 'aria-label': t('ui.audit.filtersLabel') } }, [
                h('label', { class: 'search' }, [icon('search'), search]),
                eventSelect,
                h('label', { class: 'audit-filters__date' }, [h('span', { text: t('ui.audit.from') }), fromInput]),
                h('label', { class: 'audit-filters__date' }, [h('span', { text: t('ui.audit.to') }), toInput]),
                clearBtn,
            ])
        );
        const box = h('div', {}, [skeleton(6)]);
        const pager = h('div', { class: 'pager' });
        root.append(box, pager);
        let page = 1;
        let size = auditPageSize();
        let timer = null;
        let seq = 0;
        const sizeSelect = select(
            AUDIT_PAGE_SIZES.map((n) => [n, t('ui.audit.rows', { n })]),
            size
        );
        sizeSelect.addEventListener('change', () => {
            size = Number(sizeSelect.value);
            try {
                localStorage.setItem('auditPageSize', String(size));
            } catch {
                // storage blocked: the choice lasts for this page only
            }
            page = 1;
            load();
        });
        const filtered = () => Boolean(search.value.trim() || eventSelect.value || fromInput.value || toInput.value);
        function draw(data) {
            clear(box);
            clear(pager);
            if (!data.items.length) return box.append(emptyState(filtered() ? t('ui.audit.noMatch') : t('ui.audit.empty')));
            const w = pageWindow(data.total, page, size);
            const tbody = h('tbody');
            for (const e of data.items) {
                tbody.append(
                    h('tr', {}, [
                        h('td', { text: when(Date.parse(e.time)) }),
                        h('td', { text: tCode('events', e.event) }),
                        h('td', { class: 'data data--nowrap', text: e.ip || '' }),
                        h('td', { class: 'data', text: e.detail ? JSON.stringify(e.detail) : '' }),
                    ])
                );
            }
            box.append(h('div', { class: 'table-wrap' }, [h('table', { class: 'table' }, [h('thead', {}, [h('tr', {}, ['time', 'event', 'ip', 'detail'].map((k) => h('th', { text: t(`ui.audit.col.${k}`), attrs: { scope: 'col' } })))]), tbody])]));
            const prev = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.common.prev'), attrs: { type: 'button', disabled: w.page <= 1 } });
            const next = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.common.next'), attrs: { type: 'button', disabled: w.page >= w.pages } });
            prev.addEventListener('click', () => {
                page = w.page - 1;
                load();
            });
            next.addEventListener('click', () => {
                page = w.page + 1;
                load();
            });
            pager.append(
                prev,
                h('span', { text: t('ui.common.pageOf', { page: w.page, total: w.pages, count: num(data.total) }) }),
                next,
                h('label', { class: 'pager__size' }, [h('span', { text: t('ui.audit.perPage') }), sizeSelect])
            );
        }
        async function load() {
            const mine = ++seq;
            const qs = auditQuery({ page, size, q: search.value.trim(), event: eventSelect.value, from: fromInput.value, to: toInput.value }, state.tz);
            try {
                const data = await api('GET', `/api/audit?${qs}`);
                if (mine !== seq) return; // a newer request is on its way
                // Past the last page (entries rotated out, filters changed): show the last one.
                const w = pageWindow(data.total, page, size);
                if (!data.items.length && data.total > 0 && w.page !== page) {
                    page = w.page;
                    return load();
                }
                draw(data);
            } catch (e) {
                if (mine === seq) clear(box).append(errorState(e));
            }
        }
        function reload() {
            clearTimeout(timer);
            page = 1;
            load();
        }
        search.addEventListener('input', () => {
            clearTimeout(timer);
            timer = setTimeout(reload, 250);
        });
        for (const el of [eventSelect, fromInput, toInput]) el.addEventListener('change', reload);
        clearBtn.addEventListener('click', () => {
            search.value = '';
            eventSelect.value = '';
            fromInput.value = '';
            toInput.value = '';
            reload();
        });
        load();
        return { destroy: () => clearTimeout(timer) };
    }

    // ------------------------------------------------------- rule engine
    function renderRules(root) {
        const RF = window.RulesForm;
        let view = null;
        const addBtn = h('button', { class: 'btn btn--primary', attrs: { type: 'button' } }, [icon('plus'), t('ui.rules.add')]);
        const historyBtn = h('button', { class: 'btn btn--secondary', attrs: { type: 'button' } }, [icon('clock'), t('ui.rules.history')]);
        root.append(pageHead(t('ui.titles.rules'), t('ui.rules.subtitle'), [historyBtn, addBtn]));
        const head = h('div');
        const listBox = h('div', {}, [skeleton(6)]);
        root.append(head, h('p', { class: 'small muted', text: t('ui.rules.orderHelp') }), listBox);

        const nameOf = (it) => (it.builtin ? t(`ui.rules.builtin.${it.check}`) : it.name);
        function modeChip(it) {
            if (!it.enabled) return chip(t('ui.rules.modeOff'), 'idle');
            return it.mode === 'monitor' ? chip(t('ui.rules.modeMonitor'), 'warn') : chip(t('ui.rules.modeEnforce'), 'ok');
        }
        async function call(method, path, body, okKey) {
            try {
                const r = await api(method, path, body);
                view = r;
                draw();
                if (okKey) toast(t(okKey));
                return true;
            } catch (e) {
                fail(e);
                return false;
            }
        }
        function draw() {
            const items = RF.mergedList(view);
            const order = items.map((i) => i.id);
            clear(head).append(sectionHead(t('ui.rules.listTitle'), t('ui.rules.count', { n: view.rules.length, max: view.limits.maxRules }), h('span', { class: 'count-pill', text: t('ui.rules.version', { v: view.version }) })));
            const list = h('ol', { class: 'rule-list', attrs: { 'aria-label': t('ui.rules.listTitle') } });
            items.forEach((it, idx) => list.append(item(it, idx, order)));
            clear(listBox).append(list);
            if (!view.rules.length) listBox.append(h('p', { class: 'small muted', text: t('ui.rules.empty') }));
        }
        function item(it, idx, order) {
            const name = nameOf(it);
            const up = h('button', { class: 'icon-btn', attrs: { type: 'button', disabled: idx === 0, 'aria-label': t('ui.rules.moveUp', { name }) } }, [icon('chevron', 'icon flip')]);
            const down = h('button', { class: 'icon-btn', attrs: { type: 'button', disabled: idx === order.length - 1, 'aria-label': t('ui.rules.moveDown', { name }) } }, [icon('chevron')]);
            up.addEventListener('click', () => call('POST', '/api/v1/rules/reorder', { order: RF.move(order, it.id, -1) }));
            down.addEventListener('click', () => call('POST', '/api/v1/rules/reorder', { order: RF.move(order, it.id, 1) }));
            const sw = h('input', { attrs: { type: 'checkbox', role: 'switch', checked: it.enabled, disabled: Boolean(it.locked) || it.id === 'builtin:country', 'aria-label': t('ui.rules.enable', { name }) } });
            sw.addEventListener('change', async () => {
                if (!(await call('POST', '/api/v1/rules/toggle', { id: it.id, enabled: sw.checked }))) sw.checked = !sw.checked;
            });
            const actions = [up, down, h('label', { class: 'toggle toggle--bare' }, [sw, h('span', { class: 'toggle__track', attrs: { 'aria-hidden': 'true' } })])];
            const canMode = !it.builtin || it.id === 'builtin:waf';
            if (canMode && it.enabled) {
                const mode = select([['monitor', t('ui.rules.modeMonitor')], ['enforce', t('ui.rules.modeEnforce')]], it.mode, { 'aria-label': t('ui.rules.modeOf', { name }) });
                mode.classList.add('select--compact');
                mode.addEventListener('change', () => call('POST', '/api/v1/rules/toggle', { id: it.id, mode: mode.value }));
                actions.push(mode);
            }
            if (it.builtin) {
                const go = h('a', { class: 'icon-btn', attrs: { href: '#/security', 'aria-label': t('ui.rules.builtinSettings', { name }) } }, [icon('settings')]);
                actions.push(go);
            } else {
                const edit = h('button', { class: 'icon-btn', attrs: { type: 'button', 'aria-label': t('ui.rules.edit', { name }) } }, [icon('edit')]);
                const dup = h('button', { class: 'icon-btn', attrs: { type: 'button', 'aria-label': t('ui.rules.duplicate', { name }) } }, [icon('copy')]);
                const del = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.rules.delete', { name }) } }, [icon('trash')]);
                edit.addEventListener('click', () => editor(it));
                dup.addEventListener('click', () => {
                    const copy = { ...it, id: RF.uniqueId(`${it.id}-kopya`, view.rules.map((r) => r.id)), name: t('ui.rules.copyOf', { name }), mode: 'monitor' };
                    editor(copy, true);
                });
                del.addEventListener('click', async () => {
                    if (!(await confirmDialog({ title: t('ui.rules.deleteTitle', { name }), body: t('ui.rules.deleteBody'), confirm: t('ui.rules.deleteConfirm') }))) return;
                    call('POST', '/api/v1/rules/delete', { id: it.id }, 'ui.rules.deleted');
                });
                actions.push(edit, dup, del);
            }
            const li = h('li', { class: 'rule-item', attrs: { draggable: 'true' }, data: { id: it.id } }, [
                h('span', { class: 'rule-item__grip', attrs: { 'aria-hidden': 'true' } }, [icon('grip')]),
                h('div', { class: 'rule-item__main' }, [
                    h('div', { class: 'rule-item__name' }, [h('span', { class: it.builtin ? '' : 'data', text: name }), it.builtin ? chip(t('ui.rules.builtinBadge'), 'plain') : null]),
                    h('div', { class: 'row__facts' }, [
                        modeChip(it),
                        it.builtin ? null : chip(tCode('ruleActions', it.action.type), 'plain'),
                        h('span', { text: t('ui.rules.hits', { h1: num(it.hits.h1), h24: num(it.hits.h24) }) }),
                        h('span', { text: t('ui.rules.priority', { n: it.priority }) }),
                    ]),
                ]),
                h('div', { class: 'rule-item__actions' }, actions),
            ]);
            // Drag to reorder; the arrow buttons do the same from the keyboard.
            li.addEventListener('dragstart', (e) => {
                e.dataTransfer.setData('text/plain', it.id);
                e.dataTransfer.effectAllowed = 'move';
                li.classList.add('is-dragging');
            });
            li.addEventListener('dragend', () => li.classList.remove('is-dragging'));
            li.addEventListener('dragover', (e) => {
                e.preventDefault();
                li.classList.add('is-target');
            });
            li.addEventListener('dragleave', () => li.classList.remove('is-target'));
            li.addEventListener('drop', (e) => {
                e.preventDefault();
                li.classList.remove('is-target');
                const id = e.dataTransfer.getData('text/plain');
                if (order.includes(id) && id !== it.id) call('POST', '/api/v1/rules/reorder', { order: RF.dropBefore(order, id, it.id) });
            });
            return li;
        }

        // ---- editor drawer ----
        function editor(rule, isNew = false) {
            const creating = !rule || isNew;
            const s = rule ? RF.toState(rule) : RF.emptyState();
            const titleId = 'rule-editor-title';
            const closeBtn = h('button', { class: 'icon-btn', attrs: { type: 'button', 'aria-label': t('ui.common.close') } }, [icon('close')]);
            const errorBox = h('div', { attrs: { role: 'alert' } });
            const body = h('div');
            const jsonArea = h('textarea', { class: 'input textarea', attrs: { rows: 16, spellcheck: 'false', 'aria-label': t('ui.rules.jsonView') } });
            let jsonMode = false;
            const result = h('div', { attrs: { 'aria-live': 'polite' } });

            const current = () => (jsonMode ? JSON.parse(jsonArea.value) : RF.toRule(s));
            const candidate = () => {
                const r = current();
                return [...view.rules.filter((x) => x.id !== r.id).map(({ hits, ...rest }) => (void hits, rest)), r];
            };
            const showError = (e) => {
                const friendly = e.code && lookup(`ui.ruleErrors.${codeKey(e.code)}`);
                clear(errorBox).append(h('div', { class: 'state-error', text: typeof friendly === 'string' ? t('ui.rules.errorAt', { message: friendly, path: e.path || '' }) : e.message }));
            };

            function condRows(group) {
                const box = h('div', { class: 'cond-rows' });
                s[group].forEach((row, i) => {
                    const def = RF.fieldDef(row.kind);
                    if (!def.ops.includes(row.op)) row.op = def.ops[0];
                    const kind = select(RF.FIELDS.map((f) => [f.kind, tCode('ruleFields', f.kind)]), row.kind, { 'aria-label': t('ui.rules.field') });
                    kind.addEventListener('change', () => {
                        row.kind = kind.value;
                        row.value = '';
                        redraw();
                    });
                    const op = select(def.ops.map((o) => [o, tCode('ruleOps', o)]), row.op, { 'aria-label': t('ui.rules.operator') });
                    op.addEventListener('change', () => {
                        row.op = op.value;
                        redraw();
                    });
                    let value;
                    if (row.op === 'exists') {
                        value = select([['true', t('ui.rules.existsYes')], ['false', t('ui.rules.existsNo')]], String(row.value) === 'false' ? 'false' : 'true', { 'aria-label': t('ui.rules.value') });
                        row.value = value.value;
                    } else if (def.type === 'uaClass' && (row.op === 'eq' || row.op === 'neq')) {
                        value = select(RF.UA_CLASSES.map((c) => [c, t(`ui.bots.${c}`)]), row.value || RF.UA_CLASSES[0], { 'aria-label': t('ui.rules.value') });
                        row.value = value.value;
                    } else {
                        value = input({ value: row.value, spellcheck: 'false', 'aria-label': t('ui.rules.value'), placeholder: tCode('rulePlaceholders', def.type) });
                    }
                    value.addEventListener('input', () => (row.value = value.value));
                    value.addEventListener('change', () => (row.value = value.value));
                    const cells = [kind];
                    if (def.named) {
                        const name = input({ value: row.name, spellcheck: 'false', 'aria-label': t('ui.rules.fieldName'), placeholder: row.kind === 'header' ? 'x-api-key' : 'id' });
                        name.addEventListener('input', () => (row.name = name.value));
                        cells.push(name);
                    }
                    const rm = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.rules.removeCondition') } }, [icon('trash')]);
                    rm.addEventListener('click', () => {
                        s[group].splice(i, 1);
                        redraw();
                    });
                    box.append(h('div', { class: 'cond-row' }, [...cells, op, value, rm]));
                });
                const add = h('button', { class: 'btn btn--secondary btn--compact', attrs: { type: 'button' } }, [icon('plus'), t('ui.rules.addCondition')]);
                add.addEventListener('click', () => {
                    s[group].push({ kind: 'path', name: '', op: 'startsWith', value: '' });
                    redraw();
                });
                box.append(add);
                return box;
            }

            function actionFields() {
                const a = s.action;
                const bind = (el, key) => {
                    el.addEventListener('input', () => (a[key] = el.value));
                    el.addEventListener('change', () => (a[key] = el.value));
                    return el;
                };
                const type = select(RF.ACTIONS.map((x) => [x, tCode('ruleActions', x)]), a.type);
                type.addEventListener('change', () => {
                    a.type = type.value;
                    if (a.type === 'redirect' && ![301, 302, 307, 308].includes(Number(a.status))) a.status = 302;
                    if (a.type === 'block' && ![400, 401, 403, 404, 410, 429, 451, 503].includes(Number(a.status))) a.status = 403;
                    redraw();
                });
                const grid = h('div', { class: 'form-grid' }, [field('ui.rules.action', type, `ui.ruleActionHelp.${a.type}`)]);
                if (a.type === 'block') {
                    grid.append(
                        field('ui.rules.status', bind(select([400, 401, 403, 404, 410, 429, 451, 503].map((c) => [c, String(c)]), a.status), 'status')),
                        field('ui.rules.message', bind(select([['', t('ui.rules.messageNone')], ...['default', 'region', 'maintenance', 'tooMany'].map((m) => [m, t(`proxy.ruleMessages.${m}`)])], a.message), 'message'))
                    );
                } else if (a.type === 'rate_limit') {
                    grid.append(
                        field('ui.rules.rateKey', bind(select([['ip', t('ui.rules.keyIp')], ['ip+host', t('ui.rules.keyIpHost')], ['ip+path', t('ui.rules.keyIpPath')]], a.key), 'key')),
                        field('ui.rules.rateLimit', bind(input({ type: 'number', min: 1, value: a.limit }), 'limit')),
                        field('ui.rules.rateWindow', bind(input({ type: 'number', min: 1, max: 3600, value: a.window }), 'window'))
                    );
                } else if (a.type === 'tag') grid.append(field('ui.rules.tag', bind(input({ value: a.tag, spellcheck: 'false' }), 'tag')));
                else if (a.type === 'redirect') {
                    grid.append(field('ui.rules.status', bind(select([301, 302, 307, 308].map((c) => [c, String(c)]), a.status), 'status')), field('ui.rules.location', bind(input({ value: a.location, spellcheck: 'false', placeholder: '/yeni-adres' }), 'location'), 'ui.rules.locationHint'));
                } else if (a.type === 'set_header') {
                    grid.append(
                        field('ui.rules.headerTarget', bind(select([['response', t('ui.rules.targetResponse')], ['request', t('ui.rules.targetRequest')]], a.target), 'target')),
                        field('ui.rules.headerName', bind(input({ value: a.name, spellcheck: 'false', placeholder: 'x-frame-options' }), 'name')),
                        field('ui.rules.headerValue', bind(input({ value: a.value, spellcheck: 'false' }), 'value'))
                    );
                } else if (a.type === 'route') {
                    const hosts = Object.keys((state.summary && state.summary.vhosts) || {});
                    grid.append(field('ui.rules.routeTo', bind(hosts.length ? select(hosts.map((x) => [x, x]), a.to || hosts[0]) : input({ value: a.to }), 'to')));
                    if (hosts.length && !a.to) a.to = hosts[0];
                }
                return grid;
            }

            function redraw() {
                clear(body);
                if (jsonMode) return body.append(jsonArea);
                const name = input({ value: s.name, maxlength: 100, required: true });
                const id = input({ value: s.id, spellcheck: 'false', disabled: !creating });
                name.addEventListener('input', () => {
                    s.name = name.value;
                    if (creating && !isNew && !id.dataset.touched) {
                        s.id = RF.uniqueId(RF.slug(name.value), view.rules.map((r) => r.id));
                        id.value = s.id;
                    }
                });
                id.addEventListener('input', () => {
                    s.id = id.value;
                    id.dataset.touched = '1';
                });
                const prio = input({ type: 'number', min: 0, max: 100000, value: s.priority });
                prio.addEventListener('input', () => (s.priority = prio.value));
                const hosts = input({ value: s.hosts, spellcheck: 'false' });
                hosts.addEventListener('input', () => (s.hosts = hosts.value));
                const stop = h('input', { attrs: { type: 'checkbox', checked: s.stopOnMatch } });
                stop.addEventListener('change', () => (s.stopOnMatch = stop.checked));
                body.append(
                    h('div', { class: 'form-grid' }, [field('ui.rules.name', name), field('ui.rules.id', id, 'ui.rules.idHint')]),
                    field('ui.rules.mode', segmented('rule-mode', [['monitor', t('ui.rules.modeMonitor')], ['enforce', t('ui.rules.modeEnforce')]], s.mode, (v) => (s.mode = v), 'ui.rules.mode'), 'ui.rules.modeHint'),
                    h('div', { class: 'form-grid' }, [field('ui.rules.priorityLabel', prio, 'ui.rules.priorityHint'), field('ui.rules.hosts', hosts, 'ui.rules.hostsHint')]),
                    h('h3', { class: 'small', text: t('ui.rules.whenAll') }),
                    condRows('all'),
                    h('h3', { class: 'small', text: t('ui.rules.whenAny') }),
                    condRows('any'),
                    h('h3', { class: 'small', text: t('ui.rules.then') }),
                    actionFields(),
                    h('label', { class: 'toggle' }, [h('span', { class: 'toggle__text' }, [h('strong', { text: t('ui.rules.stopOnMatch') }), h('small', { text: t('ui.rules.stopOnMatchHint') })]), stop, h('span', { class: 'toggle__track', attrs: { 'aria-hidden': 'true' } })])
                );
            }

            const jsonBtn = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.rules.jsonView'), attrs: { type: 'button', 'aria-pressed': 'false' } });
            jsonBtn.addEventListener('click', () => {
                clear(errorBox);
                try {
                    if (jsonMode) Object.assign(s, RF.toState(JSON.parse(jsonArea.value)));
                    else jsonArea.value = JSON.stringify(RF.toRule(s), null, 2);
                } catch {
                    return showError({ message: t('ui.rules.jsonInvalid') });
                }
                jsonMode = !jsonMode;
                jsonBtn.textContent = t(jsonMode ? 'ui.rules.formView' : 'ui.rules.jsonView');
                jsonBtn.setAttribute('aria-pressed', String(jsonMode));
                redraw();
            });

            // Test with a made-up request, and replay on recent traffic.
            const tIp = input({ value: '203.0.113.10', spellcheck: 'false' });
            const routeHosts = Object.keys((state.summary && state.summary.vhosts) || {});
            const tHost = routeHosts.length ? select(routeHosts.map((x) => [x, x]), routeHosts[0]) : input({ placeholder: 'ornek.com' });
            const tUrl = input({ value: '/', spellcheck: 'false' });
            const testBtn = h('button', { class: 'btn btn--secondary', text: t('ui.rules.test'), attrs: { type: 'button' } });
            const dryBtn = h('button', { class: 'btn btn--secondary', text: t('ui.rules.dryRun'), attrs: { type: 'button' } });
            testBtn.addEventListener('click', async () => {
                clear(errorBox);
                try {
                    const r = await api('POST', '/api/v1/rules/test', { request: { ip: tIp.value.trim(), host: tHost.value.trim(), url: tUrl.value.trim() || '/', headers: { 'user-agent': navigator.userAgent } }, rules: candidate() });
                    const mine = r.matched.some((m) => m.id === current().id);
                    clear(result).append(
                        h('div', { class: 'chips' }, [
                            r.action === 'proxy' ? chip(t('ui.decision.allowed'), 'ok') : chip(tCode('ruleOutcomes', r.action), 'alert'),
                            mine ? chip(t('ui.rules.testMatched'), 'warn') : chip(t('ui.rules.testNotMatched'), 'idle'),
                        ]),
                        traceList(r.trace)
                    );
                } catch (e) {
                    showError(e);
                }
            });
            dryBtn.addEventListener('click', async () => {
                clear(errorBox);
                try {
                    const r = await api('POST', '/api/v1/rules/dry-run', { rules: candidate() });
                    clear(result);
                    if (!r.samples) return result.append(emptyState(t('ui.rules.dryRunEmpty')));
                    result.append(h('p', { class: 'small', text: t('ui.rules.dryRunSummary', { samples: num(r.samples), changed: num(r.changed), blocked: num(r.final.reject + r.final.drop) }) }));
                    const tbody = h('tbody');
                    for (const row of r.rules) {
                        const known = RF.mergedList(view).find((x) => x.id === row.id);
                        tbody.append(h('tr', {}, [h('td', { class: 'data', text: known ? nameOf(known) : row.id }), h('td', {}, [row.mode === 'monitor' ? chip(t('ui.rules.modeMonitor'), 'warn') : chip(t('ui.rules.modeEnforce'), 'ok')]), h('td', { text: num(row.matches) })]));
                    }
                    if (r.rules.length) result.append(h('div', { class: 'table-wrap' }, [h('table', { class: 'table' }, [h('thead', {}, [h('tr', {}, ['rule', 'mode', 'matches'].map((k) => h('th', { text: t(`ui.rules.dryCol.${k}`), attrs: { scope: 'col' } })))]), tbody])]));
                } catch (e) {
                    showError(e);
                }
            });

            const save = h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'button' } });
            const drawer = h('aside', { class: 'drawer drawer--wide', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
                h('div', { class: 'drawer__head' }, [h('div', {}, [h('div', { class: 'figure', text: t('ui.rules.figure') }), h('h2', { text: creating ? t('ui.rules.addTitle') : t('ui.rules.editTitle', { name: rule.name }), attrs: { id: titleId } })]), h('div', { class: 'form-actions' }, [jsonBtn, closeBtn])]),
                errorBox,
                body,
                h('div', { class: 'form-actions' }, [save]),
                h('h3', { class: 'small', text: t('ui.rules.tryTitle') }),
                h('p', { class: 'small muted', text: t('ui.rules.tryHelp') }),
                h('div', { class: 'form-grid' }, [field('ui.whatif.ip', tIp), field('ui.whatif.host', tHost), field('ui.whatif.path', tUrl)]),
                h('div', { class: 'form-actions' }, [testBtn, dryBtn]),
                result,
            ]);
            const close = openLayer(drawer, { drawer: true });
            closeBtn.addEventListener('click', close);
            save.addEventListener('click', async () => {
                clear(errorBox);
                save.disabled = true;
                try {
                    const r = current();
                    view = await api('POST', creating ? '/api/v1/rules' : '/api/v1/rules/update', r);
                    toast(t('ui.rules.saved', { name: r.name }));
                    close();
                    draw();
                } catch (e) {
                    showError(e instanceof SyntaxError ? { message: t('ui.rules.jsonInvalid') } : e);
                } finally {
                    save.disabled = false;
                }
            });
            redraw();
        }

        // ---- version history drawer ----
        async function history() {
            const titleId = 'rule-history-title';
            const closeBtn = h('button', { class: 'icon-btn', attrs: { type: 'button', 'aria-label': t('ui.common.close') } }, [icon('close')]);
            const content = h('div', {}, [skeleton(5)]);
            const drawer = h('aside', { class: 'drawer', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
                h('div', { class: 'drawer__head' }, [h('div', {}, [h('div', { class: 'figure', text: t('ui.rules.figure') }), h('h2', { text: t('ui.rules.history'), attrs: { id: titleId } })]), closeBtn]),
                content,
            ]);
            const close = openLayer(drawer, { drawer: true });
            closeBtn.addEventListener('click', close);
            try {
                const versions = await api('GET', '/api/v1/rules/versions');
                clear(content);
                if (!versions.length) return content.append(emptyState(t('ui.rules.historyEmpty')));
                for (const v of versions) {
                    const diffBox = h('div');
                    const showDiff = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.rules.showDiff'), attrs: { type: 'button', 'aria-expanded': 'false' } });
                    showDiff.addEventListener('click', async () => {
                        if (diffBox.firstChild) {
                            clear(diffBox);
                            return showDiff.setAttribute('aria-expanded', 'false');
                        }
                        try {
                            const now = await api('GET', `/api/v1/rules/version?version=${v.version}`);
                            const prev = versions.some((x) => x.version === v.version - 1) ? await api('GET', `/api/v1/rules/version?version=${v.version - 1}`) : { rules: [] };
                            const diff = RF.diffRules(prev.rules, now.rules);
                            const list = h('ul', { class: 'list' });
                            if (!diff.length) list.append(h('li', { class: 'muted', text: t('ui.rules.diffNone') }));
                            for (const d of diff) {
                                list.append(
                                    h('li', {}, [
                                        chip(tCode('ruleDiff', d.change), d.change === 'added' ? 'ok' : d.change === 'removed' ? 'alert' : 'warn'),
                                        h('span', { class: 'grow data', text: d.id }),
                                        d.fields ? h('span', { class: 'muted', text: d.fields.map((f) => tCode('ruleDiffFields', f)).join(', ') }) : null,
                                    ])
                                );
                            }
                            diffBox.append(list);
                            showDiff.setAttribute('aria-expanded', 'true');
                        } catch (e) {
                            diffBox.append(errorState(e));
                        }
                    });
                    const isCurrent = v.version === view.version;
                    const back = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.rules.rollback'), attrs: { type: 'button', disabled: isCurrent } });
                    back.addEventListener('click', async () => {
                        if (!(await confirmDialog({ title: t('ui.rules.rollbackTitle', { v: v.version }), body: t('ui.rules.rollbackBody'), confirm: t('ui.rules.rollback'), danger: false }))) return;
                        if (await call('POST', '/api/v1/rules/rollback', { version: v.version }, 'ui.rules.rolledBack')) close();
                    });
                    content.append(
                        h('div', { class: 'panel' }, [
                            h('div', { class: 'card__title' }, [h('span', { text: t('ui.rules.version', { v: v.version }) }), isCurrent ? chip(t('ui.rules.current'), 'ok') : null]),
                            h('p', { class: 'small muted data', text: `${when(Date.parse(v.time))} · ${v.author}` }),
                            h('div', { class: 'chips' }, [
                                v.summary.added.length ? chip(t('ui.rules.sumAdded', { n: v.summary.added.length }), 'ok') : null,
                                v.summary.changed.length ? chip(t('ui.rules.sumChanged', { n: v.summary.changed.length }), 'warn') : null,
                                v.summary.removed.length ? chip(t('ui.rules.sumRemoved', { n: v.summary.removed.length }), 'alert') : null,
                                v.summary.builtins ? chip(t('ui.rules.sumOrder'), 'plain') : null,
                                v.summary.note ? chip(t('ui.rules.sumRollback'), 'plain') : null,
                            ]),
                            h('div', { class: 'form-actions' }, [showDiff, back]),
                            diffBox,
                        ])
                    );
                }
            } catch (e) {
                clear(content).append(errorState(e));
            }
        }

        addBtn.addEventListener('click', () => editor(null));
        historyBtn.addEventListener('click', history);
        api('GET', '/api/v1/rules').then(
            (v) => {
                view = v;
                draw();
                const open = sessionStorageGet('openRule');
                const target = open && view.rules.find((r) => r.id === open);
                if (target) editor(target);
                // From the countries card: a new country rule, in monitor mode.
                const country = sessionStorageGet('ruleCountry');
                if (!target && country && COUNTRY_CODE.test(country)) {
                    editor(
                        {
                            id: RF.uniqueId(`country-${country.toLowerCase()}`, view.rules.map((r) => r.id)),
                            name: t('ui.countries.ruleName', { name: countryName(country) }),
                            enabled: true,
                            mode: 'monitor',
                            priority: 1000,
                            scope: { hosts: ['*'] },
                            when: { all: [{ field: 'country', op: 'eq', value: country }] },
                            action: { type: 'block', status: 403 },
                        },
                        true
                    );
                }
            },
            (e) => clear(listBox).append(errorState(e))
        );
        return {};
    }

    // ====================================================== multi-user mode
    // Everything below exists only while multiUser.enabled is true. The
    // workspace switcher changes the API prefix (see scopedPath), so every
    // page above shows the selected workspace without knowing about it; the
    // server decides what the signed-in user may see and do.
    const ROLE_RANK = { viewer: 1, editor: 2, owner: 3, platform: 4 };
    const roleAtLeast = (wanted) => !state.multiUser || (ROLE_RANK[state.role] || 0) >= ROLE_RANK[wanted];
    const isPlatformAdmin = () => !state.multiUser || Boolean(state.me && state.me.isPlatformAdmin);
    const inWorkspace = () => Boolean(state.multiUser && state.ws && state.ws !== 'default');
    // The platform's own settings and controls: single-user mode, or the
    // platform owner in the default workspace. The default workspace's extra
    // members (editors, viewers) see it like any other workspace.
    const platformScope = () => !state.multiUser || (state.ws === 'default' && state.role === 'platform');
    // An extra member (editor, viewer) of the default workspace. Its whitelist,
    // bans, rules and settings are the platform's global stores, so outside
    // the Rotalar page (options of its own routes) they are read-only here;
    // the server refuses those writes in any case.
    const defaultMember = () => Boolean(state.multiUser && state.ws === 'default' && state.role && state.role !== 'platform');
    const wsBase = () => `/api/v1/workspaces/${state.ws}`;

    function currentWorkspace() {
        return state.me ? state.me.workspaces.find((w) => w.id === state.ws) || null : null;
    }

    // Who am I and which workspace am I in. Returns false when the user has
    // no workspace at all.
    async function loadMe() {
        state.me = await api('GET', '/api/v1/me');
        let wanted = null;
        try {
            wanted = sessionStorage.getItem('ws');
        } catch {
            wanted = null;
        }
        const list = state.me.workspaces;
        const pick = list.find((w) => w.id === wanted) || list.find((w) => w.id === 'default') || list[0] || null;
        state.ws = pick ? pick.id : null;
        state.role = pick ? pick.role : null;
        return Boolean(pick);
    }

    async function switchWorkspace(id) {
        const w = state.me.workspaces.find((x) => x.id === id);
        if (!w) return;
        state.ws = w.id;
        state.role = w.role;
        try {
            sessionStorage.setItem('ws', w.id);
        } catch {
            // private mode: the choice lasts for this page only
        }
        stopEvents();
        clear($('layer'));
        state.summary = null;
        buildNav();
        drawWorkspaceBar();
        route();
        try {
            await loadSummary();
            route();
            startEvents();
        } catch (e) {
            if (e.status !== 401) clear($('page')).append(errorState(e));
        }
    }

    // Workspace switcher: a floating pill (bottom right, like a chat
    // launcher) that opens a small panel with the workspace list. It can be
    // dragged anywhere; the place is kept in this browser and a double click
    // puts it back. While the platform owner is in somebody else's workspace
    // the pill itself turns into the admin-mode warning.
    const WS_PILL_KEY = 'wsPillPos';
    function readPillPos() {
        try {
            const p = JSON.parse(localStorage.getItem(WS_PILL_KEY) || 'null');
            return p && Number.isFinite(p.x) && Number.isFinite(p.y) ? p : null;
        } catch {
            return null;
        }
    }
    function writePillPos(p) {
        try {
            if (p) localStorage.setItem(WS_PILL_KEY, JSON.stringify(p));
            else localStorage.removeItem(WS_PILL_KEY);
        } catch {
            // storage blocked: the place lasts for this page only
        }
    }
    // Keeps the pill on screen; null puts it back in its corner (CSS).
    function placePill(bar, p) {
        if (!p) {
            bar.style.left = '';
            bar.style.top = '';
            bar.classList.remove('ws-bar--moved');
        } else {
            const r = bar.getBoundingClientRect();
            const x = Math.min(Math.max(8, p.x), Math.max(8, window.innerWidth - r.width - 8));
            const y = Math.min(Math.max(8, p.y), Math.max(8, window.innerHeight - r.height - 8));
            bar.style.left = `${x}px`;
            bar.style.top = `${y}px`;
            bar.classList.add('ws-bar--moved');
        }
        // The panel opens towards the larger free side.
        const r = bar.getBoundingClientRect();
        bar.classList.toggle('ws-bar--top', r.top + r.height / 2 < window.innerHeight / 2);
        bar.classList.toggle('ws-bar--left', r.left + r.width / 2 < window.innerWidth / 2);
    }
    function drawWorkspaceBar() {
        const bar = $('ws-bar');
        document.body.classList.toggle('has-ws-pill', Boolean(state.multiUser && state.me));
        if (!state.multiUser || !state.me) {
            bar.hidden = true;
            return;
        }
        clear(bar);
        bar.hidden = false;
        const list = state.me.workspaces;
        const w = currentWorkspace();
        const admin = Boolean(state.me.isPlatformAdmin && inWorkspace());
        const sel = select(list.map((x) => [x.id, x.status === 'suspended' ? t('ui.ws.suspendedName', { name: x.name }) : x.name]), state.ws, { 'aria-label': t('ui.ws.switch'), id: 'ws-select' });
        sel.addEventListener('change', () => switchWorkspace(sel.value));
        const name = w ? w.name : t('ui.ws.label');
        const pill = h('button', { class: `ws-pill${admin ? ' ws-pill--admin' : ''}`, attrs: { type: 'button', 'aria-expanded': 'false', 'aria-controls': 'ws-panel', 'aria-label': admin ? t('ui.ws.openAdmin', { name }) : t('ui.ws.open', { name }) } }, [
            icon(admin ? 'alert' : 'globe', 'icon icon--16'),
            h('span', { class: 'ws-pill__name', text: name }),
            h('span', { class: 'ws-pill__role', text: admin ? t('ui.ws.adminShort') : w ? t(`ui.ws.roles.${w.role}`) : '' }),
        ]);
        const panel = h('div', { class: 'ws-panel', attrs: { id: 'ws-panel', role: 'group', 'aria-label': t('ui.ws.label'), hidden: true } }, [
            h('label', { class: 'ws-bar__label', attrs: { for: 'ws-select' }, text: t('ui.ws.label') }),
            sel,
            h('div', { class: 'chips' }, [w ? chip(t(`ui.ws.roles.${w.role}`), w.role === 'platform' ? 'warn' : '') : null, h('span', { class: 'ws-bar__user small muted', text: state.me.username })]),
            admin ? h('p', { class: 'ws-bar__admin', attrs: { role: 'status' } }, [icon('alert', 'icon icon--14'), t('ui.ws.adminMode')]) : null,
            h('p', { class: 'ws-panel__hint', text: t('ui.ws.dragHint') }),
        ]);
        bar.append(panel, pill);
        const open = (v) => {
            panel.hidden = !v;
            pill.setAttribute('aria-expanded', String(v));
            if (v) sel.focus();
        };
        // A press that moves more than a few pixels drags; otherwise it is a click.
        let drag = null;
        let moved = false;
        pill.addEventListener('pointerdown', (e) => {
            if (e.button !== 0) return;
            const r = bar.getBoundingClientRect();
            drag = { dx: e.clientX - r.left, dy: e.clientY - r.top, x0: e.clientX, y0: e.clientY };
            moved = false;
            try {
                pill.setPointerCapture(e.pointerId);
            } catch {
                // no active pointer with that id (synthetic events): drag without capture
            }
        });
        pill.addEventListener('pointermove', (e) => {
            if (!drag) return;
            if (!moved && Math.hypot(e.clientX - drag.x0, e.clientY - drag.y0) < 5) return;
            moved = true;
            bar.classList.add('ws-bar--dragging');
            placePill(bar, { x: e.clientX - drag.dx, y: e.clientY - drag.dy });
        });
        const endDrag = () => {
            if (!drag) return;
            drag = null;
            bar.classList.remove('ws-bar--dragging');
            if (moved) {
                const r = bar.getBoundingClientRect();
                writePillPos({ x: Math.round(r.left), y: Math.round(r.top) });
            }
        };
        pill.addEventListener('pointerup', endDrag);
        pill.addEventListener('pointercancel', endDrag);
        pill.addEventListener('click', (e) => {
            if (moved) {
                moved = false;
                e.preventDefault();
                return;
            }
            open(panel.hidden);
        });
        pill.addEventListener('dblclick', () => {
            writePillPos(null);
            placePill(bar, null);
            open(false);
        });
        panel.addEventListener('keydown', (e) => {
            if (e.key !== 'Escape') return;
            open(false);
            pill.focus();
        });
        if (!bar.dataset.wired) {
            bar.dataset.wired = 'true';
            document.addEventListener('pointerdown', (e) => {
                const p = $('ws-panel');
                if (p && !p.hidden && !$('ws-bar').contains(e.target)) {
                    p.hidden = true;
                    const b = $('ws-bar').querySelector('.ws-pill');
                    if (b) b.setAttribute('aria-expanded', 'false');
                }
            });
            window.addEventListener('resize', () => {
                const b = $('ws-bar');
                if (!b.hidden) placePill(b, readPillPos());
            });
        }
        placePill(bar, readPillPos());
    }

    // Controls a role cannot use are switched off as they appear. This is
    // for clarity only: the server checks every request.
    function applyRole(root) {
        if (!state.multiUser || !root || !root.querySelectorAll) return;
        for (const n of root.querySelectorAll('[data-role]')) {
            const need = n.dataset.role;
            const ok = need === 'platform' ? state.role === 'platform' : roleAtLeast(need);
            if (!ok) n.hidden = true;
        }
        // A heading whose panel is hidden goes with it.
        for (const head of root.querySelectorAll('.section-head')) if (head.nextElementSibling && head.nextElementSibling.hidden && head.nextElementSibling.classList.contains('panel')) head.hidden = true;
        const readOnly = state.role === 'viewer' || (defaultMember() && !location.hash.startsWith('#/routes'));
        if (!readOnly) return;
        for (const n of root.querySelectorAll('button[type="submit"], .btn--danger, .icon-btn--danger, .toggle input, [data-write]')) {
            if (n.closest('[data-read]')) continue;
            n.disabled = true;
            n.setAttribute('aria-disabled', 'true');
        }
    }
    function watchRole() {
        if (!window.MutationObserver) return;
        const obs = new MutationObserver((list) => {
            for (const m of list) for (const n of m.addedNodes) if (n.nodeType === 1) applyRole(n.parentNode || n);
        });
        obs.observe($('page'), { childList: true, subtree: true });
        obs.observe($('layer'), { childList: true, subtree: true });
    }

    // ------------------------------------------- generated password panel
    // Shows a freshly generated one-time password: hidden until revealed,
    // copy, generate again. The value lives in this closure and in one text
    // node; clear() wipes both.
    function passwordPanel({ canRegenerate = true } = {}) {
        let value = window.DasiiPassword.generate();
        let shown = false;
        const code = h('code', { class: 'data pw-panel__value', attrs: { 'aria-live': 'off' } });
        const draw = () => {
            code.textContent = shown ? value : '•'.repeat(value.length);
        };
        const reveal = h('button', { class: 'btn btn--secondary btn--compact', attrs: { type: 'button', 'aria-pressed': 'false', 'data-read': true } });
        const setReveal = () => {
            reveal.textContent = t(shown ? 'ui.users.hide' : 'ui.users.reveal');
            reveal.setAttribute('aria-pressed', String(shown));
        };
        reveal.addEventListener('click', () => {
            shown = !shown;
            setReveal();
            draw();
        });
        const copy = h('button', { class: 'btn btn--secondary btn--compact', attrs: { type: 'button' } }, [icon('copy', 'icon icon--14'), t('ui.users.copy')]);
        copy.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(value);
                toast(t('ui.common.copied'));
            } catch {
                toast(t('ui.common.copyFailed'), 'error');
            }
        });
        const again = h('button', { class: 'btn btn--secondary btn--compact', attrs: { type: 'button' } }, [icon('reload', 'icon icon--14'), t('ui.users.regenerate')]);
        again.addEventListener('click', () => {
            value = window.DasiiPassword.generate();
            draw();
        });
        setReveal();
        draw();
        const node = h('div', { class: 'pw-panel' }, [
            h('div', { class: 'pw-panel__label small', text: t('ui.users.tempPassword') }),
            h('div', { class: 'secret-box' }, [code]),
            h('div', { class: 'form-actions' }, [reveal, copy, canRegenerate ? again : null]),
            h('p', { class: 'small pw-panel__notice', text: t('ui.users.shownOnce') }),
        ]);
        return {
            node,
            value: () => value,
            lock() {
                again.hidden = true;
            },
            clear() {
                value = '';
                code.textContent = '';
            },
        };
    }

    // Second step of "add user" and "reset password": the password stays on
    // screen until the owner confirms it was written down. The dialog cannot
    // be closed before that.
    function confirmSavedStep(dialog, pw, close, done) {
        const check = h('input', { attrs: { type: 'checkbox', id: 'pw-saved' } });
        const closeBtn = h('button', { class: 'btn btn--primary', text: t('ui.common.done'), attrs: { type: 'button', disabled: true } });
        check.addEventListener('change', () => {
            closeBtn.disabled = !check.checked;
        });
        closeBtn.addEventListener('click', () => {
            pw.clear();
            close.force();
            if (done) done();
        });
        pw.lock();
        dialog.append(h('label', { class: 'check', attrs: { for: 'pw-saved' } }, [check, h('span', { text: t('ui.users.savedConfirm') })]), h('div', { class: 'dialog__actions' }, [closeBtn]));
        close.guard(() => check.checked);
        check.focus();
    }

    function userDialog(onDone) {
        const titleId = 'user-dlg';
        const pw = passwordPanel();
        const name = input({ autocomplete: 'off', spellcheck: 'false', autocapitalize: 'none', maxlength: 32, required: true, placeholder: 'ayse.k', 'data-autofocus': true });
        const hint = h('small', { class: 'field__state', attrs: { 'aria-live': 'polite' } });
        const spaces = state.me ? state.me.workspaces : [];
        const ws = select([['', t('ui.users.noWorkspace')], ...spaces.map((w) => [w.id, w.name])], inWorkspace() ? state.ws : '');
        const role = select([], 'viewer');
        // Extra users of the default workspace are editors or viewers (the
        // platform owner is its only owner); the server checks it as well.
        const roleHint = h('small', { text: t('ui.users.defaultRoles') });
        const fillRoles = () => {
            const keep = role.value || 'viewer';
            const list = ws.value === 'default' ? ['viewer', 'editor'] : ['viewer', 'editor', 'owner'];
            clear(role);
            for (const r of list) role.append(h('option', { text: t(`ui.ws.roles.${r}`), attrs: { value: r, selected: r === keep } }));
            roleHint.hidden = ws.value !== 'default';
        };
        fillRoles();
        ws.addEventListener('change', fillRoles);
        const submit = h('button', { class: 'btn btn--primary', text: t('ui.users.create'), attrs: { type: 'submit', disabled: true } });
        const cancel = h('button', { class: 'btn btn--secondary', text: t('ui.common.cancel'), attrs: { type: 'button' } });
        let timer = null;
        let valid = false;
        // Live check of the user name (format first, then with the server).
        name.addEventListener('input', () => {
            clearTimeout(timer);
            valid = false;
            submit.disabled = true;
            const v = name.value.trim().toLowerCase();
            if (!/^[a-z0-9._-]{3,32}$/.test(v)) {
                hint.textContent = v ? t('ui.users.nameRules') : '';
                return;
            }
            hint.textContent = '';
            timer = setTimeout(async () => {
                try {
                    const r = await api('GET', `/api/v1/users/check?username=${encodeURIComponent(v)}`);
                    if (name.value.trim().toLowerCase() !== v) return;
                    valid = r.ok;
                    hint.textContent = r.ok ? t('ui.users.nameFree') : r.error;
                    submit.disabled = !r.ok;
                } catch (e) {
                    hint.textContent = e.message;
                }
            }, 250);
        });
        const form = h('form', { attrs: { novalidate: true } }, [
            h('label', { class: 'field' }, [h('span', { text: t('ui.users.username') }), name, hint]),
            h('div', { class: 'form-grid' }, [field('ui.users.workspace', ws), h('label', { class: 'field' }, [h('span', { text: t('ui.users.role') }), role, roleHint])]),
            pw.node,
            h('div', { class: 'dialog__actions' }, [cancel, submit]),
        ]);
        const dialog = h('div', { class: 'dialog dialog--wide', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [h('h2', { text: t('ui.users.addTitle'), attrs: { id: titleId } }), form]);
        const close = openLayer(dialog, { onClose: () => pw.clear() });
        cancel.addEventListener('click', close);
        onSubmit(form, async () => {
            if (!valid) return;
            const body = { username: name.value.trim().toLowerCase(), password: pw.value() };
            if (ws.value) Object.assign(body, { workspaceId: ws.value, role: role.value });
            await api('POST', '/api/v1/users', body);
            toast(t('ui.users.created', { username: body.username }));
            // Keep only the password panel; the form is gone.
            form.replaceWith(h('p', { text: t('ui.users.createdBody', { username: body.username }) }), pw.node);
            confirmSavedStep(dialog, pw, close, onDone);
        });
    }

    function resetDialog(user, onDone) {
        const titleId = 'reset-dlg';
        const pw = passwordPanel();
        const go = h('button', { class: 'btn btn--danger', text: t('ui.users.resetConfirm'), attrs: { type: 'button' } });
        const cancel = h('button', { class: 'btn btn--secondary', text: t('ui.common.cancel'), attrs: { type: 'button', 'data-autofocus': true } });
        const actions = h('div', { class: 'dialog__actions' }, [cancel, go]);
        const dialog = h('div', { class: 'dialog dialog--wide', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [
            h('h2', { text: t('ui.users.resetTitle', { username: user.username }), attrs: { id: titleId } }),
            h('p', { text: t('ui.users.resetBody') }),
            pw.node,
            actions,
        ]);
        const close = openLayer(dialog, { onClose: () => pw.clear() });
        cancel.addEventListener('click', close);
        go.addEventListener('click', async () => {
            go.disabled = true;
            try {
                await api('POST', '/api/v1/users/reset-password', { id: user.id, password: pw.value() });
                toast(t('ui.users.resetDone', { username: user.username }));
                actions.remove();
                confirmSavedStep(dialog, pw, close, onDone);
            } catch (e) {
                go.disabled = false;
                fail(e);
            }
        });
    }

    // Forced password change step after a first login or a reset.
    function showForcedChange(currentPassword) {
        const card = document.querySelector('.login__card');
        const loginForm = $('login-form');
        loginForm.hidden = true;
        const old = $('force-form');
        if (old) old.remove();
        let current = currentPassword || '';
        const cur = input({ type: 'password', autocomplete: 'current-password' });
        const next = input({ type: 'password', autocomplete: 'new-password', minlength: 12 });
        const again = input({ type: 'password', autocomplete: 'new-password' });
        const err = h('p', { class: 'login__error', attrs: { role: 'alert' } });
        const form = h('form', { attrs: { novalidate: true, id: 'force-form' } }, [
            h('h2', { text: t('ui.force.title') }),
            h('p', { class: 'muted small', text: t('ui.force.body') }),
            current ? null : field('ui.password.current', cur),
            field('ui.password.new', next, 'ui.password.rules'),
            field('ui.password.confirm', again),
            err,
            h('button', { class: 'btn btn--primary', text: t('ui.force.submit'), attrs: { type: 'submit' } }),
        ]);
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            err.textContent = '';
            if (next.value !== again.value) return (err.textContent = t('ui.password.mismatch'));
            try {
                const r = await api('POST', '/api/password', { currentPassword: current || cur.value, newPassword: next.value });
                current = '';
                state.csrf = r.csrfToken;
                state.session = await api('GET', '/api/session');
                form.remove();
                loginForm.hidden = false;
                await showApp();
            } catch (x) {
                err.textContent = x.message;
            }
            return undefined;
        });
        $('app-view').hidden = true;
        $('login-view').hidden = false;
        card.append(form);
        (current ? next : cur).focus();
    }

    // ---------------------------------------------------- workspace pages
    function simpleTable(columns, rows) {
        return h('div', { class: 'table-wrap' }, [h('table', { class: 'table' }, [h('thead', {}, [h('tr', {}, columns.map((c) => h('th', { text: c, attrs: { scope: 'col' } })))]), h('tbody', {}, rows)])]);
    }

    // Members page: who is in this workspace and with which role.
    // The current workspace's members: add, change role, remove; the platform
    // owner also gets the account controls. onChange reloads the whole page.
    function membersSection(root, onChange) {
        const box = h('div', {}, [skeleton(4)]);
        const name = input({ autocomplete: 'off', spellcheck: 'false', autocapitalize: 'none', maxlength: 32, placeholder: 'ayse.k', required: true });
        const role = select(['viewer', 'editor', 'owner'].map((r) => [r, t(`ui.ws.roles.${r}`)]), 'viewer');
        const form = h('form', { attrs: { novalidate: true } }, [h('div', { class: 'form-grid' }, [field('ui.users.username', name, 'ui.members.addHint'), field('ui.users.role', role)]), h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', text: t('ui.members.add'), attrs: { type: 'submit' } })])]);
        const setRoles = (roles) => {
            const keep = role.value;
            clear(role);
            for (const r of roles) role.append(h('option', { text: t(`ui.ws.roles.${r}`), attrs: { value: r, selected: r === keep } }));
        };
        async function load() {
            try {
                const { members, roles } = await api('GET', `${wsBase()}/members`);
                setRoles(roles);
                // Account controls (disable, password reset) are the platform owner's.
                const accounts = isPlatformAdmin() ? new Map((await api('GET', '/api/v1/users')).users.map((u) => [u.username, u])) : new Map();
                clear(box);
                if (!members.length) return box.append(emptyState(t('ui.members.empty')));
                box.append(
                    simpleTable(
                        ['username', 'role', 'status', 'actions'].map((k) => t(`ui.members.col.${k}`)),
                        members.map((m) => {
                            const status = h('td', {}, [chip(t(m.status === 'active' ? 'ui.users.active' : 'ui.users.disabled'), m.status === 'active' ? 'ok' : 'warn'), m.twoFactor ? chip(t('ui.users.twoFactor'), 'ok') : null]);
                            if (m.locked) return h('tr', {}, [h('td', { class: 'data', text: m.username }), h('td', {}, [chip(t('ui.ws.roles.owner'), 'plain')]), status, h('td', { class: 'muted small', text: t('ui.members.locked') })]);
                            const sel = select(roles.map((r) => [r, t(`ui.ws.roles.${r}`)]), m.role, { 'aria-label': t('ui.members.roleOf', { username: m.username }) });
                            sel.addEventListener('change', async () => {
                                try {
                                    await api('POST', `${wsBase()}/members/set`, { username: m.username, role: sel.value });
                                    toast(t('ui.common.saved'));
                                } catch (e) {
                                    fail(e);
                                    load();
                                }
                            });
                            const rm = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.members.removeLabel', { username: m.username }) } }, [icon('trash')]);
                            rm.addEventListener('click', async () => {
                                if (!(await confirmDialog({ title: t('ui.members.removeTitle', { username: m.username }), body: t('ui.members.removeBody'), confirm: t('ui.common.remove') }))) return;
                                try {
                                    await api('POST', `${wsBase()}/members/remove`, { username: m.username });
                                    onChange();
                                } catch (e) {
                                    fail(e);
                                }
                            });
                            const actions = h('div', { class: 'form-actions' });
                            const account = accounts.get(m.username);
                            if (account) {
                                const reset = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.users.reset'), attrs: { type: 'button', 'aria-label': t('ui.users.resetLabel', { username: m.username }) } });
                                reset.addEventListener('click', () => resetDialog(account, onChange));
                                const active = account.status === 'active';
                                const tog = h('button', { class: 'btn btn--secondary btn--compact', text: t(active ? 'ui.users.disable' : 'ui.users.enable'), attrs: { type: 'button', 'aria-label': t(active ? 'ui.users.disableLabel' : 'ui.users.enableLabel', { username: m.username }) } });
                                tog.addEventListener('click', async () => {
                                    try {
                                        await api('POST', '/api/v1/users/status', { id: account.id, status: active ? 'disabled' : 'active' });
                                        onChange();
                                    } catch (e) {
                                        fail(e);
                                    }
                                });
                                actions.append(reset, tog);
                            }
                            actions.append(rm);
                            return h('tr', {}, [h('td', { class: 'data', text: m.username }), h('td', {}, [sel]), status, h('td', {}, [actions])]);
                        })
                    )
                );
            } catch (e) {
                clear(box).append(errorState(e));
            }
            return undefined;
        }
        onSubmit(form, async () => {
            await api('POST', `${wsBase()}/members/set`, { username: name.value.trim().toLowerCase(), role: role.value });
            name.value = '';
            toast(t('ui.common.saved'));
            onChange();
        });
        root.append(
            panel('ui.members.addTitle', 'ui.members.addDesc', [state.ws === 'default' ? h('p', { class: 'small', text: t('ui.members.defaultNote') }) : null, form]),
            sectionHead(t('ui.members.listTitle')),
            box
        );
        return load;
    }

    // Admin access page: every time the platform owner opened this workspace.
    function renderAccess(root) {
        root.append(pageHead(t('ui.titles.access'), t('ui.access.subtitle')));
        const box = h('div', {}, [skeleton(6)]);
        root.append(box);
        api('GET', `${wsBase()}/admin-access?limit=300`).then(
            ({ entries }) => {
                clear(box);
                if (!entries.length) return box.append(emptyState(t('ui.access.empty')));
                return box.append(
                    simpleTable(
                        ['time', 'actor', 'what', 'filter', 'ip'].map((k) => t(`ui.access.col.${k}`)),
                        entries.map((e) => h('tr', {}, [h('td', { text: when(Date.parse(e.time)) }), h('td', { class: 'data', text: (e.detail && e.detail.actor) || '' }), h('td', { class: 'data', text: e.detail ? `${e.detail.method} ${e.detail.path}` : '' }), h('td', { class: 'data', text: (e.detail && e.detail.query) || '' }), h('td', { class: 'data', text: e.ip || '' })]))
                    )
                );
            },
            (e) => clear(box).append(errorState(e))
        );
        return {};
    }

    // ----------------------------------------------------- platform pages
    const QUOTA_KEYS = ['maxRoutes', 'maxRules', 'logRetentionDays', 'maxConnections', 'cacheMB', 'requestsPerSecond', 'rateLimitMax'];
    function quotaDialog(w, onDone) {
        const titleId = 'quota-dlg';
        const inputs = Object.fromEntries(QUOTA_KEYS.map((k) => [k, input({ type: 'number', min: 0, value: w.quotas[k], inputmode: 'numeric' })]));
        const ports = input({ value: (w.portAllowlist || []).join(', '), spellcheck: 'false', placeholder: '3000-3099, 8080' });
        const nameInput = input({ value: w.name, maxlength: 60, required: true, 'data-autofocus': true });
        const cancel = h('button', { class: 'btn btn--secondary', text: t('ui.common.cancel'), attrs: { type: 'button' } });
        const form = h('form', { attrs: { novalidate: true } }, [
            field('ui.workspaces.name', nameInput),
            h('div', { class: 'form-grid' }, QUOTA_KEYS.map((k) => field(`ui.workspaces.quota.${k}`, inputs[k]))),
            h('p', { class: 'small muted', text: t('ui.workspaces.quotaHint') }),
            field('ui.workspaces.ports', ports, 'ui.workspaces.portsHint'),
            h('div', { class: 'dialog__actions' }, [cancel, h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })]),
        ]);
        const dialog = h('div', { class: 'dialog dialog--wide', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [h('h2', { text: t('ui.workspaces.editTitle', { name: w.name }), attrs: { id: titleId } }), form]);
        const close = openLayer(dialog);
        cancel.addEventListener('click', close);
        onSubmit(form, async () => {
            const quotas = Object.fromEntries(QUOTA_KEYS.map((k) => [k, Number(inputs[k].value)]));
            const portAllowlist = ports.value.split(',').map((s) => s.trim()).filter(Boolean);
            await api('POST', `/api/v1/workspaces/${w.id}/update`, { ...(w.id === 'default' ? {} : { name: nameInput.value.trim() }), quotas, portAllowlist });
            toast(t('ui.common.saved'));
            close();
            onDone();
        });
    }

    // Workspaces page: list, create, quotas, suspend, delete.
    function renderWorkspaces(root) {
        const name = input({ maxlength: 60, required: true, placeholder: t('ui.workspaces.namePlaceholder') });
        const form = h('form', { attrs: { novalidate: true } }, [h('div', { class: 'form-grid' }, [field('ui.workspaces.name', name), h('div', { class: 'form-actions' }, [h('button', { class: 'btn btn--primary', attrs: { type: 'submit' } }, [icon('plus'), t('ui.workspaces.create')])])])]);
        root.append(pageHead(t('ui.titles.workspaces'), t('ui.workspaces.subtitle')));
        const box = h('div', { class: 'rows' }, [skeleton(4)]);
        async function refreshMe() {
            await loadMe();
            drawWorkspaceBar();
        }
        async function load() {
            try {
                const { workspaces } = await api('GET', '/api/v1/workspaces');
                clear(box);
                for (const w of workspaces) {
                    const actions = h('div', { class: 'row__actions' });
                    const open = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.workspaces.open'), attrs: { type: 'button' } });
                    open.addEventListener('click', async () => {
                        await refreshMe();
                        location.hash = '#/overview';
                        switchWorkspace(w.id);
                    });
                    const edit = h('button', { class: 'icon-btn icon-btn--lg', attrs: { type: 'button', 'aria-label': t('ui.workspaces.editLabel', { name: w.name }) } }, [icon('edit')]);
                    edit.addEventListener('click', () => quotaDialog(w, load));
                    actions.append(open, edit);
                    if (w.id !== 'default') {
                        const sus = h('button', { class: 'btn btn--secondary btn--compact', text: t(w.status === 'suspended' ? 'ui.workspaces.resume' : 'ui.workspaces.suspend'), attrs: { type: 'button' } });
                        sus.addEventListener('click', async () => {
                            const to = w.status === 'suspended' ? 'active' : 'suspended';
                            if (to === 'suspended' && !(await confirmDialog({ title: t('ui.workspaces.suspendTitle', { name: w.name }), body: t('ui.workspaces.suspendBody'), confirm: t('ui.workspaces.suspend') }))) return;
                            try {
                                await api('POST', `/api/v1/workspaces/${w.id}/update`, { status: to });
                                await refreshMe();
                                load();
                            } catch (e) {
                                fail(e);
                            }
                        });
                        const del = h('button', { class: 'icon-btn icon-btn--lg icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.workspaces.deleteLabel', { name: w.name }) } }, [icon('trash')]);
                        del.addEventListener('click', async () => {
                            if (!(await confirmDialog({ title: t('ui.workspaces.deleteTitle', { name: w.name }), body: t('ui.workspaces.deleteBody'), confirm: t('ui.common.remove') }))) return;
                            try {
                                await api('POST', `/api/v1/workspaces/${w.id}/delete`, {});
                                await refreshMe();
                                load();
                            } catch (e) {
                                fail(e);
                            }
                        });
                        actions.append(sus, del);
                    }
                    box.append(
                        h('div', { class: 'row' }, [
                            h('div', { class: 'row__head' }, [
                                h('span', { class: 'tile' }, [icon('routes', 'icon icon--20')]),
                                h('div', { class: 'row__main' }, [
                                    h('strong', { text: w.name }),
                                    h('div', { class: 'row__facts' }, [chip(t(w.status === 'suspended' ? 'ui.workspaces.suspended' : 'ui.workspaces.active'), w.status === 'suspended' ? 'warn' : 'ok'), h('span', { class: 'data', text: w.slug }), h('span', { text: t('ui.workspaces.counts', { routes: num(w.routes), members: num(w.members) }) })]),
                                ]),
                                actions,
                            ]),
                        ])
                    );
                }
            } catch (e) {
                clear(box).append(errorState(e));
            }
        }
        onSubmit(form, async () => {
            await api('POST', '/api/v1/workspaces', { name: name.value.trim() });
            name.value = '';
            toast(t('ui.workspaces.created'));
            await refreshMe();
            load();
        });
        root.append(panel('ui.workspaces.createTitle', 'ui.workspaces.createDesc', [form]), sectionHead(t('ui.workspaces.listTitle')), box);
        load();
        return {};
    }

    // Users page: accounts, their workspaces, reset, disable, delete.
    // Users page: the members of the current workspace (its owner and the
    // platform owner) and, for the platform owner, every account.
    function renderUsers(root) {
        const platform = isPlatformAdmin();
        const add = platform ? h('button', { class: 'btn btn--primary', attrs: { type: 'button' } }, [icon('plus'), t('ui.users.add')]) : null;
        root.append(pageHead(t('ui.titles.users'), t(platform ? 'ui.users.subtitle' : 'ui.members.subtitle'), add ? [add] : null));
        const loaders = [];
        const reloadAll = () => {
            for (const load of loaders) load();
        };
        if (state.ws && roleAtLeast('owner')) loaders.push(membersSection(root, reloadAll));
        if (platform) loaders.push(accountsSection(root, reloadAll));
        if (add) add.addEventListener('click', () => userDialog(reloadAll));
        reloadAll();
        return {};
    }
    // Every account (platform owner): create, reset, disable, delete.
    function accountsSection(root, onChange) {
        const box = h('div', { data: { section: 'accounts' } }, [skeleton(4)]);
        root.append(sectionHead(t('ui.users.allTitle')), box);
        async function load() {
            try {
                const { users } = await api('GET', '/api/v1/users');
                clear(box).append(
                    simpleTable(
                        ['username', 'status', 'workspaces', 'actions'].map((k) => t(`ui.users.col.${k}`)),
                        users.map((u) => {
                            const cell = h('td', {}, [h('div', { class: 'form-actions' })]);
                            const actions = cell.firstChild;
                            if (!u.isPlatformAdmin) {
                                const reset = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.users.reset'), attrs: { type: 'button', 'aria-label': t('ui.users.resetLabel', { username: u.username }) } });
                                reset.addEventListener('click', () => resetDialog(u, onChange));
                                const tog = h('button', { class: 'btn btn--secondary btn--compact', text: t(u.status === 'active' ? 'ui.users.disable' : 'ui.users.enable'), attrs: { type: 'button', 'aria-label': t(u.status === 'active' ? 'ui.users.disableLabel' : 'ui.users.enableLabel', { username: u.username }) } });
                                tog.addEventListener('click', async () => {
                                    try {
                                        await api('POST', '/api/v1/users/status', { id: u.id, status: u.status === 'active' ? 'disabled' : 'active' });
                                        onChange();
                                    } catch (e) {
                                        fail(e);
                                    }
                                });
                                const del = h('button', { class: 'icon-btn icon-btn--danger', attrs: { type: 'button', 'aria-label': t('ui.users.deleteLabel', { username: u.username }) } }, [icon('trash')]);
                                del.addEventListener('click', async () => {
                                    if (!(await confirmDialog({ title: t('ui.users.deleteTitle', { username: u.username }), body: t('ui.users.deleteBody'), confirm: t('ui.common.remove') }))) return;
                                    try {
                                        await api('POST', '/api/v1/users/delete', { id: u.id });
                                        onChange();
                                    } catch (e) {
                                        fail(e);
                                    }
                                });
                                actions.append(reset, tog, del);
                            }
                            return h('tr', {}, [
                                h('td', { class: 'data', text: u.username }),
                                h('td', {}, [u.isPlatformAdmin ? chip(t('ui.ws.roles.platform'), 'warn') : chip(t(u.status === 'active' ? 'ui.users.active' : 'ui.users.disabled'), u.status === 'active' ? 'ok' : 'warn'), u.twoFactor ? chip(t('ui.users.twoFactor'), 'ok') : null, u.mustChangePassword ? chip(t('ui.users.mustChange')) : null]),
                                h('td', { text: u.isPlatformAdmin ? t('ui.users.allWorkspaces') : u.memberships.map((m) => `${m.name} (${t(`ui.ws.roles.${m.role}`)})`).join(', ') || t('ui.users.noWorkspace') }),
                                cell,
                            ]);
                        })
                    )
                );
            } catch (e) {
                clear(box).append(errorState(e));
            }
        }
        return load;
    }

    // Platform Denetimi: the platform audit log and every admin access entry.
    function renderPlatformAudit(root) {
        root.append(pageHead(t('ui.titles.platformaudit'), t('ui.platformAudit.subtitle')));
        const a = h('div', {}, [skeleton(4)]);
        const b = h('div', {}, [skeleton(4)]);
        root.append(sectionHead(t('ui.platformAudit.accessTitle')), a, sectionHead(t('ui.platformAudit.auditTitle')), b);
        api('GET', '/api/v1/platform/audit?limit=300').then(
            (r) => {
                clear(a);
                clear(b);
                if (!r.adminAccess.length) a.append(emptyState(t('ui.access.empty')));
                else a.append(simpleTable(['time', 'workspace', 'what', 'filter', 'ip'].map((k) => t(`ui.access.col.${k}`)), r.adminAccess.map((e) => h('tr', {}, [h('td', { text: when(Date.parse(e.time)) }), h('td', { text: e.workspace.name }), h('td', { class: 'data', text: e.detail ? `${e.detail.method} ${e.detail.path}` : '' }), h('td', { class: 'data', text: (e.detail && e.detail.query) || '' }), h('td', { class: 'data', text: e.ip || '' })]))));
                if (!r.audit.length) b.append(emptyState(t('ui.audit.empty')));
                else b.append(simpleTable(['time', 'event', 'ip', 'detail'].map((k) => t(`ui.audit.col.${k}`)), r.audit.map((e) => h('tr', {}, [h('td', { text: when(Date.parse(e.time)) }), h('td', { text: tCode('events', e.event) }), h('td', { class: 'data', text: e.ip || '' }), h('td', { class: 'data', text: e.detail ? JSON.stringify(e.detail) : '' })]))));
            },
            (e) => {
                clear(a).append(errorState(e));
                clear(b);
            }
        );
        return {};
    }

    // ----------------------------------------------------------- updates
    // Releases from GitHub, the install request for the update agent and the
    // agent's last run (src/update/manager.js). While a run is queued or
    // going the page polls; when the version changes it reloads, since the
    // dashboard files changed with it.
    const UPDATE_POLL_MS = 3000;
    function renderUpdates(root) {
        let timer = null;
        let alive = true;
        let loadedVersion = null;
        let offline = false;
        const check = h('button', { class: 'btn btn--secondary', attrs: { type: 'button' } }, [icon('reload'), t('ui.updates.checkNow')]);
        root.append(pageHead(t('ui.titles.updates'), t('ui.updates.subtitle'), check));
        const top = h('div', { class: 'grid-2' }, [h('section', { class: 'panel' }, [skeleton(4)])]);
        const listBox = h('div');
        root.append(top, sectionHead(t('ui.updates.releasesTitle')), listBox);

        const kindLabel = (k) => t(`ui.updates.kinds.${k}`);
        const stateChip = (s) => chip(t(`ui.updates.states.${s}`), { done: 'ok', failed: 'alert', rolledBack: 'warn', stalled: 'warn', queued: 'idle', running: 'warn' }[s] || '');

        async function install(st, rel) {
            const down = compareTags(rel.tag, st.currentTag) < 0;
            const ok = await confirmDialog({
                title: t(down ? 'ui.updates.confirmDownTitle' : 'ui.updates.confirmTitle', { tag: rel.tag }),
                body: t(down ? 'ui.updates.confirmDownBody' : 'ui.updates.confirmBody', { from: st.currentTag, tag: rel.tag }),
                confirm: t('ui.updates.confirmButton', { tag: rel.tag }),
                danger: down,
            });
            if (!ok) return;
            try {
                draw(await api('POST', '/api/v1/updates/install', { tag: rel.tag }));
                toast(t('ui.updates.queued', { tag: rel.tag }));
            } catch (e) {
                fail(e);
            }
        }

        function statusPanel(st) {
            const facts = [
                [t('ui.updates.current'), st.currentTag],
                [t('ui.updates.latest'), st.latest || (st.releases.length ? st.currentTag : t('ui.common.none'))],
                [t('ui.updates.kind'), kindLabel(st.kind)],
                [t('ui.updates.checkedAt'), st.checkedAt ? when(Date.parse(st.checkedAt)) : t('ui.updates.never')],
            ];
            // "Up to date" only when a release list is known.
            const chips = h('div', { class: 'chips' }, [
                st.updateAvailable ? chip(t('ui.updates.available', { tag: st.latest }), 'warn') : st.releases.length ? chip(t('ui.updates.upToDate'), 'ok') : null,
                st.checkError ? chip(t('ui.updates.checkFailed'), 'alert') : null,
            ]);
            const actions = h('div', { class: 'form-actions' });
            if (st.updateAvailable && st.canInstall) {
                const go = h('button', { class: 'btn btn--primary', attrs: { type: 'button', disabled: st.busy } }, [icon('update', 'icon'), t('ui.updates.installLatest', { tag: st.latest })]);
                go.addEventListener('click', () => install(st, st.releases.find((r) => r.tag === st.latest)));
                actions.append(go);
            }
            const hint = st.canInstall ? null : h('p', { class: 'small muted', text: t(`ui.updates.noAgent.${st.kind}`) });
            return panel('ui.updates.statusTitle', null, [chips, card(t('ui.updates.versionCard'), facts), hint, actions.childNodes.length ? actions : null]);
        }

        function prefsPanel(st) {
            const save = async (patch) => draw(await api('POST', '/api/v1/updates/settings', patch));
            return panel('ui.updates.autoTitle', 'ui.updates.autoDesc', [
                toggle({ labelKey: 'ui.updates.checkToggle', hintKey: 'ui.updates.checkHint', checked: st.prefs.check, disabled: st.prefs.auto, onChange: (v) => save({ check: v }) }),
                toggle({ labelKey: 'ui.updates.autoToggle', hintKey: st.canInstall ? 'ui.updates.autoHint' : 'ui.updates.autoNoAgent', checked: st.prefs.auto, disabled: !st.canInstall, onChange: (v) => save({ auto: v }) }),
                h('p', { class: 'small muted', text: t('ui.updates.source', { repo: st.repo }) }),
            ]);
        }

        function jobPanel(st) {
            const j = st.job;
            if (!j) return null;
            const facts = [[t('ui.updates.target'), j.tag]];
            if (j.from) facts.push([t('ui.updates.from'), j.from]);
            if (j.requestedAt) facts.push([t('ui.updates.requestedAt'), when(Date.parse(j.requestedAt))]);
            if (j.startedAt) facts.push([t('ui.updates.startedAt'), when(Date.parse(j.startedAt))]);
            if (j.finishedAt) facts.push([t('ui.updates.finishedAt'), when(Date.parse(j.finishedAt))]);
            if (j.reason) facts.push([t('ui.updates.reason'), t(`ui.updates.reasons.${j.reason}`)]);
            const kids = [
                h('div', { class: 'chips' }, [stateChip(j.state), offline ? chip(t('ui.updates.restarting'), 'warn') : null]),
                card(t('ui.updates.jobCard'), facts),
                j.message ? h('p', { class: 'small', text: j.message }) : null,
                h('p', { class: 'small muted', text: t(`ui.updates.stateHints.${j.state}`) }),
            ];
            if (j.log && j.log.length) kids.push(h('pre', { class: 'log', text: j.log.join('\n') }));
            if (j.state === 'queued' || j.state === 'stalled') {
                const cancel = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.updates.cancel'), attrs: { type: 'button' } });
                cancel.addEventListener('click', async () => {
                    try {
                        draw(await api('POST', '/api/v1/updates/cancel', {}));
                        toast(t('ui.updates.cancelled'));
                    } catch (e) {
                        fail(e);
                    }
                });
                kids.push(h('div', { class: 'form-actions' }, [cancel]));
            }
            return wide(panel('ui.updates.jobTitle', null, kids));
        }

        function releaseRow(st, r) {
            const date = r.publishedAt ? when(Date.parse(r.publishedAt)) : '';
            const chips = [r.current ? chip(t('ui.updates.currentChip'), 'ok') : null, r.tag === st.latest ? chip(t('ui.updates.latestChip'), 'warn') : null, r.prerelease ? chip(t('ui.updates.preChip'), 'idle') : null];
            const actions = [];
            if (st.canInstall && r.installable) {
                const go = h('button', { class: 'btn btn--secondary btn--compact', text: t('ui.updates.switchTo'), attrs: { type: 'button', disabled: st.busy } });
                go.addEventListener('click', () => install(st, r));
                actions.push(go);
            }
            if (r.url) actions.push(h('a', { class: 'btn btn--secondary btn--compact', text: t('ui.updates.onGithub'), attrs: { href: r.url, target: '_blank', rel: 'noopener noreferrer' } }));
            const notes = r.notes ? h('details', { class: 'release__notes' }, [h('summary', { text: t('ui.updates.notes') }), h('pre', { class: 'log', text: r.notes })]) : null;
            return h('li', { class: 'release' }, [
                h('div', { class: 'release__head' }, [
                    h('div', { class: 'grow' }, [h('strong', { class: 'data', text: r.tag }), h('span', { class: 'small muted', text: ` ${r.name !== r.tag ? r.name : ''}` }), h('div', { class: 'small muted', text: date })]),
                    h('div', { class: 'chips' }, chips),
                    h('div', { class: 'release__actions' }, actions),
                ]),
                notes,
            ]);
        }

        function draw(st) {
            if (!alive) return st;
            if (loadedVersion === null) loadedVersion = st.current;
            else if (st.current !== loadedVersion) {
                toast(t('ui.updates.reloaded', { version: st.current }));
                alive = false;
                setTimeout(() => location.reload(), 1500);
                return st;
            }
            const jp = jobPanel(st);
            clear(top).append(statusPanel(st), prefsPanel(st));
            if (jp) top.append(jp);
            clear(listBox);
            if (!st.releases.length) listBox.append(emptyState(t(st.checkError ? 'ui.updates.listFailed' : st.checkedAt ? 'ui.updates.noReleases' : 'ui.updates.notChecked')));
            else listBox.append(h('ul', { class: 'list releases' }, st.releases.map((r) => releaseRow(st, r))));
            schedule(st);
            return st;
        }

        function schedule(st) {
            clearTimeout(timer);
            if (alive && (st.busy || offline)) timer = setTimeout(poll, UPDATE_POLL_MS);
        }
        async function poll() {
            try {
                const st = await api('GET', '/api/v1/updates');
                offline = false;
                state.updateAvailable = Boolean(st.updateAvailable);
                paintUpdateDot();
                draw(st);
            } catch (e) {
                // The service restarts during an update (no answer, or a
                // 5xx from a proxy in front): keep asking. Anything else,
                // above all an expired session (the login form is shown),
                // ends the polling; it would reset the form every time.
                offline = !e.status || e.status >= 500;
                if (alive && offline) timer = setTimeout(poll, UPDATE_POLL_MS);
            }
        }

        check.addEventListener('click', async () => {
            check.disabled = true;
            try {
                const st = draw(await api('POST', '/api/v1/updates/check', {}));
                toast(st.checkError ? t('ui.updates.checkFailed') : st.updateAvailable ? t('ui.updates.available', { tag: st.latest }) : t('ui.updates.upToDate'), st.checkError ? 'error' : undefined);
            } catch (e) {
                fail(e);
            } finally {
                check.disabled = false;
            }
        });

        api('GET', '/api/v1/updates').then(
            (st) => {
                draw(st);
                // Never checked on this machine yet: ask GitHub once now.
                if (!st.checkedAt && st.prefs.check) api('POST', '/api/v1/updates/check', {}).then(draw, () => {});
            },
            (e) => clear(top).append(errorState(e))
        );
        return {
            destroy() {
                alive = false;
                clearTimeout(timer);
            },
        };
    }
    // Semver order of two tags like 'v3.4.2' (prereleases first).
    function compareTags(a, b) {
        const p = (s) => /^v?(\d+)\.(\d+)\.(\d+)(?:-(.+))?$/.exec(s) || [];
        const x = p(a);
        const y = p(b);
        for (let i = 1; i <= 3; i++) if (Number(x[i]) !== Number(y[i])) return Number(x[i]) - Number(y[i]);
        if ((x[4] || '') === (y[4] || '')) return 0;
        if (!x[4]) return 1;
        if (!y[4]) return -1;
        return x[4] < y[4] ? -1 : 1;
    }
    // A dot on the Updates nav item when a newer release is known. The
    // answer is kept, so a rebuilt nav (workspace switch) shows it again.
    function paintUpdateDot() {
        for (const a of document.querySelectorAll('.nav-item[data-page="updates"]')) a.classList.toggle('nav-item--dot', Boolean(state.updateAvailable));
    }
    function markUpdateNav() {
        if (!(platformScope() && isPlatformAdmin())) return;
        api('GET', '/api/v1/updates').then(
            (st) => {
                state.updateAvailable = Boolean(st.updateAvailable);
                paintUpdateDot();
            },
            () => {}
        );
    }

    // Ayarlar card: the mode switch (platform owner only).
    function multiUserCard() {
        const on = Boolean(state.multiUser);
        return panel('ui.multiuser.title', 'ui.multiuser.desc', [
            h('ul', { class: 'small muted list' }, ['ui.multiuser.point1', 'ui.multiuser.point2', 'ui.multiuser.point3'].map((k) => h('li', { text: t(k) }))),
            toggle({
                labelKey: 'ui.multiuser.toggle',
                hintKey: on ? 'ui.multiuser.onHint' : 'ui.multiuser.offHint',
                checked: on,
                onChange: async (v) => {
                    if (!v && !(await confirmDialog({ title: t('ui.multiuser.offTitle'), body: t('ui.multiuser.offBody'), confirm: t('ui.multiuser.offConfirm'), danger: false }))) throw new Error(t('ui.common.cancelled'));
                    await saveConfig({ multiUser: { ...(state.config.multiUser || {}), enabled: v } });
                    state.session = await api('GET', '/api/session');
                    try {
                        sessionStorage.removeItem('ws');
                    } catch {
                        // nothing stored
                    }
                    await showApp();
                },
            }),
        ]);
    }

    // Ayarlar card inside a workspace: switches that belong to the workspace.
    function workspaceSettingsCard() {
        const c = state.config;
        const sw = (key, labelKey, hintKey) => toggle({ labelKey, hintKey, checked: c[key] === true, onChange: (v) => saveConfig({ [key]: v }) });
        return panel('ui.wsSettings.title', 'ui.wsSettings.desc', [
            sw('enableAccessLogs', 'ui.wsSettings.accessLogs', 'ui.wsSettings.accessLogsHint'),
            sw('customErrorPages', 'ui.wsSettings.errorPages', 'ui.wsSettings.errorPagesHint'),
            sw('notifyAdminAccess', 'ui.wsSettings.notifyAccess', 'ui.wsSettings.notifyAccessHint'),
            sw('attackCloudflare', 'ui.wsSettings.attackCf', 'ui.wsSettings.attackCfHint'),
        ]);
    }

    // ============================================================ shell
    function currentTheme() {
        try {
            return localStorage.getItem('theme') === 'light' ? 'light' : 'dark';
        } catch {
            return 'dark';
        }
    }
    function setTheme(v) {
        document.documentElement.dataset.theme = v;
        try {
            localStorage.setItem('theme', v);
        } catch {
            // storage blocked; the theme still applies for this visit
        }
    }

    // Banner above every page while attack mode is active or traffic is
    // elevated; fed by the live summary.
    function drawAttackBanner(live) {
        const a = live && live.attack;
        let banner = $('attack-banner');
        if (!a || a.state === 'normal') {
            if (banner) banner.remove();
            return;
        }
        if (!banner) {
            banner = h('div', { class: 'attack-banner', attrs: { id: 'attack-banner', role: 'status' } });
            $('main').prepend(banner);
        }
        const key = a.state === 'attack' ? 'ui.attack.banner' : a.state === 'recovering' ? 'ui.attack.bannerRecovering' : 'ui.attack.bannerElevated';
        banner.className = `attack-banner attack-banner--${a.state}`;
        clear(banner).append(h('span', { class: 'live-dot live-dot--alert' }), h('strong', { text: t(key) }), h('a', { attrs: { href: '#/security' }, text: t('ui.attack.bannerLink') }));
    }

    function navButton(p, bottom) {
        const a = h('a', { class: 'nav-item', attrs: { href: `#/${p.id}` }, data: { page: p.id } }, [icon(p.icon), h('span', { class: 'nav-item__label', text: t(`ui.titles.${p.id}`) })]);
        if (!bottom) a.setAttribute('title', t(`ui.titles.${p.id}`));
        return a;
    }
    // Phones: the bottom bar holds the first pages and a "more" button that
    // opens every page in a sheet, instead of a bar that scrolls sideways.
    const BOTTOM_SLOTS = 4;
    function openMoreSheet() {
        const titleId = 'more-dlg';
        const grid = h('nav', { class: 'sheet-nav', attrs: { 'aria-labelledby': titleId } });
        const dialog = h('div', { class: 'drawer', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [h('div', { class: 'drawer__head' }, [h('h2', { text: t('ui.nav.moreTitle'), attrs: { id: titleId } })]), grid]);
        const close = openLayer(dialog, { drawer: true });
        for (const p of visiblePages()) {
            if (p.sep) continue;
            const a = navButton(p, true);
            if (p.id === state.page) a.setAttribute('aria-current', 'page');
            a.addEventListener('click', close);
            grid.append(a);
        }
    }
    function buildNav() {
        const nav = clear($('nav'));
        const bottom = clear($('bottom-nav'));
        const pages = visiblePages();
        for (const p of pages) {
            if (p.sep) {
                nav.append(h('div', { class: 'nav-sep', attrs: { role: 'separator' } }));
                continue;
            }
            nav.append(navButton(p));
        }
        const real = pages.filter((p) => !p.sep);
        const slots = real.length > BOTTOM_SLOTS + 1 ? real.slice(0, BOTTOM_SLOTS) : real;
        for (const p of slots) bottom.append(navButton(p, true));
        if (slots.length < real.length) {
            const more = h('button', { class: 'nav-item', attrs: { type: 'button', 'aria-haspopup': 'dialog' } }, [icon('menu'), h('span', { class: 'nav-item__label', text: t('ui.nav.more') })]);
            more.addEventListener('click', openMoreSheet);
            bottom.append(more);
        }
        paintUpdateDot();
    }
    function markNav(id) {
        for (const a of document.querySelectorAll('.nav-item[data-page]')) {
            if (a.dataset.page === id) a.setAttribute('aria-current', 'page');
            else a.removeAttribute('aria-current');
        }
    }

    // Pages that were merged into another one; old links still open it.
    const PAGE_ALIASES = { members: 'users' };
    function route() {
        const raw = (location.hash.match(/^#\/([a-z]+)/) || [])[1] || 'overview';
        const id = PAGE_ALIASES[raw] || raw;
        const page = visiblePages().find((p) => p.id === id) || PAGES[0];
        if (state.pageApi && state.pageApi.destroy) state.pageApi.destroy();
        state.page = page.id;
        markNav(page.id);
        document.title = `${t(`ui.titles.${page.id}`)} · dasiiproxy`;
        const root = clear($('page'));
        if (!state.summary) {
            root.append(skeleton(8));
            return;
        }
        try {
            state.pageApi = page.render(root) || {};
        } catch (e) {
            root.append(errorState(e));
            state.pageApi = {};
        }
        $('main').focus({ preventScroll: true });
    }

    async function loadSummary() {
        const s = await api('GET', '/api/summary');
        state.summary = s;
        state.config = s.config;
        state.live = s.live;
        drawAttackBanner(s.live);
        state.tz = s.config.timezone || 'Europe/Istanbul';
        $('profile-version').textContent = t('ui.profile.version', { version: s.version });
        if (state.multiUser && state.me) document.querySelector('#profile-btn strong').textContent = state.me.username;
        drawAvatar();
    }

    // The round avatar in the profile button: the user's own picture link
    // (multi-user mode), else initials. The picture is loaded without a
    // referrer and falls back to the initials when it does not load.
    function initialsOf(name) {
        const parts = String(name || '')
            .split(/[s._-]+/)
            .filter(Boolean);
        const letters = parts.length > 1 ? parts[0][0] + parts[1][0] : (parts[0] || 'DP').slice(0, 2);
        return letters.toLocaleUpperCase(intl());
    }
    function drawAvatar() {
        const el = document.querySelector('#profile-btn .avatar');
        if (!el) return;
        const me = state.multiUser ? state.me : null;
        const initials = initialsOf(me ? me.username : 'DP');
        clear(el);
        if (me && me.avatarUrl) {
            const img = h('img', { attrs: { src: me.avatarUrl, alt: '', referrerpolicy: 'no-referrer', decoding: 'async' } });
            img.addEventListener('error', () => {
                clear(el);
                el.textContent = initials;
            });
            el.append(img);
        } else el.textContent = initials;
    }
    function avatarDialog() {
        const titleId = 'avatar-dlg';
        const current = (state.me && state.me.avatarUrl) || '';
        const url = input({ type: 'url', value: current, maxlength: 512, spellcheck: 'false', autocomplete: 'off', placeholder: 'https://', 'data-autofocus': true });
        const cancel = h('button', { class: 'btn btn--secondary', text: t('ui.common.cancel'), attrs: { type: 'button' } });
        const remove = current ? h('button', { class: 'btn btn--danger', text: t('ui.avatar.remove'), attrs: { type: 'button' } }) : null;
        const form = h('form', { attrs: { novalidate: true } }, [
            field('ui.avatar.url', url, 'ui.avatar.hint'),
            h('div', { class: 'dialog__actions' }, [remove, cancel, h('button', { class: 'btn btn--primary', text: t('ui.common.save'), attrs: { type: 'submit' } })]),
        ]);
        const dialog = h('div', { class: 'dialog', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId } }, [h('h2', { text: t('ui.avatar.title'), attrs: { id: titleId } }), form]);
        const close = openLayer(dialog);
        cancel.addEventListener('click', close);
        async function save(value) {
            state.me = await api('POST', '/api/v1/me/avatar', { url: value });
            drawAvatar();
            toast(t(value ? 'ui.avatar.saved' : 'ui.avatar.removed'));
            close();
        }
        if (remove)
            remove.addEventListener('click', () => {
                save('').catch(fail);
            });
        onSubmit(form, () => save(url.value.trim()));
    }

    // Server-sent events: live summary every few seconds.
    function startEvents() {
        stopEvents();
        if (document.hidden || !window.EventSource) return;
        const es = new EventSource(scopedPath('/api/events', 'GET'));
        state.events = es;
        es.addEventListener('summary', (e) => {
            try {
                state.live = JSON.parse(e.data);
            } catch {
                return;
            }
            drawAttackBanner(state.live);
            if (state.pageApi && state.pageApi.onLive) state.pageApi.onLive(state.live);
        });
        es.addEventListener('error', async () => {
            // Reconnects on its own; stop for good if the session is gone.
            try {
                const s = await api('GET', '/api/session');
                if (!s.authenticated) {
                    stopEvents();
                    showLogin();
                }
            } catch {
                // offline: EventSource keeps retrying
            }
        });
    }
    function stopEvents() {
        if (state.events) state.events.close();
        state.events = null;
    }
    document.addEventListener('visibilitychange', () => {
        if (!state.csrf) return;
        if (document.hidden) stopEvents();
        else startEvents();
    });

    // Profile menu (opens upward)
    function toggleProfileMenu() {
        const btn = $('profile-btn');
        const existing = $('profile-menu');
        if (existing) {
            existing.remove();
            btn.setAttribute('aria-expanded', 'false');
            return;
        }
        const item = (iconName, key, fn, danger) => {
            const b = h('button', { class: `menu-item${danger ? ' menu-item--danger' : ''}`, attrs: { type: 'button', role: 'menuitem' } }, [icon(iconName), t(key)]);
            b.addEventListener('click', () => {
                toggleProfileMenu();
                fn();
            });
            return b;
        };
        const menu = h('div', { class: 'menu', attrs: { id: 'profile-menu', role: 'menu' } }, [
            item('settings', 'ui.profile.settings', () => (location.hash = '#/settings')),
            item('moon', 'ui.profile.theme', () => setTheme(currentTheme() === 'dark' ? 'light' : 'dark')),
            item('search', 'ui.profile.palette', openPalette),
            state.multiUser && state.me ? item('image', 'ui.profile.avatar', avatarDialog) : null,
            h('div', { class: 'menu-sep', attrs: { role: 'separator' } }),
            item('logout', 'ui.profile.logout', logout, true),
        ]);
        $('profile').append(menu);
        btn.setAttribute('aria-expanded', 'true');
        menu.querySelector('button').focus();
        menu.addEventListener('keydown', (e) => {
            const items = [...menu.querySelectorAll('.menu-item')];
            const i = items.indexOf(document.activeElement);
            if (e.key === 'Escape') {
                toggleProfileMenu();
                btn.focus();
            } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                items[(i + 1) % items.length].focus();
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                items[(i - 1 + items.length) % items.length].focus();
            }
        });
    }
    document.addEventListener('mousedown', (e) => {
        const menu = $('profile-menu');
        if (menu && !$('profile').contains(e.target)) toggleProfileMenu();
    });

    async function logout() {
        try {
            await api('POST', '/api/logout', {});
        } catch {
            // already logged out
        }
        showLogin();
    }

    // Command palette (Ctrl/Cmd+K): pages, actions, request IDs, IPs, routes.
    function openPalette() {
        if ($('palette')) return;
        const q = h('input', { attrs: { type: 'search', placeholder: t('ui.palette.placeholder'), 'aria-label': t('ui.palette.placeholder'), 'aria-controls': 'palette-list', autocomplete: 'off' } });
        const list = h('ul', { attrs: { id: 'palette-list', role: 'listbox' } });
        const box = h('div', { class: 'palette', attrs: { id: 'palette', role: 'dialog', 'aria-modal': 'true', 'aria-label': t('ui.palette.title') } }, [h('label', { class: 'search' }, [icon('search'), q]), list]);
        let items = [];
        let sel = 0;
        const close = openLayer(box);
        function commands(text) {
            const s = text.trim();
            const lower = s.toLowerCase();
            const out = [];
            for (const p of visiblePages()) if (!p.sep && (!lower || t(`ui.titles.${p.id}`).toLocaleLowerCase(intl()).includes(s.toLocaleLowerCase(intl())))) out.push({ icon: p.icon, label: t('ui.palette.goTo', { page: t(`ui.titles.${p.id}`) }), run: () => (location.hash = `#/${p.id}`) });
            if (/^[0-9a-f-]{36}$/i.test(s)) out.unshift({ icon: 'logs', label: t('ui.palette.openRequest', { id: s }), run: () => openDecision(s) });
            if (/^[0-9a-f:.]+(\/\d{1,3})?$/i.test(s) && (s.includes('.') || s.includes(':'))) {
                out.unshift({ icon: 'bans', label: t('ui.palette.ban', { ip: s }), run: () => banIp(s) });
                out.unshift({ icon: 'security', label: t('ui.palette.whitelist', { ip: s }), run: () => whitelistIp(s) });
            }
            const vh = Object.keys((state.summary && state.summary.vhosts) || {});
            for (const d of vh.filter((d) => lower && d.includes(lower)).slice(0, 5)) {
                out.push({
                    icon: 'routes',
                    label: t('ui.palette.route', { domain: d }),
                    run: () => {
                        try {
                            sessionStorage.setItem('routeSearch', d);
                        } catch {
                            // ignore
                        }
                        location.hash = '#/routes';
                        if (state.page === 'routes') route();
                    },
                });
            }
            const maint = state.config && state.config.maintenanceMode;
            if (!lower || t('ui.palette.maintenanceOn').toLocaleLowerCase(intl()).includes(s.toLocaleLowerCase(intl())) || t('ui.palette.maintenanceOff').toLocaleLowerCase(intl()).includes(s.toLocaleLowerCase(intl()))) {
                out.push({ icon: 'settings', label: t(maint ? 'ui.palette.maintenanceOff' : 'ui.palette.maintenanceOn'), run: () => saveConfig({ maintenanceMode: !maint }).catch(fail) });
            }
            out.push({ icon: 'moon', label: t('ui.palette.theme'), run: () => setTheme(currentTheme() === 'dark' ? 'light' : 'dark') });
            out.push({ icon: 'logout', label: t('ui.palette.logout'), run: logout });
            return out.slice(0, 12);
        }
        function draw() {
            items = commands(q.value);
            sel = Math.min(sel, Math.max(0, items.length - 1));
            clear(list);
            if (!items.length) list.append(h('li', { class: 'muted small', text: t('ui.palette.nothing') }));
            items.forEach((c, i) => {
                const b = h('button', { class: 'menu-item', attrs: { type: 'button', tabindex: -1 } }, [icon(c.icon), c.label]);
                b.addEventListener('click', () => {
                    close();
                    c.run();
                });
                list.append(h('li', { attrs: { role: 'option', 'aria-selected': String(i === sel) } }, [b]));
            });
        }
        q.addEventListener('input', () => {
            sel = 0;
            draw();
        });
        q.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                sel = Math.min(items.length - 1, sel + 1);
                draw();
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                sel = Math.max(0, sel - 1);
                draw();
            } else if (e.key === 'Enter' && items[sel]) {
                e.preventDefault();
                close();
                items[sel].run();
            }
        });
        draw();
        q.focus();
    }
    document.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && state.csrf) {
            e.preventDefault();
            openPalette();
        }
    });

    // ------------------------------------------------------------ login
    function showLogin() {
        state.csrf = null;
        state.summary = null;
        stopEvents();
        clear($('layer'));
        $('app-view').hidden = true;
        $('login-view').hidden = false;
        $('login-totp-field').hidden = true;
        $('login-password').value = '';
        $('login-error').textContent = '';
        $('ws-bar').hidden = true;
        state.me = null;
        const forced = $('force-form');
        if (forced) forced.remove();
        $('login-form').hidden = false;
        // Multi-user mode asks for a user name; otherwise the form is the v3.1 one.
        const mu = Boolean(state.session && state.session.multiUser);
        $('login-username-field').hidden = !mu;
        $('login-username-hidden').disabled = mu;
        if (mu) $('login-username').focus();
        else $('login-password').focus();
    }
    async function showApp() {
        state.multiUser = Boolean(state.session && state.session.multiUser);
        state.me = null;
        state.ws = null;
        state.role = null;
        state.summary = null;
        if (state.multiUser) {
            if (state.session.user && state.session.user.mustChangePassword) return showForcedChange('');
            let any = false;
            try {
                any = await loadMe();
            } catch (e) {
                if (e.status === 401) return undefined;
                throw e;
            }
            if (!any) {
                // Signed in, but not a member anywhere yet.
                $('login-view').hidden = true;
                $('app-view').hidden = false;
                buildNav();
                drawWorkspaceBar();
                clear($('page')).append(emptyState(t('ui.ws.none')));
                return undefined;
            }
        }
        $('login-view').hidden = true;
        $('app-view').hidden = false;
        buildNav();
        drawWorkspaceBar();
        route();
        markUpdateNav();
        try {
            await loadSummary();
            route();
            startEvents();
        } catch (e) {
            if (e.status !== 401) clear($('page')).append(errorState(e));
        }
    }
    function initLogin() {
        const form = $('login-form');
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = form.querySelector('button[type="submit"]');
            btn.disabled = true;
            $('login-error').textContent = '';
            try {
                const body = { password: $('login-password').value };
                if (!$('login-username-field').hidden) body.username = $('login-username').value.trim().toLowerCase();
                if (!$('login-totp-field').hidden) body.totp = $('login-totp').value.trim();
                const r = await api('POST', '/api/login', body);
                state.csrf = r.csrfToken;
                state.session = await api('GET', '/api/session');
                // First login or after a reset: set an own password before anything else.
                if (r.mustChangePassword) return showForcedChange(body.password);
                await showApp();
            } catch (err) {
                if (err.code === 'auth.totpRequired') {
                    $('login-totp-field').hidden = false;
                    $('login-totp').focus();
                }
                $('login-error').textContent = err.message;
            } finally {
                btn.disabled = false;
            }
        });
    }

    // First-run wizard inside the login card: code + password, then time zone
    // and an optional first route; one request at the end.
    async function showWizard() {
        let info = { needed: true, codeFile: 'setup-token' };
        try {
            info = await api('GET', '/api/setup');
        } catch {
            // keep defaults
        }
        if (!info.needed) return;
        const card = document.querySelector('.login__card');
        const form = $('login-form');
        form.hidden = true;
        const code = input({ autocomplete: 'off', spellcheck: 'false', 'aria-label': t('ui.wizard.code') });
        const pw = input({ type: 'password', autocomplete: 'new-password', 'aria-label': t('ui.wizard.password') });
        const pw2 = input({ type: 'password', autocomplete: 'new-password', 'aria-label': t('ui.wizard.passwordAgain') });
        let zone = 'Europe/Istanbul';
        try {
            zone = Intl.DateTimeFormat().resolvedOptions().timeZone || zone;
        } catch {
            // default
        }
        const tz = input({ value: zone, spellcheck: 'false', 'aria-label': t('ui.wizard.timezone') });
        const domain = input({ spellcheck: 'false', placeholder: 'ornek.com', 'aria-label': t('ui.wizard.domain') });
        const port = input({ type: 'number', min: 1, max: 65535, placeholder: '3000', 'aria-label': t('ui.wizard.port') });
        const err = h('p', { class: 'login__error', attrs: { role: 'alert' } });
        const step1 = h('div', { class: 'wizard__step' }, [h('p', { class: 'muted small', text: t('ui.wizard.codeHint', { file: info.codeFile || 'setup-token' }) }), field('ui.wizard.code', code), field('ui.wizard.password', pw, 'ui.wizard.passwordHint'), field('ui.wizard.passwordAgain', pw2)]);
        const step2 = h('div', { class: 'wizard__step', attrs: { hidden: true } }, [field('ui.wizard.timezone', tz), h('p', { class: 'muted small', text: t('ui.wizard.routeHint') }), h('div', { class: 'form-grid' }, [field('ui.wizard.domain', domain), field('ui.wizard.port', port)])]);
        const next = h('button', { class: 'btn btn--primary', text: t('ui.wizard.next'), attrs: { type: 'button' } });
        const back = h('button', { class: 'btn btn--secondary', text: t('ui.wizard.back'), attrs: { type: 'button', hidden: true } });
        const finish = h('button', { class: 'btn btn--primary', text: t('ui.wizard.finish'), attrs: { type: 'submit', hidden: true } });
        // Two steps; the stepper shows where the user is (aria-current on the step).
        const s1 = h('li', { text: t('ui.wizard.step1') });
        const s2 = h('li', { text: t('ui.wizard.step2') });
        const stepLabel = h('span', { class: 'sr-only' });
        const showStep = (n) => {
            step1.hidden = n !== 1;
            step2.hidden = n !== 2;
            next.hidden = n !== 1;
            back.hidden = n !== 2;
            finish.hidden = n !== 2;
            s1.dataset.state = n === 1 ? 'current' : 'done';
            s2.dataset.state = n === 2 ? 'current' : 'todo';
            for (const [li, i] of [[s1, 1], [s2, 2]]) {
                if (i === n) li.setAttribute('aria-current', 'step');
                else li.removeAttribute('aria-current');
            }
            stepLabel.textContent = t('ui.wizard.stepOf', { n });
        };
        const wizard = h('form', { class: 'wizard', attrs: { novalidate: true, id: 'setup-form' } }, [
            h('h2', { text: t('ui.wizard.title') }),
            h('p', { class: 'wizard__lead', text: t('ui.wizard.subtitle') }),
            h('ol', { class: 'stepper', attrs: { 'aria-label': t('ui.wizard.title') } }, [s1, s2]),
            stepLabel,
            step1,
            step2,
            err,
            h('div', { class: 'form-actions' }, [back, next, finish]),
        ]);
        showStep(1);
        next.addEventListener('click', () => {
            err.textContent = '';
            if (!code.value.trim()) return (err.textContent = t('ui.wizard.codeMissing'));
            if (pw.value !== pw2.value) return (err.textContent = t('ui.wizard.mismatch'));
            showStep(2);
            tz.focus();
        });
        back.addEventListener('click', () => {
            showStep(1);
            code.focus();
        });
        wizard.addEventListener('submit', async (e) => {
            e.preventDefault();
            finish.disabled = true;
            err.textContent = '';
            try {
                const body = { code: code.value.trim(), password: pw.value, timezone: tz.value.trim() };
                if (domain.value.trim()) body.route = { domain: domain.value.trim().toLowerCase(), port: port.value.trim() };
                const r = await api('POST', '/api/setup', body);
                state.csrf = r.csrfToken;
                state.session = await api('GET', '/api/session');
                wizard.remove();
                delete card.dataset.mode;
                form.hidden = false;
                await showApp();
            } catch (x) {
                err.textContent = x.message;
                if (x.code === 'setup.code' || x.code === 'password.weak') back.click();
            } finally {
                finish.disabled = false;
            }
        });
        card.dataset.mode = 'setup';
        card.append(wizard);
        code.focus();
    }

    function applyStaticText() {
        for (const n of document.querySelectorAll('[data-i18n]')) n.textContent = t(n.dataset.i18n);
        for (const n of document.querySelectorAll('[data-i18n-label]')) n.setAttribute('aria-label', t(n.dataset.i18nLabel));
    }

    async function init() {
        setTheme(currentTheme());
        try {
            const res = await fetch('/assets/locale.json', { credentials: 'same-origin' });
            dict = await res.json();
            const l = res.headers.get('content-language');
            if (l && Object.prototype.hasOwnProperty.call(LANGUAGES, l)) lang = l;
        } catch {
            dict = {};
        }
        document.documentElement.lang = lang;
        applyStaticText();
        initLogin();
        $('profile-btn').addEventListener('click', toggleProfileMenu);
        watchRole();
        window.addEventListener('hashchange', route);
        try {
            const s = await api('GET', '/api/session');
            state.session = s;
            if (s.authenticated) {
                state.csrf = s.csrfToken;
                await showApp();
            } else {
                showLogin();
                if (!s.passwordSet) showWizard();
            }
        } catch (e) {
            showLogin();
            $('login-error').textContent = e.message;
        }
    }

    document.addEventListener('DOMContentLoaded', init);
})();
