'use strict';

// Interactive (or non-interactive) setup wizard. Prompts and messages are
// in the configured language (locales/); safe to re-run: empty answers keep current
// values. Secrets go to secrets.json (0600), never to config.json.

const https = require('https');
const crypto = require('crypto');
const path = require('path');
const { t, setLocale, localeFromConfig, LOCALES } = require('./src/i18n');
const { createSettings, ValidationError } = require('./src/config/settings');
const { hashPassword, hashPasswordSync, passwordProblem } = require('./src/admin/password');
const { generateApiKey } = require('./src/sessions/api');
const { canonicalIp } = require('./src/security/ip');
const { openTty, readLine, readStdinLine } = require('./src/cli/prompt');

function parseArgs(argv) {
    const opts = { whitelist: [] };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === '--help' || a === '-h') opts.help = true;
        else if (a === '--non-interactive') opts.nonInteractive = true;
        else if (a === '--password-stdin') opts.passwordStdin = true;
        else if (a === '--webhook') opts.webhook = argv[++i];
        else if (a === '--block-ai-bots') opts.blockAIBots = true;
        else if (a === '--no-access-logs') opts.accessLogs = false;
        else if (a === '--whitelist') opts.whitelist.push(...String(argv[++i] || '').split(','));
        else if (a === '--gen-key') opts.genKey = true;
        else if (a === '--language') opts.language = String(argv[++i] || '');
        else throw new Error(`unknown option: ${a}`);
    }
    return opts;
}

function getPublicIp() {
    return new Promise((resolve) => {
        const req = https.get('https://api.ipify.org', { timeout: 5000 }, (res) => {
            let data = '';
            res.on('data', (c) => (data += c));
            res.on('end', () => {
                const ip = canonicalIp(data.trim());
                resolve(ip && !ip.includes(':') ? ip : '');
            });
        });
        req.on('timeout', () => req.destroy());
        req.on('error', () => resolve(''));
    });
}

// Sends a code to the webhook; the URL (including any ?thread_id=) is used
// as given after validation.
function sendWebhookCode(webhookUrl) {
    const code = String(crypto.randomInt(100000, 1000000));
    const payload = JSON.stringify({ content: t('setup.webhookCodeMessage', { code }) });
    return new Promise((resolve) => {
        const req = https.request(webhookUrl, {
            method: 'POST',
            timeout: 10000,
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
        });
        req.on('response', (res) => {
            res.resume();
            resolve(res.statusCode >= 200 && res.statusCode < 300 ? code : null);
        });
        req.on('timeout', () => req.destroy());
        req.on('error', () => resolve(null));
        req.end(payload);
    });
}

async function main(argv) {
    const dataDir = process.env.DASIIPROXY_DATA_DIR || __dirname;
    // Help and prompts in the configured language, or the one asked for.
    localeFromConfig(dataDir);
    const opts = parseArgs(argv);
    if (opts.language !== undefined) {
        if (!LOCALES.includes(opts.language)) {
            console.log(t('setup.languageInvalid', { languages: LOCALES.join(', ') }));
            return 1;
        }
        setLocale(opts.language);
    }
    if (opts.help) {
        console.log(t('setup.help'));
        return 0;
    }
    const settings = createSettings({ dataDir, hashLegacyPassword: hashPasswordSync });
    settings.load();
    const cur = settings.get();

    const input = opts.nonInteractive ? null : openTty();
    if (!opts.nonInteractive && !input) {
        console.log(t('setup.noTty'));
        return 1;
    }
    const ask = (q) => readLine(input, q);
    const yn = async (key, current) => {
        const ans = (await ask(t(key, { current: current ? t('setup.yes') : t('setup.no') }))).trim().toLocaleLowerCase('tr-TR');
        if (ans === '') return current;
        return ans === 'e' || ans === 'evet' || ans === 'y' || ans === 'yes';
    };

    console.log(t('setup.title'));
    console.log(t('setup.intro', { dir: path.resolve(dataDir) }));

    const patch = {};
    if (opts.language) patch.language = opts.language;
    if (opts.nonInteractive) {
        if (opts.blockAIBots) patch.blockAIBots = true;
        if (opts.accessLogs === false) patch.enableAccessLogs = false;
    } else {
        patch.hotDomainDetect = await yn('setup.hotDomain', cur.hotDomainDetect !== false);
        patch.enableAccessLogs = await yn('setup.accessLogs', cur.enableAccessLogs !== false);
        patch.blockAIBots = await yn('setup.aiBots', Boolean(cur.blockAIBots));
        patch.preferDefaultStaticPages = await yn('setup.staticPages', cur.preferDefaultStaticPages !== false);
    }

    // ---- dashboard password ----
    let password = null;
    if (opts.passwordStdin) password = await readStdinLine();
    else if (process.env.DASIIPROXY_ADMIN_PASSWORD) password = process.env.DASIIPROXY_ADMIN_PASSWORD;
    else if (!opts.nonInteractive) {
        const change = cur.dashboardPasswordHash ? await yn('setup.passwordKeep', false) : true;
        while (change) {
            const first = await readLine(input, t('cli.passwordPrompt'), { hidden: true });
            if (!first && cur.dashboardPasswordHash) break;
            const problem = passwordProblem(first);
            if (problem) {
                console.log(t('cli.passwordWeak', { reason: t(problem) }));
                continue;
            }
            const second = await readLine(input, t('cli.passwordConfirm'), { hidden: true });
            if (first !== second) {
                console.log(t('cli.passwordMismatch'));
                continue;
            }
            password = first;
            break;
        }
    }
    if (password !== null) {
        const problem = passwordProblem(password);
        if (problem) {
            console.log(t('cli.passwordWeak', { reason: t(problem) }));
            return 1;
        }
        settings.setSecret('dashboardPasswordHash', await hashPassword(password));
        console.log(t('cli.passwordSaved'));
    }

    // ---- whitelist ----
    let extraIps = opts.whitelist;
    if (!opts.nonInteractive) extraIps = extraIps.concat((await ask(t('setup.whitelist'))).split(','));
    const ips = [];
    for (const raw of extraIps.map((s) => s.trim()).filter(Boolean)) {
        const ip = canonicalIp(raw);
        if (ip) ips.push(ip);
        else console.log(t('setup.invalidIp', { ip: raw }));
    }
    if (ips.length) patch.ipWhitelist = Array.from(new Set([...cur.ipWhitelist, ...ips]));

    // ---- Discord webhook ----
    if (opts.webhook) {
        patch.discordWebhook = opts.webhook;
    } else if (!opts.nonInteractive) {
        for (;;) {
            const url = (await ask(t('setup.webhook'))).trim();
            if (!url) break;
            try {
                settings.update({ discordWebhook: url }); // validates host/scheme; reverted below if unverified
            } catch (e) {
                if (!(e instanceof ValidationError)) throw e;
                console.log(t('setup.webhookInvalid'));
                continue;
            }
            const clean = settings.get().discordWebhook;
            settings.update({ discordWebhook: cur.discordWebhook || '' });
            console.log(t('setup.webhookSending'));
            const code = await sendWebhookCode(clean);
            if (!code) {
                console.log(t('setup.webhookFailed'));
                continue;
            }
            const entered = (await ask(t('setup.webhookCode'))).trim();
            if (entered === code) {
                patch.discordWebhook = clean;
                console.log(t('setup.webhookOk'));
                break;
            }
            console.log(t('setup.webhookWrongCode'));
        }
    }

    // ---- dpsession API key ----
    const wantKey = opts.genKey || (!opts.nonInteractive && (await yn('setup.genKey', false)));
    if (wantKey) {
        const key = generateApiKey();
        settings.setSecret('dpSessionApiKey', key);
        console.log(t('cli.keyGenerated', { key }));
    }

    // ---- public IP ----
    if (!cur.serverPublicIp) {
        console.log(t('setup.detectingIp'));
        const ip = await getPublicIp();
        if (ip) {
            patch.serverPublicIp = ip;
            console.log(t('setup.ipFound', { ip }));
        } else {
            console.log(t('setup.ipNotFound'));
        }
    }

    settings.update(patch);
    if (!settings.get().dashboardPasswordHash) console.log(t('setup.noPassword'));
    console.log(t('setup.done'));
    if (input && input !== process.stdin) input.destroy();
    return 0;
}

if (require.main === module) {
    main(process.argv.slice(2)).then(
        (code) => process.exit(code),
        (err) => {
            console.error(t('setup.failed', { error: err.message }));
            process.exit(1);
        }
    );
}

module.exports = { main, parseArgs };
