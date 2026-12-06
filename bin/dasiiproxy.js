#!/usr/bin/env node
'use strict';

// dasiiproxy command line. User-facing output comes from locales/<language>.json
// (the `language` setting, read from config.json before anything is printed).
//   dasiiproxy set-password      prompt (hidden) and store a scrypt hash
//   dasiiproxy set-password --stdin   read the password from stdin (scripts)
//   dasiiproxy gen-key           create a new dpsession API key (shown once)
//   dasiiproxy status            install summary, and whether the server runs
//   dasiiproxy add <domain> <port|maintenance>, remove <domain>
//   dasiiproxy ban <ip|cidr> [--minutes N] [--reason TEXT], unban <ip|cidr>
//   dasiiproxy bans export [--format json|csv] [--out FILE]
//   dasiiproxy bans import <FILE|-> [--format json|csv] [--replace [--force]] [--dry-run]
//   dasiiproxy backup [--out FILE] [--passphrase-stdin]
//   dasiiproxy restore <FILE> [--passphrase-stdin]
//   dasiiproxy migrate [--from V2_DIR] [--dry-run]
//   dasiiproxy attack on|off|auto|status
//   dasiiproxy multiuser enable|disable|status
//   dasiiproxy workspace create <name> | list | delete <id|slug>
//   dasiiproxy user create <username> [--workspace ID|SLUG] [--role owner|editor|viewer]
//   dasiiproxy user disable|enable|reset-password <username>
//   add, remove, ban, unban and bans take --workspace <id|slug>
//   dasiiproxy migrate-storage --to sqlite|json   (stop the server first)
//   dasiiproxy config export [--out FILE] | validate FILE | diff FILE | apply FILE [--dry-run]
//   dasiiproxy upstream add|remove|drain <domain> <host:port|unix:/path> [--weight N] [--backup] [--https] [--insecure] [--undrain]
// Data directory: DASIIPROXY_DATA_DIR or the install directory.

const path = require('path');
const { t, localeFromConfig } = require('../src/i18n');
const { createSettings } = require('../src/config/settings');
const { hashPassword, hashPasswordSync, passwordProblem } = require('../src/admin/password');
const { generateApiKey } = require('../src/sessions/api');
const { openTty, readLine, readStdinLine } = require('../src/cli/prompt');
const cmds = require('../src/cli/commands');

// "--name value" or "--name=value"; undefined when absent.
function flag(args, name) {
    for (let i = 0; i < args.length; i++) {
        if (args[i] === `--${name}`) return args[i + 1];
        if (args[i].startsWith(`--${name}=`)) return args[i].slice(name.length + 3);
    }
    return undefined;
}
const VALUE_FLAGS = /^--(minutes|reason|out|from|weight|to|workspace|role|format)$/;
const positional = (args) => args.filter((a, i) => !a.startsWith('--') && !(i > 0 && VALUE_FLAGS.test(args[i - 1])));
const yesNo = (v) => t(v ? 'cli.yes' : 'cli.no');

const dataDir = process.env.DASIIPROXY_DATA_DIR || path.join(__dirname, '..');

function out(s) {
    process.stdout.write(`${s}\n`);
}

async function setPassword(args) {
    const fromStdin = args.includes('--stdin');
    const input = fromStdin ? null : openTty();
    const first = fromStdin ? await readStdinLine() : await readLine(input, t('cli.passwordPrompt'), { hidden: true });
    if (!fromStdin) {
        const second = await readLine(input, t('cli.passwordConfirm'), { hidden: true });
        if (first !== second) {
            out(t('cli.passwordMismatch'));
            return 1;
        }
    }
    const problem = passwordProblem(first);
    if (problem) {
        out(t('cli.passwordWeak', { reason: t(problem) }));
        return 1;
    }
    const settings = createSettings({ dataDir, hashLegacyPassword: hashPasswordSync });
    settings.load();
    settings.setSecret('dashboardPasswordHash', await hashPassword(first));
    out(t('cli.passwordSaved'));
    return 0;
}

function genKey() {
    const settings = createSettings({ dataDir, hashLegacyPassword: hashPasswordSync });
    settings.load();
    const key = generateApiKey();
    settings.setSecret('dpSessionApiKey', key);
    out(t('cli.keyGenerated', { key }));
    return 0;
}

// Whole stdin as text, bounded like an import file.
function readStdinAll() {
    const { MAX_IMPORT_BYTES } = require('../src/security/ban-transfer');
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        process.stdin.on('data', (c) => {
            size += c.length;
            if (size > MAX_IMPORT_BYTES + 3) {
                process.stdin.destroy();
                const { TransferError } = require('../src/security/ban-transfer');
                reject(new TransferError('ban.import.tooLarge', 413));
            } else chunks.push(c);
        });
        process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        process.stdin.on('error', reject);
    });
}

// dasiiproxy bans export [--format json|csv] [--out FILE]
// dasiiproxy bans import FILE|- [--format json|csv] [--replace [--force]] [--dry-run]
// Export goes to stdout unless --out is given; errors never do. Import
// reads stdin for '-'. Exit 0 when every row was usable, 2 when some rows
// were invalid (the others are imported), 1 when nothing was done.
const ROW_ERRORS_SHOWN = 20;
async function bansCommand(args) {
    const { TransferError, describe } = require('../src/security/ban-transfer');
    const [sub, file] = positional(args);
    const format = flag(args, 'format');
    const workspace = flag(args, 'workspace');
    try {
        if (sub === 'export') {
            const r = cmds.bansExport(dataDir, { format: format || 'json', workspace });
            const target = flag(args, 'out');
            if (!target) {
                process.stdout.write(r.text);
                return 0;
            }
            require('fs').writeFileSync(target, r.text, { mode: 0o600 });
            out(t('cli.bans.exported', { count: r.count, file: target }));
            return 0;
        }
        if (sub === 'import' && file) {
            const dryRun = args.includes('--dry-run');
            const source = file === '-' ? { text: await readStdinAll() } : file;
            const r = await cmds.bansImport(dataDir, source, { format, mode: args.includes('--replace') ? 'replace' : 'merge', dryRun, force: args.includes('--force'), workspace });
            out(t(dryRun ? 'cli.bans.preview' : 'cli.bans.imported', r));
            for (const e of r.errors.slice(0, ROW_ERRORS_SHOWN)) out(t('cli.bans.rowError', { row: e.row, message: describe(e.code) }));
            if (r.invalid > ROW_ERRORS_SHOWN) out(t('cli.bans.moreErrors', { n: r.invalid - ROW_ERRORS_SHOWN }));
            if (!dryRun) out(t('cli.reloadHint'));
            return r.invalid > 0 ? 2 : 0;
        }
    } catch (e) {
        if (e instanceof TransferError) {
            process.stderr.write(`${describe(e.code)}\n`);
            return 1;
        }
        if (e && (e.code === 'ENOENT' || e.code === 'EISDIR' || e.code === 'EACCES')) {
            process.stderr.write(`${t('cli.bans.readFailed', { file: String(file) })}\n`);
            return 1;
        }
        throw e;
    }
    out(t('cli.bans.usage'));
    return 1;
}

async function main(argv) {
    localeFromConfig(dataDir);
    const [cmd, ...args] = argv;
    if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
        out(t('cli.usage'));
        return cmd ? 0 : 1;
    }
    if (cmd === 'set-password') return setPassword(args);
    if (cmd === 'gen-key') return genKey();
    if (cmd === 'status') {
        const s = await cmds.status(dataDir);
        out(t('cli.status', { ...s, running: yesNo(s.running), passwordSet: yesNo(s.passwordSet), twoFactor: yesNo(s.twoFactor) }));
        return 0;
    }
    if (cmd === 'add') {
        const [domain, port] = positional(args);
        const r = cmds.addRoute(dataDir, domain, port, { workspace: flag(args, 'workspace') });
        if (!r.ok) {
            out(t(r.error === 'port' ? 'errors.portInvalid' : r.error === 'taken' ? 'errors.domainTaken' : r.error === 'quota' ? 'errors.workspace_quota' : 'errors.domainInvalid', { domain: String(domain) }));
            return 1;
        }
        out(t('cli.routeAdded', { domain: r.host, port }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'remove') {
        const [domain] = positional(args);
        if (!cmds.removeRoute(dataDir, domain, { workspace: flag(args, 'workspace') })) {
            out(t('errors.domainNotFound'));
            return 1;
        }
        out(t('cli.routeRemoved', { domain }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'ban') {
        const [target] = positional(args);
        const minutes = Number(flag(args, 'minutes') || 0);
        if (!Number.isInteger(minutes) || minutes < 0) {
            out(t('errors.banDuration'));
            return 1;
        }
        const entry = await cmds.ban(dataDir, target, { minutes, reason: flag(args, 'reason') || 'manual', workspace: flag(args, 'workspace') });
        if (!entry) {
            out(t('errors.ipRequired'));
            return 1;
        }
        out(t(minutes ? 'cli.bannedFor' : 'cli.banned', { target: entry.target, minutes }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'unban') {
        const [target] = positional(args);
        if (!(await cmds.unban(dataDir, target, { workspace: flag(args, 'workspace') }))) {
            out(t('errors.banNotFound'));
            return 1;
        }
        out(t('cli.unbanned', { target }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'bans') return bansCommand(args);
    if (cmd === 'backup' || cmd === 'restore') {
        const passphrase = args.includes('--passphrase-stdin') ? await readStdinLine() : undefined;
        if (cmd === 'backup') {
            const r = cmds.createBackup(dataDir, { out: flag(args, 'out'), passphrase });
            out(t(r.encrypted ? 'cli.backupEncrypted' : 'cli.backupPlain', { file: r.file, count: r.files.length }));
            return 0;
        }
        const [file] = positional(args);
        try {
            const r = cmds.restoreBackup(dataDir, file, { passphrase });
            out(t('cli.restored', { count: r.restored.length, safety: r.safetyBackup }));
            out(t('cli.reloadHint'));
            return 0;
        } catch (e) {
            const key = { PASSPHRASE: 'cli.passphraseRequired', DECRYPT: 'cli.decryptFailed' }[e.code] || 'cli.backupInvalid';
            out(t(key));
            return 1;
        }
    }
    if (cmd === 'upstream') {
        const [sub, domain, target] = positional(args);
        if (!['add', 'remove', 'drain'].includes(sub) || !domain || !target) {
            out(t('cli.upstreamUsage'));
            return 1;
        }
        const r = cmds.upstreamChange(dataDir, domain, sub, target, {
            weight: flag(args, 'weight') ? Number(flag(args, 'weight')) : undefined,
            backup: args.includes('--backup'),
            https: args.includes('--https'),
            insecure: args.includes('--insecure'),
            undrain: args.includes('--undrain'),
        });
        if (!r.ok) {
            out(t(`cli.upstreamErrors.${r.error}`));
            return 1;
        }
        out(t(`cli.upstreamDone.${sub === 'drain' && args.includes('--undrain') ? 'undrain' : sub}`, { domain, target }));
        out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'migrate-storage') {
        const to = flag(args, 'to');
        try {
            const r = cmds.migrateStorageCmd(dataDir, to);
            out(t('cli.storageMigrated', { to: r.to, docs: r.copied.join(', ') || '-' }));
            return 0;
        } catch (e) {
            out(t(e.code === 'storage.sqliteUnavailable' ? 'cli.storageNoSqlite' : 'cli.storageUsage'));
            return 1;
        }
    }
    if (cmd === 'config') {
        const [sub, file] = positional(args);
        if (sub === 'export') {
            const text = `${JSON.stringify(cmds.configExport(dataDir), null, 2)}\n`;
            const target = flag(args, 'out');
            if (target) {
                require('fs').writeFileSync(target, text, { mode: 0o600 });
                out(t('cli.configExported', { file: target }));
            } else process.stdout.write(text);
            return 0;
        }
        if (!['validate', 'diff', 'apply'].includes(sub) || !file) {
            out(t('cli.configUsage'));
            return 1;
        }
        const dryRun = args.includes('--dry-run');
        const r = sub === 'validate' ? cmds.configCheck(dataDir, file) : sub === 'diff' ? cmds.configDiff(dataDir, file) : cmds.configApply(dataDir, file, { dryRun });
        if (r.error) {
            out(t(`cli.configError.${r.error.split('.')[1]}`, { file }));
            return 1;
        }
        if (!r.check.ok) {
            for (const e of r.check.errors) out(t('cli.configInvalid', { path: e.path, code: e.code }));
            return 1;
        }
        if (sub === 'validate') {
            out(t('cli.configValid'));
            return 0;
        }
        if (!r.changes.length) out(t('cli.configNoChanges'));
        for (const c of r.changes) out(t('cli.configChange', { section: c.section, key: c.key, change: t(`cli.configChanges.${c.change}`) }));
        if (sub === 'apply' && !dryRun) {
            out(t('cli.configApplied', { backup: r.backupDir }));
            out(t('cli.reloadHint'));
        }
        return 0;
    }
    if (cmd === 'attack') {
        const [sub] = positional(args);
        if (sub === 'status' || sub === undefined) {
            const st = cmds.attackStatus(dataDir);
            const state = st && ['normal', 'elevated', 'attack', 'recovering'].includes(st.state) ? st.state : 'unknown';
            out(t('cli.attackStatus', { state: t(`cli.attackStates.${state}`), override: st && st.override ? t('cli.attackOverride', { mode: st.override }) : '', since: st && st.since ? new Date(st.since).toISOString() : '-' }));
            return 0;
        }
        if (!cmds.attackRequest(dataDir, sub)) {
            out(t('cli.attackUsage'));
            return 1;
        }
        out(t('cli.attackRequested', { mode: sub }));
        return 0;
    }
    if (cmd === 'workspace') {
        const [sub, name] = positional(args);
        if (sub === 'list' || sub === undefined) {
            for (const w of cmds.workspaceList(dataDir)) out(t('cli.workspaceLine', { ...w, status: t(w.status === 'suspended' ? 'cli.workspaceSuspended' : 'cli.workspaceActive') }));
            return 0;
        }
        if (sub === 'create' && name) {
            const w = cmds.workspaceCreate(dataDir, name);
            out(t('cli.workspaceCreated', { name: w.name, id: w.id, slug: w.slug }));
            out(t('cli.reloadHint'));
            return 0;
        }
        if (sub === 'delete' && name) {
            const w = cmds.workspaceDelete(dataDir, name);
            out(t('cli.workspaceDeleted', { name: w.name }));
            out(t('cli.reloadHint'));
            return 0;
        }
        out(t('cli.workspaceUsage'));
        return 1;
    }
    if (cmd === 'user') {
        const [sub, username] = positional(args);
        if (sub === 'create' && username) {
            const r = cmds.userCreate(dataDir, username, { workspace: flag(args, 'workspace'), role: flag(args, 'role') || 'viewer' });
            // Shown once; only its scrypt hash is stored.
            out(t('cli.userCreated', { username: r.username, password: r.password }));
            return 0;
        }
        if ((sub === 'disable' || sub === 'enable') && username) {
            const r = cmds.userDisable(dataDir, username, { enable: sub === 'enable' });
            out(t(r.status === 'disabled' ? 'cli.userDisabled' : 'cli.userEnabled', { username: r.username }));
            return 0;
        }
        if (sub === 'reset-password' && username) {
            const r = cmds.userResetPassword(dataDir, username);
            out(t('cli.userReset', { username: r.username, password: r.password }));
            return 0;
        }
        out(t('cli.userUsage'));
        return 1;
    }
    if (cmd === 'multiuser') {
        const [sub] = positional(args);
        if (sub !== undefined && !['enable', 'disable', 'status'].includes(sub)) {
            out(t('cli.multiUserUsage'));
            return 1;
        }
        const r = cmds.multiUser(dataDir, sub || 'status');
        if (sub === 'enable') out(t('cli.multiUserEnabled'));
        if (sub === 'disable') out(t('cli.multiUserDisabled'));
        out(t('cli.multiUserStatus', { state: t(r.enabled ? 'cli.stateOn' : 'cli.stateOff'), workspaces: r.workspaces, users: r.users }));
        if (sub === 'enable' || sub === 'disable') out(t('cli.reloadHint'));
        return 0;
    }
    if (cmd === 'migrate') {
        const dryRun = args.includes('--dry-run');
        const report = cmds.migrate(dataDir, { from: flag(args, 'from') || dataDir, dryRun });
        for (const st of report.steps) {
            const { file, action, ...detail } = st;
            out(t('cli.migrateStep', { file, action: t(`cli.migrateAction.${action}`), detail: JSON.stringify(detail) }));
        }
        for (const w of report.warnings) out(t(`cli.migrateWarn.${w.code.replace(/\.(\w)/g, (m, c) => c.toUpperCase())}`, { domain: w.domain || '', keys: (w.keys || []).join(', ') }));
        out(t(dryRun ? 'cli.migrateDry' : 'cli.migrateDone', { backup: report.backup || '', report: report.reportFile || '' }));
        return 0;
    }
    out(t('cli.unknownCommand', { cmd }));
    out(t('cli.usage'));
    return 1;
}

if (require.main === module) {
    main(process.argv.slice(2)).then(
        (code) => process.exit(code),
        (err) => {
            // Known problems (unknown workspace, reserved user name, ...) in Turkish.
            const key = typeof err.code === 'string' ? `errors.${err.code.replace(/\./g, '_')}` : null;
            const text = key ? t(key, { field: err.field || '' }) : null;
            process.stderr.write(`${text && text !== key ? text : err.message}\n`);
            process.exit(1);
        }
    );
}

module.exports = { main };
