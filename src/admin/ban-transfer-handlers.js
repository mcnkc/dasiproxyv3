'use strict';

// Admin API: bulk ban export and import (src/security/ban-transfer.js).
//
//   GET  /api/bans/export?format=json|csv       download of the ban list
//   POST /api/bans/import/preview  { content, format?, mode? }   dry run
//   POST /api/bans/import          { content, format?, mode?, force? }   applies it
//
// A replace the plan marks unsafe (it drops bans while the file has invalid
// rows or adds nothing) is refused with 409 ban.import.replaceUnsafe unless
// force is true; the preview reports it as unsafe: true.
//
// Built per workspace bundle like handlers.js: b.lists reaches exactly one
// workspace's bans. In a workspace other than the default one that is its
// own store; the platform's global bans are neither exported nor touched.
// The import never calls Cloudflare: the ban sync reads the store on its
// own schedule (bounded per run, see src/integrations/cfbans.js).

const { t } = require('../i18n');
const { HttpError, readBody } = require('./http');
const transfer = require('../security/ban-transfer');

// The file travels as a JSON string: room for escaping (quotes, backslashes,
// CRLF) on top of the file limit; readImport checks the file itself.
const IMPORT_BODY_BYTES = transfer.MAX_IMPORT_BYTES * 2 + 64 * 1024;
const MEMBER_ROLES = new Set(['viewer', 'editor', 'owner']);

const message = transfer.describe;

function createBanTransferHandlers(b) {
    async function runImport({ req, role }, dryRun) {
        // Second line of defence; the route table already refuses these (DEFAULT_MEMBER_DENIED).
        if (b.isDefault && MEMBER_ROLES.has(role)) throw new HttpError(403, 'forbidden', t('errors.forbidden'));
        const body = await readBody(req, { maxBytes: IMPORT_BODY_BYTES });
        const mode = body.mode === undefined ? 'merge' : body.mode;
        let plan;
        let format;
        try {
            const read = transfer.readImport(body.content, body.format);
            format = read.format;
            plan = transfer.planImport(read.rows, b.lists.ownBans(), { mode });
        } catch (e) {
            if (e instanceof transfer.TransferError) throw new HttpError(e.status, e.code, message(e.code));
            throw e;
        }
        const out = {
            success: true,
            dryRun,
            mode,
            format,
            ...plan.counts,
            errors: plan.errors.map((x) => ({ ...x, message: message(x.code) })),
            errorsTruncated: plan.errorsTruncated,
            unsafe: plan.unsafe,
        };
        if (dryRun) return out;
        if (plan.unsafe && body.force !== true) throw new HttpError(409, 'ban.import.replaceUnsafe', message('ban.import.replaceUnsafe'));
        const done = b.lists.importBans(plan.entries, { replace: mode === 'replace' });
        return { ...out, added: done.added, removed: done.removed.length };
    }

    return {
        'GET /api/bans/export': ({ url, res }) => {
            const format = url.searchParams.get('format') || 'json';
            if (format !== 'json' && format !== 'csv') throw new HttpError(400, 'ban.export.format', t('errors.banImport.format'));
            const list = b.lists.ownBans();
            const text = format === 'csv' ? transfer.exportCsv(list) : transfer.exportJson(list);
            const name = `dasiiproxy-bans-${new Date().toISOString().slice(0, 10)}.${format}`;
            res.writeHead(200, {
                'Content-Type': format === 'csv' ? 'text/csv; charset=utf-8' : 'application/json; charset=utf-8',
                'Content-Disposition': `attachment; filename="${name}"`,
                'Cache-Control': 'no-store',
            });
            res.end(text);
            return null;
        },
        'POST /api/bans/import/preview': (ctx) => runImport(ctx, true),
        'POST /api/bans/import': (ctx) => runImport(ctx, false),
    };
}

module.exports = { createBanTransferHandlers, IMPORT_BODY_BYTES };
