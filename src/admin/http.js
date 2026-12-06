'use strict';

// Small HTTP helpers shared by the admin server and its handlers.

const { t } = require('../i18n');

const MAX_BODY = 64 * 1024;

class HttpError extends Error {
    constructor(status, code, message) {
        super(message || code);
        this.status = status;
        this.code = code;
    }
}

// maxBytes: a larger limit for the few routes that take a file (ban import).
function readBody(req, { maxBytes = MAX_BODY } = {}) {
    return new Promise((resolve, reject) => {
        const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
        let size = 0;
        let tooLarge = false;
        const chunks = [];
        req.on('data', (c) => {
            if (tooLarge) return; // keep draining, stop buffering
            size += c.length;
            if (size > maxBytes) {
                tooLarge = true;
                chunks.length = 0;
                reject(new HttpError(413, 'body.tooLarge', t('errors.bodyTooLarge')));
                return;
            }
            chunks.push(c);
        });
        req.on('end', () => {
            if (tooLarge) return;
            if (size === 0) return resolve({});
            if (type !== 'application/json') {
                return reject(new HttpError(415, 'body.contentType', t('errors.unsupportedContentType')));
            }
            try {
                const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('not an object');
                req.parsedBody = data; // for the audit log (allow-listed fields only)
                resolve(data);
            } catch {
                reject(new HttpError(400, 'body.invalidJson', t('errors.invalidJson')));
            }
        });
        req.on('error', reject);
    });
}

module.exports = { HttpError, readBody, MAX_BODY };
