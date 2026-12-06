#!/usr/bin/env node
'use strict';

// Zero-dependency lint: syntax check plus the project rules that matter for
// security and the language policy. Run with `npm run lint`.
//   - every .js file parses (node --check)
//   - no HTML string sinks (innerHTML, insertAdjacentHTML, eval, ...)
//   - no Turkish text in code: user-visible strings live in locales/*.json
//     (the visitor-facing error pages are English on purpose and hard-coded
//     in scripts/build-error-pages.js, so they need no exception here)
//   - CLI output and API errors go through t(), not string literals
//   - no CSS text-transform (breaks Turkish dotted/dotless i)
//   - no path into the workspaces directory outside the repository layer
//   - JSON files parse; no trailing whitespace or CRLF in sources

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const SKIP_DIRS = new Set(['node_modules', '.git', '.omc', '.claude', 'logs', 'data', 'coverage']);
const ALLOW = 'lint-allow'; // put on a line to skip content rules for it

function walk(dir) {
    const out = [];
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (e.isDirectory()) {
            if (!SKIP_DIRS.has(e.name)) out.push(...walk(path.join(dir, e.name)));
        } else out.push(path.join(dir, e.name));
    }
    return out;
}

const rel = (f) => path.relative(ROOT, f).split(path.sep).join('/');
const files = walk(ROOT).map(rel);
const problems = [];
const report = (file, line, msg) => problems.push(`${file}:${line}: ${msg}`);

const isTest = (f) => f.startsWith('test/');
const isTool = (f) => f.startsWith('bench/') || f.startsWith('scripts/');

const RULES = [
    {
        name: 'no HTML string sinks',
        applies: (f) => f.endsWith('.js') && !isTest(f) && f !== 'scripts/lint.js',
        re: /\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write\(|\beval\(|new Function\(/,
    },
    {
        name: 'Turkish text in code (use locales/*.json)',
        applies: (f) => f.endsWith('.js') && !isTest(f),
        re: /[çğıİöşüÇĞÖŞÜ]/, // lint-allow
    },
    {
        name: 'literal CLI output (use t())',
        applies: (f) => f.endsWith('.js') && !isTest(f) && !isTool(f) && !f.startsWith('public/'),
        re: /console\.(log|error|warn|info)\(\s*['"`]/,
    },
    {
        name: 'literal API error message (use t())',
        applies: (f) => f.startsWith('src/') && f.endsWith('.js'),
        re: /new HttpError\(\s*\d+\s*,\s*'[^']*'\s*,\s*['"`]/,
    },
    {
        // Workspace files are reached through src/workspaces/repository.js
        // only (it demands a workspace context); nobody else builds a path
        // into the workspaces directory.
        name: 'workspace directory path outside the repository layer',
        applies: (f) => (f.startsWith('src/') || f.startsWith('bin/') || f === 'server.js' || f === 'setup.js') && f.endsWith('.js') && f !== 'src/workspaces/repository.js',
        re: /['"`]workspaces['"`]\s*[,)\]]|WORKSPACES_DIR|['"`]workspaces[\\/]/,
    },
    {
        name: 'CSS text-transform breaks Turkish text',
        applies: (f) => f.endsWith('.css') || f.endsWith('.html'),
        re: /text-transform\s*:\s*(upper|lower)case/i,
    },
];

for (const file of files) {
    const abs = path.join(ROOT, file);
    const isSource = /\.(js|mjs|css|html|json|md|sh|yml|yaml)$/.test(file);
    if (!isSource) continue;
    const text = fs.readFileSync(abs, 'utf8');

    if (file.endsWith('.json')) {
        try {
            JSON.parse(text);
        } catch (e) {
            report(file, 1, `invalid JSON: ${e.message}`);
        }
    }
    if (file.endsWith('.js') || file.endsWith('.mjs')) {
        const r = spawnSync(process.execPath, ['--check', abs], { encoding: 'utf8' });
        if (r.status !== 0) report(file, 1, `syntax error: ${(r.stderr || '').trim().split('\n').slice(-1)[0]}`);
    }
    if (/\.(js|mjs|css|html)$/.test(file) && text.includes('\r\n')) report(file, 1, 'CRLF line endings');

    const lines = text.split('\n');
    lines.forEach((line, i) => {
        if (/\.(js|mjs|css|html)$/.test(file) && /[ \t]+$/.test(line)) report(file, i + 1, 'trailing whitespace');
        if (line.includes(ALLOW)) return;
        for (const rule of RULES) {
            if (rule.applies(file) && rule.re.test(line)) report(file, i + 1, rule.name);
        }
    });
}

if (problems.length) {
    process.stderr.write(problems.join('\n') + `\n\n${problems.length} problem(s)\n`);
    process.exit(1);
}
process.stdout.write(`lint ok (${files.length} files checked)\n`);
