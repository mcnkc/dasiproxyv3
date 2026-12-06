'use strict';

// The update agents (installers/linux/update-agent.sh, installers/windows/
// update-agent.ps1) and how the installers set them up. They run with root
// or administrator rights, so the checks are about what they trust: only a
// tag matching the same pattern as src/update/releases.js, files in the data
// dir handled as the service user (Linux), the installer copied out of the
// code dir before it runs. The Linux agent also runs end to end in
// scripts/test-install.sh (CI: installer-e2e).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { parseTag, TAG_RE } = require('../src/update/releases');

const ROOT = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8').replace(/^﻿/, '');
const sh = read('installers/linux/update-agent.sh');
const installSh = read('installers/linux/install.sh');
const pathUnit = read('installers/linux/dasiiproxy-update.path');
const svcUnit = read('installers/linux/dasiiproxy-update.service');
const ps = read('installers/windows/update-agent.ps1');
const installPs = read('installers/windows/install.ps1');

const TAGS = ['v3.5.0', 'v10.20.30', 'v3.5.0-beta.1', 'v3.5.0-rc1', 'v3.5', '3.5.0', 'v3.5.0;id', 'v3.5.0 ', 'v3.5.0-', 'v3.5.0-a b', 'v3.5.0-$(id)', 'v3.5.0\nv1', '-v3.5.0', 'v12345.0.0', 'main', ''];
const shPattern = /^TAG_RE='([^']+)'$/m.exec(sh)[1];
const psPattern = /^\$TagPattern = '([^']+)'$/m.exec(ps)[1];

test('agents accept exactly the tags the dashboard accepts', () => {
    // The shell and PowerShell patterns are the JS one, spelled out.
    assert.equal(shPattern, psPattern);
    for (const tag of TAGS) assert.equal(new RegExp(shPattern).test(tag), Boolean(parseTag(tag)), JSON.stringify(tag));
    assert.ok(TAG_RE.test('v3.5.0'));
});

const bash = spawnSync('bash', ['-c', 'echo ok'], { encoding: 'utf8' });
test('bash applies the agent pattern the same way', { skip: !(bash.status === 0 && bash.stdout.trim() === 'ok') && 'needs bash' }, () => {
    for (const tag of TAGS.filter((t) => !t.includes('\n'))) {
        const r = spawnSync('bash', ['-c', `TAG_RE='${shPattern}'; [[ "$1" =~ $TAG_RE ]]`, 'x', tag]);
        assert.equal(r.status === 0, Boolean(parseTag(tag)), JSON.stringify(tag));
    }
});

test('powershell applies the agent pattern the same way', { skip: process.platform !== 'win32' && 'needs Windows' }, () => {
    const list = TAGS.filter((t) => !t.includes('\n'));
    const script = `$p = '${psPattern}'; foreach ($t in @(${list.map((t) => `'${t.replace(/'/g, "''")}'`).join(',')})) { if ($t -cmatch $p) { '1' } else { '0' } }`;
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const got = r.stdout.split(/\r?\n/).filter(Boolean);
    assert.deepEqual(got, list.map((t) => (parseTag(t) ? '1' : '0')));
});

test('linux agent: data dir files only as the service user, one run at a time, installer copied out', () => {
    // Every touch of the request and status files goes through run_as_svc.
    for (const line of sh.split('\n').filter((l) => /request\.json|status\.json/.test(l) && !l.trim().startsWith('#'))) {
        assert.match(line, /run_as_svc|REQ=|\$UPD_DIR\/status\.json"$/, line);
    }
    assert.match(sh, /run_as_svc rm -f -- "\$UPD_DIR\/request\.json"/);
    assert.match(sh, /flock -n 9/);
    assert.match(sh, /! test -L "\$1"/);
    assert.match(sh, /install -m 0700 -o root -g root "\$SRC" "\$INSTALLER"/);
    assert.match(sh, /DASIIPROXY_REF="\$TAG" DASIIPROXY_YES=1 bash "\$INSTALLER"/);
    // The lock fd is closed for the installer, so a service it starts does
    // not keep holding the lock (later runs would exit at flock).
    assert.match(sh, /bash "\$INSTALLER" .*9>&-$/m);
    // The tag is checked before anything uses it.
    assert.ok(sh.indexOf('=~ $TAG_RE') < sh.indexOf('DASIIPROXY_REF="$TAG"'));
    assert.doesNotMatch(sh, /\beval\b/);
    // The oldest installable release is enforced by root too, and the
    // request is only removed once status.json says what happened to it.
    assert.match(sh, /MIN_MAJOR=3 MIN_MINOR=5/);
    assert.match(read('src/update/manager.js'), /const MIN_TARGET = '3\.5\.0'/);
    assert.ok(sh.indexOf('write_status running') < sh.lastIndexOf('take_request'));
    assert.match(sh, /trap '.*write_status failed.*' TERM INT/);
});

test('linux units: path unit on the request file, the agent from outside the code dir', () => {
    assert.match(pathUnit, /^PathExists=\/var\/lib\/dasiiproxy\/update\/request\.json$/m);
    assert.match(pathUnit, /^Unit=dasiiproxy-update\.service$/m);
    assert.match(svcUnit, /^ExecStart=\/usr\/local\/libexec\/dasiiproxy\/update-agent$/m);
    assert.match(svcUnit, /^Type=oneshot$/m);
    assert.doesNotMatch(svcUnit, /\/opt\/dasiiproxy\/.*ExecStart|ExecStart=.*\/var\/lib/);
    assert.match(installSh, /^AGENT=\/usr\/local\/libexec\/dasiiproxy\/update-agent$/m);
    assert.match(installSh, /install -m 0755 -o root -g root "\$CODE_DIR\/installers\/linux\/update-agent\.sh" "\$AGENT"/);
    assert.match(installSh, /systemctl enable --quiet --now dasiiproxy-update\.path/);
    assert.match(installSh, /\\"kind\\":\\"linux-systemd\\"/);
    // agent.json is written by the service user, not by root.
    assert.match(installSh, /\| run_as_svc sh -c 'umask 077 && mkdir -p "\$1" && cat > "\$1\/agent\.json\.tmp"/);
    // Older tags kept the service unit in deploy/.
    assert.match(installSh, /UNIT_SRC="\$CODE_DIR\/deploy\/dasiiproxy\.service"/);
});

test('windows agent: request read once and removed, installer copied, tag checked first', () => {
    assert.match(ps, /\[ValidateSet\('ps1', 'exe'\)\]/);
    assert.match(ps, /ReparsePoint/);
    assert.match(ps, /function Remove-Request \{ Remove-Item -LiteralPath \$RequestFile -Force/);
    // Removed only once status.json says what happens to the request, and
    // on every way out (bad tag, too old, error).
    const body = ps.slice(ps.indexOf('\ntry {'));
    assert.ok(body.indexOf("Write-Status 'running'") < body.indexOf('Remove-Request', body.indexOf("Write-Status 'running'")));
    assert.equal((body.match(/Remove-Request/g) || []).length, 4);
    // The oldest installable release is enforced here too; exit 3 of
    // install.ps1 (rolled back) is reported as such.
    assert.match(ps, /\$MinMajor   = 3\r?\n\$MinMinor   = 5/);
    assert.match(ps, /\$code -eq 3\) \{[^}]*'rolledBack'/);
    assert.match(installPs, /exit 3/);
    assert.ok(ps.indexOf('-cnotmatch $TagPattern') < ps.indexOf('$env:DASIIPROXY_REF = $tag'));
    assert.match(ps, /Copy-Item -LiteralPath \$src -Destination \$copy/);
    assert.match(ps, /https:\/\/codeload\.github\.com\/\$Repo\/zip\/refs\/tags\/\$tag/);
    assert.match(ps, /'\/yes'/);
    assert.doesNotMatch(ps, /Invoke-Expression|iex /);
    // Saved with a BOM: Windows PowerShell 5.1 reads the Turkish messages right.
    assert.equal(fs.readFileSync(path.join(ROOT, 'installers/windows/update-agent.ps1'))[0], 0xef);
});

test('install.ps1 registers the agent as the installing user, only when changed', () => {
    assert.match(installPs, /installers\\windows\\update-agent\.ps1/);
    assert.match(installPs, /-Kind ps1/);
    assert.match(installPs, /New-ScheduledTaskPrincipal -UserId \$identity\.Name -LogonType S4U -RunLevel Highest/);
    assert.match(installPs, /-MultipleInstances IgnoreNew/);
    assert.match(installPs, /if \(-not \$same\)/);
    assert.match(installPs, /"kind":"windows-ps1"/);
});

test('root stubs point old commands at the new installers', () => {
    assert.match(read('install.sh'), /exec bash "\$HERE\/installers\/linux\/install\.sh" "\$@"/);
    assert.match(read('install.ps1'), /installers\\windows\\install\.ps1/);
    assert.match(read('installers/docker/Dockerfile'), /DASIIPROXY_INSTALL_KIND=docker/);
});

test('upgrade paths from 3.4.x keep working', () => {
    // A 3.4.x install.sh checks out the new tag, then installs
    // deploy/dasiiproxy.service: it must exist and match the current unit.
    const body = (s) => s.split('\n').filter((l) => !l.startsWith('#')).join('\n');
    assert.equal(body(read('deploy/dasiiproxy.service')), body(read('installers/linux/dasiiproxy.service')));
    // Compose names the data volume after the compose file's folder: the
    // file stays at the root, or existing installs start on an empty volume.
    const compose = read('docker-compose.yml');
    assert.match(compose, /context: \.\n/);
    assert.match(compose, /dockerfile: installers\/docker\/Dockerfile/);
    assert.match(compose, /- dasiiproxy-data:\/data/);
    assert.equal(fs.existsSync(path.join(ROOT, 'installers/docker/docker-compose.yml')), false, 'one compose file, at the root');
});

test('windows agent: work dir only in an admin-only tree, checked before use', () => {
    // Users may create folders in ProgramData; the agent runs what it builds
    // there as SYSTEM, so the backup root must be admin-only and the work
    // dirs are created with a protected ACL.
    const checkRoot = ps.indexOf('Test-AdminOnlyDir $backupRoot');
    assert.ok(checkRoot > 0);
    assert.ok(checkRoot < ps.indexOf('New-AdminOnlyDir $work'));
    assert.ok(ps.indexOf('New-AdminOnlyDir $work') < ps.indexOf('Copy-Item -LiteralPath $src'));
    assert.match(ps, /SetAccessRuleProtection\(\$true, \$false\)/);
    assert.match(ps, /GetOwner\(\[Security\.Principal\.SecurityIdentifier\]\)/);
    assert.doesNotMatch(ps, /New-Item -ItemType Directory -Force -Path \$WorkRoot/);
});

test('windows agent: admin-only helpers accept a protected dir and refuse a user-writable one', { skip: process.platform !== 'win32' && 'needs Windows' }, () => {
    const start = ps.indexOf('$TrustedSids =');
    const helpers = ps.slice(start, ps.indexOf('\ntry {', start));
    const dir = path.join(require('os').tmpdir(), `aotest-${process.pid}-${Date.now()}`);
    const script = `${helpers}\nNew-AdminOnlyDir '${dir}'\n"a=$(Test-AdminOnlyDir '${dir}')"\nicacls '${dir}' /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null\n"b=$(Test-AdminOnlyDir '${dir}')"\nRemove-Item -LiteralPath '${dir}' -Recurse -Force`;
    // The scheduled task starts Windows PowerShell with a clean environment;
    // a PSModulePath inherited from PowerShell 7 would break its modules.
    const env = { ...process.env };
    for (const k of Object.keys(env)) if (k.toLowerCase() === 'psmodulepath') delete env[k];
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '-'], { input: script, encoding: 'utf8', env });
    assert.match(r.stdout, /a=True/, r.stderr);
    assert.match(r.stdout, /b=False/, r.stderr);
});

test('windows agent: one run at a time through a lock file in the admin-only work root', () => {
    // A named Global\ mutex can be created and held by any local user,
    // which blocked every update; the lock file sits where only
    // administrators can write.
    assert.doesNotMatch(ps, /Threading\.Mutex|WaitOne|'Global\\/);
    assert.match(ps, /\[IO\.File\]::Open\(\$Path, \[IO\.FileMode\]::OpenOrCreate, \[IO\.FileAccess\]::ReadWrite, \[IO\.FileShare\]::None\)/);
    assert.doesNotMatch(ps, /Inheritable/, 'the installer and the service must not inherit the lock handle');
    assert.match(ps, /\$lock = Enter-AgentLock \(Join-Path \$WorkRoot 'agent\.lock'\)\r?\n\s*if \(-not \$lock\) \{ exit 0 \}/);
    // The work root is checked before the lock is taken in it, and nothing
    // is written (status, request) before the lock is held.
    const lockAt = ps.indexOf('$lock = Enter-AgentLock');
    assert.ok(ps.indexOf('Test-AdminOnlyDir $WorkRoot') < lockAt);
    const firstWrite = Math.min(...['Write-Status \'', 'Remove-Request\r', 'Remove-Request\n'].map((s) => ps.indexOf(s, ps.indexOf('\ntry {'))).filter((i) => i >= 0));
    assert.ok(lockAt < firstWrite);
    // Released on every way out; the file itself stays.
    assert.match(ps, /\} finally \{[^}]*if \(\$lock\) \{ \$lock\.Dispose\(\) \}/);
    assert.doesNotMatch(ps, /Remove-Item[^\n]*agent\.lock/);
});

test('windows agent: the lock is exclusive, released on dispose, not blocked by a stale file', { skip: process.platform !== 'win32' && 'needs Windows' }, () => {
    const start = ps.indexOf('function Enter-AgentLock');
    const fn = ps.slice(start, ps.indexOf('\n}', start) + 2);
    const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'agentlock-'));
    const file = path.join(dir, 'agent.lock');
    const env = { ...process.env };
    for (const k of Object.keys(env)) if (k.toLowerCase() === 'psmodulepath') delete env[k];
    let n = 0;
    const run = (body) => {
        const script = path.join(dir, `run${n++}.ps1`);
        fs.writeFileSync(script, `${fn}\n${body}\n`);
        return spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script], { encoding: 'utf8', env });
    };
    try {
        // Two holders cannot both have it; after a release the next one can.
        let r = run(`$a = Enter-AgentLock '${file}'\n"a=$($null -ne $a)"\n$b = Enter-AgentLock '${file}'\n"b=$($null -ne $b)"\n$a.Dispose()\n$c = Enter-AgentLock '${file}'\n"c=$($null -ne $c)"\n$c.Dispose()`);
        assert.equal(r.status, 0, r.stderr);
        assert.match(r.stdout, /a=True\r?\nb=False\r?\nc=True/, r.stderr);
        // A run that ends without releasing (crash) leaves the file behind;
        // the next run still gets the lock.
        r = run(`$a = Enter-AgentLock '${file}'\n"a=$($null -ne $a)"\nexit 0`);
        assert.match(r.stdout, /a=True/, r.stderr);
        assert.ok(fs.existsSync(file));
        r = run(`$a = Enter-AgentLock '${file}'\n"a=$($null -ne $a)"`);
        assert.match(r.stdout, /a=True/, r.stderr);
        // Held by another process: the second one backs off.
        const child = path.join(dir, 'child.ps1');
        fs.writeFileSync(child, `${fn}\nif (Enter-AgentLock $args[0]) { exit 1 } else { exit 7 }\n`);
        r = run(`$a = Enter-AgentLock '${file}'\n& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '${child}' '${file}'\n"child=$LASTEXITCODE"\n$a.Dispose()`);
        assert.match(r.stdout, /child=7/, r.stderr);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('exe build never packs its own output dir', () => {
    const build = read('installers/windows/exe/build.ps1');
    assert.ok(build.includes(String.raw`if ($_.FullName.StartsWith($Out + '\', [StringComparison]::OrdinalIgnoreCase)) { return }`));
});

test('windows agent: the lock comes before the request, the catch path writes nothing without it', () => {
    const ps = read('installers/windows/update-agent.ps1');
    const lockAt = ps.indexOf('$lock = Enter-AgentLock');
    // The request is only read (and re-checked) once the lock is held.
    assert.ok(lockAt > 0 && lockAt < ps.indexOf('$item = Get-Item -LiteralPath $RequestFile'));
    assert.ok(ps.indexOf("if (-not (Test-Path -LiteralPath $RequestFile)) { exit 0 }", lockAt) > lockAt);
    // A run without the lock leaves status and request alone, except to report a refused dir.
    assert.match(ps, /\} catch \{\r?\n(?:\s*#[^\n]*\r?\n)*\s*if \(-not \$lock -and -not \$script:DirRefused\) \{ exit 0 \}/);
    // The work root holding the lock grants nobody else even read access.
    assert.match(ps, /Test-AdminOnlyDir \$WorkRoot -Strict/);
    assert.match(ps, /if \(\$Strict -or \(\$ace\.FileSystemRights -band \$WriteRights\)\) \{ return \$false \}/);
});
