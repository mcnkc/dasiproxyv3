# STATUS

3.6.0 on `main`: PRs #16-#26 (aclxkatirant) with review fixes: ban import
and export, certificate expiry alerts, catch-all wildcard DNS, WAF SSRF /
Log4Shell / CRLF rules, webhook retries, English locale, traffic by
country, one server pager for bans, logs and audit. CI: Firefox ui-smoke
dropped (the runner's Firefox broke subgrid alignment and SSE logging).
3.5.0 on `main` via PR #15 (efecrtgl) plus review fixes: Güncellemeler page
and update agents (docs/updates.md), installers grouped under `installers/`. 3.4.2 on `main` (Kullanıcılar page, Domainler blocks, workspace pill). 3.4.1: profile pictures. 3.4.0: green dashboard palette again, paged audit log, and the
security items left open after 3.3.0. 3.3.0: PR #14 (efecrtgl) with review
fixes and the Cloudflare security fixes made after v3.2.2.
Reports: docs/v3.3-report.md (PR author), docs/v3.2.1-report.md.

## Done

- PRs #16-#26 merged on `integrate/prs-16-26` with review fixes, one
  commit per PR fix (bans import guards, WAF anchors, webhook retry
  rules, Windows agent lock order, cert alerts per workspace and quiet
  hours, catch-all DNS owner-only and per-name serial, countries card
  without flags), one shared pager for bans / logs / audit, en.json for
  every key, CLI and setup in the configured language.

- 3.5.0 review fixes: Windows agent work dir admin-only (was a SYSTEM
  LPE via ProgramData), v3.5.0 floor enforced by both agents, request
  removed only after status.json, Linux TERM trap and lock fd closed for
  the installer, install.ps1 exit 3 = rolledBack, auto loop does not
  repeat a tag, fd-based status reads, poll stops on 401, root
  docker-compose.yml and deploy/dasiiproxy.service kept for upgrades,
  CodeQL gate --pr (diff-informed PR analysis).
- 3.5.0 (PR #15): src/update/ (releases from the GitHub
  API, request/status files shared with the agent, auto loop every 6 h on
  the leader), /api/v1/updates* (platform), Güncellemeler page + nav dot,
  installers/linux/update-agent.sh + dasiiproxy-update.path/.service,
  installers/windows/update-agent.ps1 (ps1: S4U task as the installer's
  user; exe: SYSTEM task, builds the tag's exe and restores the old code
  on failure), installers/ per platform with root stubs; e2e runs the
  Linux agent (scripts/test-install.sh).
- 3.2.2 (tagged): Windows installer fixes from PR #13.
- 3.3.0 (tagged): CI and CodeQL green on main (3532079).
- 3.4.2: one Kullanıcılar page (members + accounts, #/members alias),
  Domainler as flat blocks per domain, floating draggable workspace pill
  (admin-mode warning on the pill, place in localStorage 'wsPillPos').
- 3.4.1: profile picture links in multi-user mode (POST /api/v1/me/avatar,
  https only, own button only, CSP img-src https:, initials fallback).
- 3.4.0: green palette (Nightgauge colours on the 3.3 layout), audit log
  paging (5/10/15/25/50, localStorage), workspace owner exports without
  secrets, shared DNS status lookups (30 s), DNS cleanup by stored host,
  docs on other Cloudflare accounts reaching the origin, CODEOWNERS.
- Cloudflare review: client IP headers to upstreams (forward.js), Cloudflare
  target settings admin-only for API tokens (tokens.js).
- PR #14: catch-all domains, ?scope=workspace metrics, Ice Terminal UI,
  Windows installer exe, CodeQL gate, ui-smoke in Firefox.
- Review fixes on top of PR #14:
  - microcache keyed by the visitor's host (catch-all subdomains shared
    cached pages); purge of a domain clears its subdomains;
  - install.ps1: 3.2.2 emptied the ACL of existing data files on update
    (icacls /inheritance:r with /T); now the dir is granted and its content
    reset to inherit (repairs them); an existing data or backup dir must
    already be admin-only with no junction inside, else the install stops
    (Protect-Dir);
  - installer exe: full tool paths, admin-only node.exe and no winget,
    SecureDir/RequireSafeExisting for data and backups (checked before
    anything is stopped), AdminOnly-checked migration by copy, refuses an
    install.ps1 checkout, exit 2 on cancel, /yes, git-tracked payload;
  - CI: exe artifact (+ SHA256) only from main; CodeQL gate fails closed,
    matches by message, fails on stale entries.

## Next

- Windows agent: Globaldasiiproxy-update mutex can be held by any local
  user (blocks updates, DoS only); a lock file in the admin-only work
  root would fix it. Installer.cs could SecureDir(BackupDir) always (the
  agent now creates it admin-only when missing).
- Repo pinning: agents fetch upstream (Linux) / origin (ps1); a fork with
  its own releases is updated by hand (docs/updates.md).
- Update agents on real machines: Windows install.ps1 (S4U task, PM2 as
  that user, profile loaded?) and exe (SYSTEM task, build from the source
  zip, rollback) are only parse/compile-checked; the Linux agent runs in
  the e2e container with the systemctl shim, not under real systemd.
- Releases: the agent only installs tags; publish a GitHub release for
  each tag so the page lists it (prereleases are offered by hand only).
- Run on a real Windows Server: install.ps1 (fresh, update from 3.2.2 with
  broken file ACLs, migration from C:\dasiiproxy, domain account) and the
  exe (fresh, update, /uninstall, next to a PM2 install). CI only builds and
  unpacks the exe; it cannot run it elevated.
- Exe, needs validation: StopService matches node by command line; a
  PM2-forked node may not show server.js there, so WaitHealthy could see
  the old instance. Extract does not delete files removed from the payload.
- ui-smoke (firefox), optional CI job, fails on main 3532079: in form grids
  (Entegrasyonlar, Ayarlar at 768/1440/1920) a button sits 5px lower than
  the input beside it; Chromium is fine. Likely Firefox's subgrid row gaps
  (.form-grid > * subgrid with row-gap 6px vs .field flex gap). Needs a
  local Firefox to fix and verify.
- CODEOWNERS only binds once branch protection on main requires code owner
  review (GitHub settings, the owner's call; main is not protected today).
- Ideas: audit log filters and server-side paging beyond 500 entries;
  paging on Yasaklar / Kayıtlar; theme choice (green / Ice Terminal);
  wildcard DNS record for catch-all domains; certificate-expiry alerts.

## Notes

- Flaky: test/attack.test.js "Under Attack is set on activation and the
  previous level always restored" failed once in a full run (line 190,
  'medium' vs null, 16 s) and passed 3 of 3 alone; timing under load.

- `install.ps1` assumes 64-bit PowerShell: in a 32-bit session
  `$env:ProgramFiles` is `Program Files (x86)`.
- The exe's service runs as SYSTEM; install.ps1's runs as the installing
  user under PM2. Do not mix both on one machine (the exe refuses to unpack
  over an install.ps1 checkout).
