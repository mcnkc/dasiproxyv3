# Updates from the dashboard

Since 3.5.0 the dashboard has a **Güncellemeler** page (platform owner
only). It lists the releases of
[mcnkc/dasiproxyv3](https://github.com/mcnkc/dasiproxyv3/releases), shows
which one runs, installs another one with one click (newer or older, from
v3.5.0 on) and can install new stable releases on its own.

## How it works

The proxy never changes its own code. On Linux the code dir is root-owned
and read-only for the service; on Windows it sits in Program Files. The
installers set up a small **update agent** with the rights to do it, and the
two sides only talk through files in `<data>/update/`:

| File | Written by | Content |
| --- | --- | --- |
| `agent.json` | installer | which agent is installed (`linux-systemd`, `windows-ps1`, `windows-exe`) |
| `request.json` | dashboard | the release tag to install; the agent removes it when it starts |
| `status.json` | agent | state (`running`, `done`, `failed`, `rolledBack`), versions, the last 60 log lines |
| `prefs.json` | dashboard | the two switches: `check`, `auto` |
| `releases.json` | dashboard | the last list fetched from GitHub |

The agent takes only the tag from the request, checks it against
`^v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$` and runs the same
installer you would run by hand, with that tag pinned:

| Install | Agent | What it runs |
| --- | --- | --- |
| Linux, `installers/linux/install.sh` | `dasiiproxy-update.path` + `.service` (root), agent in `/usr/local/libexec/dasiiproxy/update-agent` | `DASIIPROXY_REF=<tag> install.sh`: backup, checkout, `npm ci`, restart, rollback if it does not start |
| Windows, `installers/windows/install.ps1` | scheduled task `dasiiproxy-update`, every minute, as the installing admin (S4U) | `DASIIPROXY_REF=<tag> install.ps1`: backup, checkout, `npm ci`, PM2 restart, rollback |
| Windows, `dasiiproxy-setup.exe` | scheduled task `dasiiproxy-update`, every minute, as SYSTEM | downloads the tag's source zip from GitHub, builds the installer from it and runs it with `/yes`; the old code is copied aside and put back if the new version does not start |
| Docker | none | the image holds the code: the page only tells you about new releases |
| `node server.js` by hand | none | as Docker |

The agent copies the installer out of the code dir before it runs it (the
installer checks out another commit of that dir). On Linux every file in
the data dir is read, written and removed as the `dasiiproxy` user, never by
root, like `install.sh` does.

## Getting the agent

Installs from before 3.5.0 have no agent. Run the installer once more:

```sh
# Linux
curl -fsSLO https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/installers/linux/install.sh
sudo bash install.sh
```

Windows: run `installers\windows\install.ps1` from an elevated PowerShell,
or the new `dasiiproxy-setup.exe`. The page then shows the install kind and
the buttons.

## Automatic updates

- **Yeni sürümleri kontrol et** (on by default): the dashboard asks the
  GitHub API for the release list two minutes after start and then every
  6 hours (`GET https://api.github.com/repos/mcnkc/dasiproxyv3/releases`, no
  token, nothing about your server is sent). Off: no request at all; the
  list can still be refreshed by hand.
- **Yeni sürümü otomatik kur** (off by default): when a stable release newer
  than the running one is found, it is queued for the agent. Prereleases
  are never installed on their own. A release whose run failed or was
  rolled back is not retried on its own; install it by hand once the cause
  is fixed.

## Security notes

- Only the platform owner (or an API token with the `admin` scope) can
  queue an install; every request is in the audit log (`update.requested`).
- Only tags that are in the GitHub release list, match the pattern and are
  v3.5.0 or newer are accepted. The agents check the pattern and the
  v3.5.0 floor again (the request file is written by the unprivileged
  service), and remove the request only after status.json says what
  happened to it.
- The code comes from the public repository, like a manual install. Pushes
  to `main` need a reviewed pull request, and only tagged releases are
  offered. Where the agents fetch the tag from: Linux, the upstream
  repository (the systemd unit passes no `DASIIPROXY_REPO`); Windows
  script, the checkout's `origin`; exe, `DASIIPROXY_UPDATE_REPO` of the
  task's environment, else upstream. `DASIIPROXY_UPDATE_REPO` on the
  service only changes the list the dashboard shows; the agents may still
  install the same tag name from upstream, so a fork with its own releases
  is updated by running its installer by hand.
- Turn the agent off by removing it: Linux
  `systemctl disable --now dasiiproxy-update.path`; Windows
  `Unregister-ScheduledTask dasiiproxy-update`. Delete `update/agent.json`
  as well and the page goes back to "only tell me".

## When something goes wrong

The page shows the agent's last 60 log lines. More:

- Linux: `journalctl -u dasiiproxy-update`, `journalctl -u dasiiproxy`,
  backups in `/var/backups/dasiiproxy`.
- Windows: Task Scheduler, `dasiiproxy-update` (last run result);
  `C:\ProgramData\dasiiproxy-backups\update\` keeps the last two runs
  (with a copy of the previous code for the exe install) and `agent.lock`,
  which an agent run holds open so only one runs at a time (the file is
  left in place; only the open handle counts, so deleting it is not needed
  after a crash).

A request no agent picks up within 10 minutes, or a run that does not
finish within 45 minutes, shows as "Yanıt yok" and no longer blocks a new
request.
