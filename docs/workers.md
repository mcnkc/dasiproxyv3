# Worker processes

By default dasiiproxy runs as one process. With `"workers": N` in
`config.json` (or `DASIIPROXY_WORKERS=N`, which wins), `server.js` becomes a
supervisor and starts N worker processes with `node:cluster`; they share the
proxy port. Changing the number needs a restart.

Roles:

- **Leader** (worker 1) serves the dashboard and owns every data file
  (bans, sessions, statistics, rules, attack state).
- **Followers** only proxy. They apply bans at once and send them to the
  leader, which stores them; they reload the files the leader writes
  (always, whatever `hotDomainDetect` says).

Shared state travels over IPC:

- every 2 s each follower sends a snapshot (requests, memory, in-flight)
  and its attack-mode sample window; the leader adds the windows to its
  own, so attack detection sees all traffic;
- the leader sends attack-mode state changes to every follower, so the
  effects (stricter limits, challenges) apply everywhere;
- followers send their visitor-country counts with the snapshot, so the
  Ülkeler card on the overview covers every worker (the traffic chart and
  the other history are the leader's own requests).

Per-worker on purpose (documented limits):

- bans are shared: the supervisor keeps bans of the last 10 minutes and
  replays them to a new or restarted leader, and a follower re-applies its
  own bans until the leader's file contains them;
- the rate limiter, threat score, microcache and dasiiATR counters are per
  worker. With keep-alive a client usually stays on one worker; across
  workers a client can get up to N times the per-IP rate limit, and
  `atr.capacity` applies to each worker;
- unique IPs in attack sampling are summed across workers (one IP on two
  workers counts twice);
- active health checks run in every worker;
- dashboard logins live in the leader, so a leader restart signs users out.

Operations:

- **Rolling restart**: Ayarlar → Çalışan süreçler → "Sırayla yeniden
  başlat", `POST /api/v1/workers/restart`, or `kill -USR2 <supervisor pid>`.
  Each worker is replaced only after its replacement is listening; the old
  one finishes open requests (10 s at most). If a replacement does not
  start, the restart stops and the old worker keeps serving.
- **Crashes**: a worker that exits is started again after 1 s, doubling up
  to 30 s; a worker that ran 60 s resets the delay.
- `SIGHUP` to the supervisor makes every worker reload its files;
  `SIGTERM`/`SIGINT` stop all workers gracefully.
- `GET /api/v1/workers` lists the workers (`cluster: false` in
  single-process mode).
