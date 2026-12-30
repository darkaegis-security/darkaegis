# SSH and sudo history

The installed Linux agent can collect selected outcomes from the systemd
journal and SSH session starts from the local session manager. Collection
defaults to off. Root can create
`/etc/darkaegis/authentication.json` with mode `0600` and owner `root:root`.
Use the packaged configuration path `/etc/darkaegis/darkaegis.toml`.

```json
{"enabled":true}
```

Restart `darkaegis-agent` after editing the file.
Run `sudo dactl authentication` to inspect recent outcomes or add `--json`
for source IDs, timestamps and health. Set `enabled` to false and restart
to stop collection. The file's modification time sets the earliest eligible
source time at startup. Writing the policy again moves that cutoff forward.

- **Observed facts.** Supported OpenSSH journal messages report acceptance,
  failure and disconnects. The SSH session manager can separately identify
  a remote session. sudo and PAM report selected policy decisions, failed
  authentication and session opens and closes. Fields can include source
  time, outcome, account, target account, numeric address and port, boot,
  source PID, session ID, login UID and an opaque record ID. Raw messages,
  arguments, working directory, terminals and key fingerprints are excluded.
- **Association.** Enable `telemetry.identity_context.enabled` and
  `process_snapshots` for process links. Select a process or alert in
  `dactl console` and press `w`. Only an exact-generation subject snapshot
  with readable audit session and login UID qualifies. Both must agree
  with the outcome on the same host and boot. Conflicting IDs or multiple
  session origins prevent attribution. Names, PIDs and proximity in time
  never substitute for the audit identity. The SSH acceptance can precede
  session assignment. Service accounts may lack a session or a name.
- **Limits.** The in-memory history holds up to 2,048 outcomes from this
  boot for up to 24 hours. Recent queries show up to 64. On startup the
  reader requests up to 512 matching journal entries and scans current
  sessions. Ended session records can disappear on restart. Unsupported
  formats, rotated logs, short sessions, missing snapshots, unavailable
  sources and unreadable names can leave gaps. With collection on, recent
  rate-limited executions can get one separately timed snapshot attempt
  in the next one-second window. At most half the window's existing
  budget can be used for retries. An exited process cannot be recovered.
  A running reader does not guarantee completeness. Empty history cannot establish that no one
  logged in. This evidence is independent of local event history.
- **Interpretation.** A failed SSH account is a claim. A remote address
  identifies a peer. A sudo decision can concern another process in the
  same session. Check the execution event, credential change and process
  ancestry separately. These observations do not change detection scores,
  create alerts on their own or authorize response actions.
