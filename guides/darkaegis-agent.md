# Administer darkaegis-agent

`darkaegis-agent` observes the Linux host, evaluates detection rules and serves findings to `dactl` over a local Unix socket. The evaluation package starts with telemetry, durable event history and execution enforcement off. You can decide what evidence the host should collect before starting an investigation. [Build and install on Debian or Ubuntu](../README.md#build-and-install-on-debian-or-ubuntu) · [Fedora or RHEL](fedora-rhel.md)

## Start the service and verify access

The package installs both binaries in `/usr/bin`. The systemd unit runs the agent as root and reads `/etc/darkaegis/darkaegis.toml`. Run the configuration check before starting the service.

```sh
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
sudo systemctl enable --now darkaegis-agent
sudo dactl status
```

The first command parses and validates the file, even with the daemon stopped. A successful status query confirms that the agent answered on its socket, normally `/run/darkaegis/agent.sock`. Access is restricted to the daemon owner or root. Use `sudo dactl` with the packaged service.

To identify the installed daemon build, run `darkaegis-agent --version`. Its foreground invocation is `darkaegis-agent --config PATH`. On a packaged host, manage the existing instance with systemd so one daemon owns the configured socket.

## Compare settings before changing a running host

Keep a protected copy of the last working configuration. Run
`sudo dactl config diff /etc/darkaegis/darkaegis.toml /root/candidate.toml`
to validate both files offline and list changed setting names. Add
`--json` for automation. Values, paths used as map keys and approval
digests stay out of the output. A difference in comments alone is ignored.
Use `dactl config check --config PATH` for validation errors. Install a
reviewed replacement atomically, preserving ownership and permissions.
Restart the service and verify `sudo dactl status`, `sudo dactl coverage`
and `sudo dactl protection`. If the new settings fail, restore the protected
copy and repeat those checks. Verify any separately saved mode overrides.

[SSH and sudo history](authentication.md) is opt-in. The
[file quarantine guide](file-quarantine.md) describes local directory
restrictions and recovery.

## Choose what to collect

Start with process collection for a host on which you want to follow an execution back to its parent. Edit the existing `[telemetry]` table, set `processes = true` and keep the packaged `process_ebpf_object_path`. For broader coverage, the following example configurations are available in `packaging/examples/` in the checkout and in `/usr/share/doc/darkaegis-agent/examples/` after installation.

| Example file | What it enables |
| --- | --- |
| `process-only.toml` | Process lifecycle collection for the local process graph. |
| `local-metadata.toml` | Process collection, outbound TCP metadata, selected configuration and service-unit writes, and process fault signals. |
| `local-alert-store.toml` | Local storage for full alerts. Use the protected directory described below. |

The examples are complete TOML files. When adapting one to an existing installation, merge the keys into the corresponding tables. Replacing the entire file can discard other collector or retention settings.

To investigate executions from temporary paths, for example, enable process collection and set both `enabled = true` and `temporary_file_execution = true` in `[telemetry.filesystem]`. The local metadata example explicitly lists the other filesystem switches so you can choose which are appropriate. Command arguments have a separate opt-in under `[telemetry.process_arguments]` and can contain sensitive data.

If investigators need account names alongside numeric IDs, review `[telemetry.identity_context]`. Its `enabled` switch turns on identity context across enabled collectors. `account_names` permits local lookup of observed user and group IDs. `process_snapshots` permits a separately timed read of live credentials. The snapshot has its own observation time, which matters when investigating a privilege change.

After each edit, validate the configuration. Restart only after validation succeeds.

```sh
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
```

```sh
sudo systemctl restart darkaegis-agent
sudo dactl status
sudo dactl console
```

In the console, press **4** for **Health** to see whether the kernel accepted the requested collectors. With process collection active, run `sleep 10` in another terminal and look in **3 Processes**. In **1 Overview**, press **p** to review the effective capture and privacy settings.

## Measure executable files

Enable `telemetry.signal_context.executable_sha256` only when you want local
hash searches. It requires process collection, signal context and executable
image inspection. Start with [a local SHA-256 check](digest-hunting.md).
The switch defaults to off and leaves execution policy unchanged.

## Declare the sources you expect

Edit the existing `[telemetry]` table. The default `required_sources = []` checks every selected source and adds no requirements. For a new process-only installation use the following settings alongside the packaged object path.

```toml
[telemetry]
required_sources = ["processes"]
processes = true
```

The checklist only declares expectations. With `processes = false`, the same requirement reports **Required but off**. The agent can still start so you can diagnose the gap. Accepted names are `processes`, `network`, `filesystem`, `signal_context`, `identity_context`, `interpreter_evidence` and `persistence_evidence`. Each name may appear once.

Review `sudo dactl config check --config /etc/darkaegis/darkaegis.toml --json` before restarting. Its `monitoring_preview` includes unmet requirements, the process argument switch, history choices, activity limits and configured protection modes. Starting from the packaged defaults keeps enforcement off. Check saved mode overrides separately with `sudo dactl protection`. After startup, [verify the live source](dactl.md#verify-monitoring).

## Decide what should survive a restart

The agent keeps a bounded set of recent findings and process observations in memory. Enable storage before the period you intend to investigate. Each setting preserves a different part of the evidence.

| Setting | What you can retrieve | Default when enabled |
| --- | --- | --- |
| `[local_alert_store]` | Full alert details by alert ID, including after restart. | Up to 7 days, 10,000 records and 64 MiB for the main database. |
| `[event_history]` | Collected event metadata for an exact process, available from its activity view in the console. | Up to 24 hours and 256 MiB including database sidecars. |
| `[alert_history].state_path` | A checkpoint of alert summaries for the recent list. A summary alone cannot restore the full finding. | Up to 7 days. |

For the packaged root service, prepare the directories for the stores you plan to enable.

```sh
sudo install -d -m 0700 -o root -g root /var/lib/darkaegis/alert-store /var/lib/darkaegis/event-history
```

For full findings, change `enabled` to `true` in the installed `[local_alert_store]` table. Its `retention_days` accepts 1 through 30. To retain activity for three days as well, add or update this table in the same file.

```toml
[event_history]
enabled = true
path = "/var/lib/darkaegis/event-history/events.sqlite3"
retention_hours = 72
max_bytes = 268435456
```

Event history accepts 1 through 8,760 hours. Size and record limits can shorten the actual window. Event history stores metadata from enabled collectors and omits execution arguments. Validate, restart and check the stores in `sudo dactl status --json`. A new diagnostic followed by `sudo dactl alerts history --json` lets you verify the full-alert store. See the [dactl guide](dactl.md#follow-a-finding) to inspect the evidence.

## Verify execution protection

Execution prevention has its own `[prevention.execution]` policy. Active policies require local content hashing, a positive policy version, one or more exact non-root mountpoints, and blocked SHA-256 digests or path approvals. A path approval pins a specific file path to a digest, approver, reason and expiration. The configuration check can validate a path's syntax. The running agent checks whether the mount can actually be monitored.

| Reported outcome | How to interpret it |
| --- | --- |
| Off | Execution prevention is disabled. Telemetry can still produce alerts. |
| Would block (audit) | The policy matched and the agent allowed execution. |
| Blocked (enforce) | The agent denied the execution attempt. The receipt gives the policy reason and available identity and path evidence. |
| Inspection unavailable | The agent could not complete the inspection, for example within its size or time limit. This outcome allows execution. |

Use `sudo dactl protection --json` or **5 Defense** in the console to check the effective mode, coverage and recorded outcomes. Network isolation and process termination have separate settings and response histories. [Review defense and response with dactl](dactl.md#review-defense-and-response)

## Troubleshoot the host

File-response policies that use exact process identity require the kernel to report when the **last thread** of a process exits. On stock Debian 13.8 (amd64 kernel 6.12.118), the agent reads that decision from the kernel’s task accounting hook. On kernels that include it in the scheduler exit event, the agent reads it there. Selection is automatic. If startup reports an unsupported exit hook, check the service journal and the running kernel before relying on that policy.

| Symptom | What to check |
| --- | --- |
| Cannot connect or permission denied | Run `systemctl is-active darkaegis-agent`, then `sudo dactl status`. If you configured a different socket, pass its path with `--socket`. |
| The agent is inactive after maintenance | Check `sudo journalctl -u darkaegis-agent -b`. The current unit restarts after a failure or an unexpected `SIGHUP`. RC4 can remain stopped after a hangup. A deliberate stop still leaves the service stopped. If the stop was unintentional, run `sudo systemctl start darkaegis-agent` and `sudo dactl coverage`. Activity during the outage may be missing. |
| The service fails after an edit | Re-run the check on the exact file used by systemd. Inspect `sudo journalctl -u darkaegis-agent -b -n 50` for startup errors. |
| The service runs but a collector is unavailable | In **Health**, check the individual collector and its reported error. Check the configured object path and the service journal for kernel attachment errors. |
| A stored alert opens but activity is missing | Check whether the relevant collector and event history were active at the time, the retention window, and any reported losses. Enabling storage later cannot recover earlier events. |

## File-write protection

Use `prevention.file_write` to protect an existing regular file from changes by one systemd service. Start in Audit with a file and service you administer.

```toml
[prevention.file_write]
mode = "audit"
service_unit = "example-worker.service"
path = "/etc/example/service.conf"
reason = "Only the configuration manager should write this file"
```

Validate the configuration with `dactl config check`, restart the agent, and run `sudo dactl protection`. Check that file-write protection shows **active** before relying on it. Change the mode to `enforce` to deny matching writes or `off` to detach. Off is the default.

| Decision | What happened |
| --- | --- |
| Would block file write | The service requested a file change. Audit allowed the request to proceed. |
| File write blocked | The kernel returned `EPERM` for the operation shown in the finding. The service can continue running. |

In `sudo dactl console`, press **5** for Defense. The decision identifies the operation, target, service, process, executable when available, UID/GID and policy reason. Receipts created by an older agent remain readable as ordinary writes. The local owner-only receipt file retains the latest 32 decisions across restarts, and Protection shows the newest eight. With the full-alert store enabled, `sudo dactl alerts history --rule DA-FILE-WRITE-BLOCKED` and `sudo dactl alerts show ALERT_ID` open retained findings. Receipt loss and storage errors appear in Protection.

The guard requires cgroup v2, kernel BTF and active BPF LSM hooks. Protection becomes active after every required hook attaches. The agent verifies the root-owned regular file, its parent directory and `system.slice`. A service directly under that slice is identified at the permission check, including its first access after creation or recreation. Another service can perform authorized maintenance.

Enforce covers ordinary writes, pathname and descriptor truncation (including open with truncation), rename onto or away from the file, removal, new writable shared mappings, and adding write permission to a shared mapping. Shared read-only and private copy-on-write mappings remain available. The guard matches the initially pinned inode and the exact directory entry. A regular file installed at that entry by authorized maintenance is covered immediately through that name. An alternate hard link to the replacement inode is outside this name-based guarantee. Review changes to the parent directory, mounts or symlink targets before relying on coverage.

**Service startup.** For a service that requires protection before it runs, add a systemd drop-in for that service. Substitute its actual file path. The pre-start command checks the effective mode, service, path and attachment through the local agent socket. The `+` prefix lets this check access the owner-only socket even when the workload uses an unprivileged account.

```ini
[Unit]
BindsTo=darkaegis-agent.service
After=darkaegis-agent.service

[Service]
ExecStartPre=+/usr/bin/dactl protection require-file-write %n /etc/example/service.conf
```

After installing the drop-in, run `systemctl daemon-reload`. If the service already has writable shared mappings, stop it before switching to Enforce and start it after the guard is active. Existing mappings retain previously granted permissions. In Enforce, the agent starts a second, capability-restricted system service named `darkaegis-file-guard-…`. It holds the same kernel hooks, selected file and directory references. The readiness check succeeds only after this service confirms ownership. If the agent exits unexpectedly, the kernel continues denying changes while systemd stops the dependent workload. For a workload allowed to keep running, the guard can hand over to a recovered agent, including an explicit change to Audit or Off.

While the agent is offline, the holder saves confirmed denials to a root-only local delivery journal beside the file-write receipt history. The agent replays them on restart, including after a change to Off. Each receipt keeps its original kernel event ID, time, operation, path, service, process, UID/GID and policy reason. Defense keeps the latest 32 receipts and shows the newest eight. Enable the local full-alert store for longer history.

The journal can hold 512 pending denials. If storage fills, the holder keeps enforcing and retries from the kernel buffer. When the workload retires it releases its protection handles and allows up to ten additional seconds to save remaining evidence. A full buffer can lose records. Check the missing receipt count and storage warning in Defense. The adjacent `.file-write.evidence-gap` marker preserves the warning across restarts. If the underlying filesystem cannot record even that marker, consult the holder’s system journal. Previously lost events cannot be reconstructed.
