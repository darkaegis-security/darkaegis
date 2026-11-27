# Administer darkaegis-agent

`darkaegis-agent` observes the Linux host, evaluates detection rules and serves findings to `dactl` over a local Unix socket. The evaluation package starts with telemetry, durable event history and execution enforcement off. You can decide what evidence the host should collect before starting an investigation. [Build and install on Debian or Ubuntu](../README.md#build-and-install-on-debian-or-ubuntu)

## Start the service and verify access

The package installs both binaries in `/usr/bin`. The systemd unit runs the agent as root and reads `/etc/darkaegis/darkaegis.toml`. Run the configuration check before starting the service.

```sh
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
sudo systemctl enable --now darkaegis-agent
sudo dactl status
```

The first command parses and validates the file, even with the daemon stopped. A successful status query confirms that the agent answered on its socket, normally `/run/darkaegis/agent.sock`. Access is restricted to the daemon owner or root. Use `sudo dactl` with the packaged service.

To identify the installed daemon build, run `darkaegis-agent --version`. Its foreground invocation is `darkaegis-agent --config PATH`. On a packaged host, manage the existing instance with systemd so one daemon owns the configured socket.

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
| The service fails after an edit | Re-run the check on the exact file used by systemd. Inspect `sudo journalctl -u darkaegis-agent -b -n 50` for startup errors. |
| The service runs but a collector is unavailable | In **Health**, check the individual collector and its reported error. Check the configured object path and the service journal for kernel attachment errors. |
| A stored alert opens but activity is missing | Check whether the relevant collector and event history were active at the time, the retention window, and any reported losses. Enabling storage later cannot recover earlier events. |
