# Investigate with dactl

`dactl` gives you two ways to inspect the local DarkAegis agent. Use the terminal console to move between a finding and its evidence. Use individual commands when you need an exact alert ID, JSON output or a repeatable check. Both use the same agent on the host. [Install the tools](../README.md#choose-an-installation) · [Configure the agent](darkaegis-agent.md)

## Investigation shortcuts

- **w** on a process or alert shows related [login evidence](authentication.md) when available.
- **Shift+E** on an open finding previews an [encrypted evidence package](portable-evidence.md).
- **5**, then **f**, opens the [local quarantine catalog](file-quarantine.md).

## First session

```sh
dactl version
sudo dactl status
sudo dactl coverage
sudo dactl alerts test --severity informational --json
sudo dactl console
```

The test command emits a labeled diagnostic and returns its alert ID. Press **2** for **Alerts**, highlight the diagnostic, then press **Enter**. Finding it verifies the path from the agent to the console. A diagnostic can appear with every collector off. To verify process collection itself, use the [agent guide](darkaegis-agent.md#choose-what-to-collect).

| Key | View | What to use it for |
| --- | --- | --- |
| **1** | Overview | Read the agent summary. Press **p** to see which data it can capture. |
| **2** | Alerts | Select a finding and inspect its evidence. |
| **3** | Processes | Browse observed processes. Press **Enter** on one to see its related alerts. |
| **4** | Health | Check collector availability, storage status and loss counters. |
| **5** | Defense | Review execution decisions, process responses and network isolation. |
| **6** | Hash search | Search measured files and manage [advisory watches](digest-hunting.md). |

Use the arrows or **j** and **k** to move, **Esc** to return one level, **?** or **F1** for key bindings, and **q** to quit. The footer shows actions for your current view.

## Verify monitoring

Run `sudo dactl coverage` to compare the active configuration with the sources the agent can observe. Press **1** for the console summary or **4** for source details, rule inputs and restart history.

| Result | Meaning |
| --- | --- |
| Monitoring not configured | The starter has no primary sources selected or required. |
| Incomplete | A source is required but off, waiting for a service, unsupported or inactive. |
| Degraded | Sources are attached but the agent reported losses or an impaired dependency. Review **Health**. |
| Active | All selected sources report attachment. An idle source has seen no matching events this run. |
| Unknown | Refresh the local status and investigate any read or service error. |

For an optional live test after enabling process monitoring, run the following command.

```sh
sudo dactl coverage --verify-process --json
```

The check listens for its own short-lived `dactl version` child. It requires the expected PID, parent and current boot, a valid execution event and a successful child exit. A verified result gives you the observation time and event ID. The status sample precedes the child. Run `sudo dactl coverage` again to refresh it.

An unconfirmed check exits nonzero. When process collection is off the check skips the child. The ordinary command returns a readable report even when coverage is incomplete, so inspect `state` in scripts. This tests local process observation only. A diagnostic alert can still succeed with collection off.

Before restarting, review `restart`, `activity_health` and `execution_receipts`. Compare cumulative omissions between samples to spot new gaps. Pending activity still awaits a commit. In Alerts, press **m** to find saved full findings after the recent inbox clears.

## Review an APT update

On Debian and Ubuntu, the Alerts view can show **Package maintenance** as one entry for an ordinary APT transaction. Press **Enter** or **z** to expand the original findings. The preview lists the packages, versions and installed paths. Open an individual finding to inspect its original rule, severity and process evidence.

This requires the packaged APT observer, Python 3.11 or newer, `gpgv`, the distribution archive keyring, and both local alert and event history. Enable exact process identity, executable image telemetry, and persistence evidence for the directories and cgroups where you want to observe the updater. An APT invocation outside those selections can leave individual alerts in the queue. The observer works offline after APT has obtained its inputs.

Two additional selections cover common distribution upgrades.

- For Ubuntu’s stock upgrade timer, select `/sys/fs/cgroup/system.slice/apt-daily-upgrade.service` in both `telemetry.interpreter_evidence.cgroup_paths` and `telemetry.persistence_evidence.cgroup_paths`. Enable the interpreter collector and `kernel_script_launches`, keep `explicit_input_reads` off, and leave persistence cgroup recovery enabled. The agent can start while the timer is idle. Each activation gets its own cgroup identity. After the updater exits, verified package changes appear together.
- For high-volume unattended upgrades, set `telemetry.interpreter_evidence.process_capacity = 4096` to allow for recently exited workers. Check `dactl status --json` for collector health. Automatic interpreter scope renewal covers root-managed service directories directly under `system.slice` with names up to 126 bytes in launch-only mode. Other selections and explicit input reads use the cgroup identity pinned at agent startup.
- If an upgrade replaces dpkg itself, include `/usr/bin/dpkg` in `telemetry.persistence_evidence.files`. The observer can then verify the old executable replaced that path and the new file matches the signed dpkg package before attributing subsequent changes.

After APT runs, a local worker checks the exact updater execution, completed file replacement, installed file and corresponding member of an archive authenticated by the distribution. An unrelated writer, a missing observation or a file that differs from the package stays separate. Verification does not acknowledge an alert or change prevention policy. Use `dactl alerts history` to retrieve originals. The latest 32 local review receipts are kept under `/var/lib/darkaegis/apt-review/`.

## Follow a finding

Suppose **Execution from temporary path** appears in the queue. An installer may legitimately run there. To decide what happened, start with the reported path, then identify the caller and the activity around it.

1. **Read the finding.** Select it in **2 Alerts** and press **Enter**. Look for the rule's explanation, the observed path, the process identity and any recorded UID or GID. In detail, **[** and **]** step through the sections, **0** shows them together and **v** reveals the exact source-event IDs.
2. **Identify the parent.** Return to the row with **Esc** and press **a**. Follow the recorded parent generations to see what launched the process. A PID can be reused. DarkAegis uses the process birth and boot identity to keep later occupants of that PID out of the investigation.
3. **Inspect activity.** Return to the row and press **w**. Read the available process, file and network observations in time order. Check which evidence was retained and whether the view reports gaps. An account ID identifies an observed credential. A privilege change requires evidence of the transition.
4. **Check related findings.** Return to the row and press **g** for alerts tied to the same process generation. Use **i** on a selected row for observed process features. A score or severity can help you prioritize. The evidence and the host's expected workload determine your assessment.

If an alert has no exact process identity, ancestry or related-process views may be unavailable. A retained alert can also outlive the live graph. **m** in Alerts switches between summaries and the optional full-alert store. The agent's event history separately controls how much older activity **w** can recover. [Evidence retention settings](darkaegis-agent.md#decide-what-should-survive-a-restart)

## Resume an investigation

Press **b** in full alert detail to bookmark the finding and add an optional
handoff note. In Alerts, press **B** to see saved follow-ups. **Enter** resumes
the selected finding and **l** lists matching response receipts. Bookmarks
stay on the machine. The original evidence can still expire. See
[Local follow-up](local-follow-up.md) for the commands and storage limits.

## Look for the same file under other names

Press **6** and **/** to search by a complete SHA-256. Press **+** on the
results to watch for future observations. You can also run
`sudo dactl hunt sha256 HASH` and `sudo dactl watch list`.
See [SHA-256 hunting](digest-hunting.md) for the settings and coverage limits.

## Find the same evidence from the command line

Replace `ALERT_ID` with the ID from a diagnostic or a listed alert, and `PID` with the observed numeric process ID.

```sh
sudo dactl alerts list --severity high --limit 4 --json
sudo dactl alerts show ALERT_ID --json
sudo dactl alerts history --limit 4 --json
sudo dactl tree PID --json
sudo dactl features PID --json
```

- `alerts recent` returns recent summaries. `alerts list` also accepts an exact `--rule`, a severity or a `--before ALERT_ID` cursor. The limit per request is 1–4. The levels are `informational`, `low`, `medium`, `high` and `critical`.
- `alerts show` retrieves one full finding by its stable alert ID. `alerts history` queries the opt-in full-alert store and can filter by `--source-event-id`. A source-event reference identifies an observation even when its body has expired.
- `tree` and `features` query the agent's observed process data. For an older finding, start from the alert row in the console to preserve its exact process identity. `sudo dactl events --json` follows the live event stream until **Ctrl-C**.
- In the console queue, **s** cycles severity, **/** accepts an exact rule ID, **c** clears those filters and **r** returns to the newest page. **o** changes the sort order of the visible page.
- If the host learns a baseline, `sudo dactl baseline inspect process` shows observed process frequencies. A first observation can help explain why a process stands out on this host.

## Review defense and response

Open **5 Defense** to check what the agent actually did. For an execution, read the receipt for the outcome, the policy reason and any available executable, directory or credential fields. A **would block** decision means execution was allowed under audit policy. A **blocked** decision records a denial. For network or process response, check the corresponding history for the action and its result.

| Read-only command | Question it answers |
| --- | --- |
| `sudo dactl protection --json` | Which execution mode is effective, and what decisions has the agent recorded? |
| `sudo dactl response history --json` | What process response actions and outcomes were recorded? |
| `sudo dactl isolation status --json` | What containment state does the agent currently report? |
| `sudo dactl isolation history --json` | Which network isolation or release actions were recorded? |
| `sudo dactl behavior status --json` | What is the current behavior-response policy status? |

State-changing operations are separate commands. Process termination requires an exact target, a reason and confirmation. Forced termination also requires separate host consent. Network isolation uses a finite lease. Review the management paths and duration before applying it on a remote host. Run `dactl help` for command syntax and target identity fields.

## When evidence is missing

If the console reports `process_not_observed`, check **4 Health** and the collection and retention settings. A restart clears the live graph, and earlier activity may never have been captured or may have expired. If arguments or credentials are absent, record them as unknown. For a connection error, use `sudo dactl status` to check access to the default socket. If the host uses a custom socket, try `sudo dactl status --socket PATH` with its configured path.

### File-write decisions

Run `sudo dactl protection` or press **5** in the console. **Would block file write** identifies an Audit match. **File write blocked** identifies a kernel denial. Use `sudo dactl protection --json` for file and executable identities and the source event ID. With full-alert storage enabled, use `sudo dactl alerts history --source-event-id EVENT_ID` to find the corresponding alert.

`dactl protection require-file-write UNIT /absolute/file` succeeds when the agent reports an active Enforce guard for that exact service and file. It can run as a systemd pre-start check with access to the owner-only socket. A configuration mismatch, unavailable hook, missing independent guard or expired wait fails the check.
