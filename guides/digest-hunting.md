# Hunt for a file by SHA-256

Use a complete SHA-256 to find the same bytes under different names on this
host. A match identifies measured content. You still need the actor, timing,
process and policy evidence to decide whether the activity was harmful.

## Try a local search

On a host with measurement enabled, run this harmless check as your ordinary user.

```sh
sha256sum /usr/bin/sleep
/usr/bin/sleep 2
```

Copy the 64 hexadecimal characters from the first command. Replace `HASH` in
the following commands with that value. Allow a few seconds for the event to
reach the local journal if it is enabled.

```sh
sudo dactl hunt sha256 HASH
sudo dactl hunt sha256 HASH --hours 24 --kind executed --limit 8
sudo dactl hunt sha256 HASH --uid 1000 --json
```

The first command checks all available evidence. The others narrow the search.
Use the actual numeric UID for the third command. A UID filter excludes
observations where the actor is unknown. A file owner's UID can differ from
the actor's. The default page contains up to 16 observations. Use `--limit`
from 1 to 32 and copy the printed `--before MS/ID` value for older pages.
Keep the other filters unchanged. Read a linked finding with
`sudo dactl alerts show ALERT_ID`.

In `sudo dactl console`, press **6**, then **/**, enter the full digest and
press **Enter**. Use **n** and **p** for older and newer results, **r** to
refresh, and **Esc** to go back. The console queries on demand.

## Enable main image measurement

The setting defaults to off. To opt in, edit the existing sections in
`/etc/darkaegis/darkaegis.toml`. Keep unrelated settings and existing choices
for other signal families. On a fresh installation, review the defaults for
`process_faults` and `privilege_changes` before enabling signal context.

```toml
[telemetry]
processes = true

[telemetry.signal_context]
enabled = true
executable_images = true
executable_sha256 = true
```

```sh
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
sudo systemctl restart darkaegis-agent
sudo dactl coverage
sudo dactl status --json
```

Check the configuration before restarting. A restart clears volatile evidence.
Check `signal_context.executable_sha256`, the effective image collector and
`executable_digests` after starting a program. This option reads files locally
and keeps a digest and metadata. A digest can reveal the presence of software
when compared with a known file. No external reputation service is queried.

For a successful Linux execution, the agent checks the process lifetime and
kernel file identity against the open main image. It hashes the pinned regular
ELF file after execution starts and checks the file metadata again. It never
reopens a reported pathname to fill a gap. The result describes the file on disk. Process memory is outside this measurement. It cannot reconstruct an earlier file from the current
contents of its path.

## Interpret the result

| `--kind` | What the record establishes |
| --- | --- |
| `executed` | A successful exec and its measured main image. |
| `interpreter_read` | The runtime read an input. This is the **interpreter's** hash. It says nothing about the script's bytes. |
| `blocked` | A kernel denial was confirmed for a measured file. There may be no later process to inspect. |
| `allowed` | Permission was granted. Look for separate evidence that the file ran. |
| `would_block` | An audit decision allowed the operation to proceed. |
| `unconfirmed` | A decision was recorded without a confirmed outcome. |

Interpreter evidence and local protection decisions have their own settings
and retention. Decisions without a file digest cannot establish a match.
A policy checksum, an alert ID and a receipt ID are never treated as a file
measurement.

**No match** means another comparable measurement exists in scope.
**No comparable digests** means that the host has no measurements to compare
under the selected filters. Neither outcome rules out the activity.

- A fast exit can prevent inspection. Some kernels or files lack verifiable
  identity. The agent skips images over 16 MiB and limits its worker to
  32 MiB of reads per one-second interval. Reads are checked against an
  80 ms time budget between chunks. A changed or incomplete read yields no hash.
  Omission counts cover the current agent run, including activity outside a
  filtered search.
- With event history off, the agent holds up to 1,024 recent digest observations
  in memory. Restart clears them. Local permission receipts have separate limits.
- With event history on, a hunt checks committed journal entries. Pending,
  lost, evicted or expired events can leave gaps. Age and disk limits both
  apply. On upgrade, older retained runtime hashes are indexed in small batches.
  Refresh while indexing is in progress. A validation failure or insufficient
  storage for an entry is reported as a skipped record.

## Track future observations

```sh
sudo dactl watch add HASH --source "Local review" --reason "Check for repeat launches" --hours 24
sudo dactl watch list
sudo dactl watch matches HASH
sudo dactl watch remove HASH
```

In the console press **+** on a search result, supply a source, reason and
lifetime, then press **Enter**. Select a watch and press **Enter** to inspect
retained matches. Press **d** then **y** to remove it. Watch creation checks
existing observations. **Prior match** predates the watch. **Watch hit**
means the file was observed while it was active. Expiry ends the watch at
the specified time. Run a fresh search to see more recent activity.

Watches are advisory. They never change prevention, grant an exception, or
cause a file scan. The console and command line check retained evidence when
you open or refresh them. They do not run a notification service. A watch
does not extend evidence retention. Removing a watch preserves the source
records under their normal retention settings.

Each effective account and socket has its own list of up to 32 watches.
Watches last 1–8,760 hours. Remove expired definitions to reuse their slots.
Source and reason must be single lines of up to 120 and 500 bytes. Avoid
secrets, particularly in command arguments. Watch files use mode 0600 within
a private directory. Root uses `/var/lib/darkaegis-dactl/` and other accounts
use `~/.dactl/`. Operators using `sudo` share root's list for the same socket.
