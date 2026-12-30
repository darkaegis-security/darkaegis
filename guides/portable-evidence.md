# Preserve and review a local finding

Use an evidence package when another operator needs to read a finding
after its source records expire. A [bookmark](local-follow-up.md) holds
a reference. Export creates an encrypted copy of the facts you preview.
It leaves collection, alert retention and response policy unchanged.

**Save two files and the receipt.** The `.dae` file contains encrypted
evidence. The `.key` file unlocks it. Anyone with both can read it.
Move the key to private storage and deliver it through a separate
authorized channel. Keep the encrypted file's SHA-256 in a trusted
record independent of both files.

## From the console

1. Run `sudo dactl console`. Press **2**, select an alert and press
   **Enter**. Wait for the full finding. Use **m** to look for retained
   findings if needed. Summary rows alone cannot be exported.
2. Press **Shift+E**. Review the included records, exclusions, any gaps
   and the managed lifetime. Scroll with the arrows or Page Up and Page Down.
3. Use **d** for selected identifying details, **n** for notes and reasons,
   **a** for related activity, **i** for a fresh read-only process check
   and lowercase **l** to cycle 7, 30, 90 and 1 day. Each change refreshes
   the preview. **r** requests a new sample.
4. Press **s**, then **y** to save the displayed snapshot. **Esc** cancels
   a pending confirmation. Press **Esc** again to return to the finding.
   Record both paths and the file digest before handing off the case.

## From the shell

Replace `ALERT_ID` with the full ID from `sudo dactl alerts recent --json`
or a retained alert. If relevant, [link the original response receipts](local-follow-up.md#at-the-shell)
first. These commands require permission to read the selected local agent.

```sh
sudo dactl evidence preview ALERT_ID
sudo dactl evidence export ALERT_ID --days 14
sudo dactl evidence list
```

Interactive export presents a new preview. Type `SAVE` only after
reviewing it. Press Enter to cancel. For noninteractive use, preview
with the intended flags, review the result, then repeat those flags
with `export --confirm PREVIEW_SHA256`. A changed selection or snapshot
requires another preview. Prefer interactive export for a fresh live
inspection because its observation time changes.

| Option | Effect |
| --- | --- |
| `--details` | Include available commands, account and service names, paths and IP addresses. |
| `--notes` | Include the bookmark note and selected operator reasons. Read free text carefully for sensitive information. |
| `--no-activity` | Omit supporting activity. The original finding and verified receipt links remain in scope. |
| `--event EVENT_ID` | Limit activity to a source from the preview. Repeat for up to 32 individual events. The finding, receipt links, coverage and session context remain. An unavailable ID fails the request. |
| `--inspect` | Request a read-only live process check. An unverified or unavailable target appears as a gap. |
| `--days N` | Keep the managed local copy for 1–90 days. Default 7 days. |
| `--socket PATH` | Query the specified local agent and its associated bookmarks. |
| `--json` | Return structured output. Preview and show can expose sensitive plain text. Protect redirects, logs and terminal recordings. |

`--event` and `--inspect` require activity. By default the export omits
endpoint names, commands, paths, IP addresses and operator text. Numeric
IDs, digests, event IDs, timestamps and response decisions can still identify
people or systems. The structured export excludes command arguments,
environment variables, file contents and packet payloads. Anything pasted
into an included note may be visible.

## Verify and read offline

Use a build that supports `dactl evidence --help`. Use the account that
owns the key. For a private copy in your own directory, substitute your
two paths and the **encrypted file SHA-256** from the trusted receipt.
The preview digest is for confirming a selection.

```sh
chmod 600 CASE.key
dactl evidence verify CASE.dae --key CASE.key --sha256 FILE_SHA256
dactl evidence show CASE.dae --key CASE.key --sha256 FILE_SHA256
```

Neither command needs an agent, network connection or account outside
the local machine. `verify` reports integrity and counts. `show` also
renders the records. Add `--json` for exact field names and timestamps.
Inputs must be regular files. A key must have one link, belong to the
current account and have no group or other access. Use the same privileged
account for files still held under the root directory.

The reader checks the complete encrypted file, key, authentication tag,
schema and preview digest before showing any records. Each export uses
a fresh random AES-256-GCM key. The optional `--sha256` checks an
independently supplied receipt. A person controlling both files could
replace both. The format carries no digital signature or independent proof
of the author's identity. A failed check requires a known-good copy and
the matching key. Losing the only key makes the contents unrecoverable.

## Read the limits before deciding

- The local record identifies the effective UID. Linux audit login UID is
  included when available. People sharing a privileged account may be
  indistinguishable. A bookmark note has no original author history.
- Sources retain their observed IDs and clocks where available. Compare
  processes by boot, PID, birth and generation domain. Treat historical
  identities and a missing exit conservatively. Child and service
  observations describe what was seen at the time of capture.
- Activity may include up to 32 recent journal observations, graph summaries
  of up to 16 children, connections and file activities each, and a sample
  of service decisions. Coverage and journal totals describe the source.
  They cannot prove which records were missed for this finding.
- Capture before a response when feasible. A failed capture does not
  prevent urgent containment. Later, link the receipts and save a second
  snapshot. Signal delivery does not establish exit. Host isolation
  cannot establish which individual connection ended.
- The package limit is 512 records and 2 MiB. Reduce the selection on
  overflow. Retaining a package cannot reconstruct previously lost events.

## Lifetime and removal

Root uses `/var/lib/darkaegis-dactl/`. Other users use `$HOME/.dactl/`.
Within that private directory, `packages/` holds encrypted files,
`keys/` holds keys and `evidence-log.json` records export IDs, account,
times, counts, digests and state. This register is shared by exports
for the account. It holds up to 1 MiB and allows 128 active copies.
Someone with control of that account can change its files.

```sh
sudo dactl evidence list
sudo dactl evidence remove PACKAGE_ID
```

Removal deletes the managed file and key and keeps the receipt. Cleanup
runs on the next list, export, removal or access to a managed input after
its deadline. There is no background cleanup service. Use `list` after a
deadline to trigger cleanup on an otherwise idle host. Independent copies,
backups and terminal output have their own lifetimes. Apply your local
retention and disposal rules to each of them.
