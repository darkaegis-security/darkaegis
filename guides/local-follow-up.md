# Resume a local investigation with dactl

Save a bookmark when you want to return to a finding or leave the next
operator a short note. You need the full alert detail for the first save.
You can list or remove existing bookmarks while the agent is offline.

## In the console

1. Run `sudo dactl console`. Press **2** for Alerts. Select a finding and
   press **Enter** to load its details.
2. Press **b**, type a short next step and press **Enter**. A blank note
   saves just the bookmark. Press **Esc** to cancel an edit.
3. In Alerts, press **B** to browse saved follow-ups. Use **↑** and **↓**
   or **j** and **k** to select a bookmark. **Enter** resumes the original
   finding. **Esc** returns to the list.
4. From the list, press **l** (lowercase L) to inspect response receipts.
   Select a candidate and press **Enter** to link it. On an already linked
   receipt, **Enter** removes the link. **r** reloads the relevant list.
5. To edit the note, resume the finding and press **b** again. To finish
   the follow-up, select the bookmark in the list and press **d**, then
   **y**. This removes the bookmark, its note and its links. The agent's
   evidence and any response stay unchanged.

If another operator saves a change first, the console keeps your draft and
refuses to overwrite their work. Keep any text you need, cancel, reload the
list and read the current note before editing again.

## At the shell

Replace `ALERT_ID` with the ID from `sudo dactl alerts recent --json` or
a retained finding. For `--note-stdin`, type one line, press Enter, then
Ctrl+D on the empty line. This keeps the note out of the command arguments.

```sh
sudo dactl follow-up save ALERT_ID --note-stdin
sudo dactl follow-up list
sudo dactl follow-up show ALERT_ID
sudo dactl follow-up receipts ALERT_ID
```

Use the **request ID** shown by `receipts`. Choose `process` or `network`
to match the receipt type. For example, to associate and then remove a
process receipt, run the following two commands.

```sh
sudo dactl follow-up link ALERT_ID process REQUEST_ID
sudo dactl follow-up unlink ALERT_ID process REQUEST_ID
```

- A **process** candidate must match the original boot, process ID, birth
  time and generation domain. A reused PID alone cannot qualify.
- A **network** candidate describes host isolation or release on the same
  boot. Check the time, actor and outcome before linking it. Sharing a
  boot does not establish that this finding caused the response.
- Receipt lookup reads retained history. It cannot terminate a process,
  isolate a host or undo an action. A missing receipt leaves the outcome
  unknown. Check the actual response outcome before claiming success.

`save ALERT_ID` without a note preserves an existing note. A blank line
with `--note-stdin` clears it. `remove ALERT_ID` removes the entire
bookmark. All follow-up commands accept `--json` and `--socket PATH`.
Use the same account and socket path each time.

## What survives a restart

A bookmark contains the alert and rule IDs, timestamps, a fingerprint of the
original alert, the optional note and references to selected receipts. On
resume, `dactl` verifies the retained finding before showing it. If the
agent is offline, the alert has expired or its identity differs, you can
still read the saved note. The bookmark cannot restore the evidence.
Enable the agent's local alert store in advance if full findings must
survive a restart. Activity and response history have their own limits.

The first save creates a private directory. Root sessions, including people
using `sudo dactl`, share `/var/lib/darkaegis-dactl/`. Other accounts use
`$HOME/.dactl/`. Each socket path has a separate JSON file. Access relies
on local file permissions. Notes are plain text, so leave secrets and
sensitive evidence out. A note is shared by anyone using that OS account.
Editing replaces the note without a version history.

Bookmarks stay on the host until removed. A file can hold up to 128
bookmarks and 1 MiB in total. Each bookmark accepts one line of up to
500 UTF-8 bytes and 16 receipt links. At a limit, remove completed work
before saving more. No bookmark is automatically evicted.
