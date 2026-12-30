# File quarantine and recovery

Use **Defense → File quarantine** in the local console to remove one
reviewed file from its pathname while keeping an independent, host-local
copy. Each change requires explicit approval. The agent and `dactl` work
together offline. A detection score, a blocked execution and a benign
review never trigger quarantine, restore or an exception by themselves.

**Before holding a file**, preserve any needed incident evidence. Confirm
the exact path, SHA-256, owner, permissions and device/inode against the
finding. A changed digest or a reused path may identify a different
object. Verify the affected service and consider continuity requirements.
An open handle, mapped image or running process can survive file removal.
A service may recreate the file. Review processes, persistence and network
containment separately.

## Use the console

1. Run `sudo dactl console`. Press **5** for Defense and **f** for the
   host catalog. Press **i**, type the absolute path and press **Enter**.
2. Compare the identity. Press **h**, enter a reason and review the
   proposed action. **y** confirms. **Esc** cancels before submission.
   If the review expires, inspect again.
3. Press **l** for the newest catalog page and **n** for the next page.
   Select **1**–**9** or **0** for the tenth item. **v** verifies the
   first displayed item again. Use **PgUp/PgDn** to read the details.
4. To reverse a mistake, verify the held item, press **r**, enter a
   reason and confirm with **y**. Verify the result again. Restore always
   targets the original directory and name. The file will have a new
   filesystem identity. The original digest, owner, group, ordinary mode
   and modification time must match.
5. After verification, **s** starts the recovery review. Record an
   observation or an explanation for every unresolved check. Review all
   six answers and confirm with **y**. You can sign off while keeping a
   file held. A later restore requires another review.

## Use the CLI

Run commands individually. Replace placeholders with the values you
reviewed. A ticket is valid for up to two minutes and only for the
local root account. A failed attempt may consume it. Use a new
verification before each action.

```sh
sudo dactl quarantine list
sudo dactl quarantine inspect /var/tmp/example
sudo dactl quarantine hold TICKET --reason "Matched the reviewed incident file" --confirm
sudo dactl quarantine check ITEM_ID
sudo dactl quarantine restore TICKET --reason "Confirmed false positive" --confirm
sudo dactl quarantine check ITEM_ID
```

Record the six checks **in order**. Replace the example evidence with
what you actually verified. Reasons and answers take 3–240 UTF-8 bytes
each. Avoid secrets, credentials and file contents.

```sh
sudo dactl quarantine sign-off TICKET \
  --check "Service restarted, replacement PID checked" \
  --check "Reviewed scheduled tasks and startup units" \
  --check "No outstanding exception for this file" \
  --check "Isolation released and connectivity checked" \
  --check "Restored digest matches the reviewed original" \
  --check "New sensor health report received" --confirm
```

Use `list BEFORE_ID` for older records. Add `--json` for machine-readable
results and check the exit status. Keep tickets private. Local receipts
identify UID 0. Use OS privilege audit logs to identify the person who
invoked sudo. Each item view includes the latest eight receipts. The
local catalog keeps older receipts. Sign-off records the operator's
assessment at that time. It never restarts services, removes exceptions,
releases isolation or guarantees a clean host.

## Local policy and storage

Only root on the owner socket may use these operations. The agent reads
`/etc/darkaegis/quarantine.json` on each request. With no file it accepts
direct children of `/tmp` and `/var/tmp`. An empty directory list excludes all targets, including
restoration until the original directory is reapproved. To narrow scope
create a root-owned regular file, mode 0600, in the protected configuration
directory. For example,

```json
{"directories":["/var/tmp"]}
```

The only additional supported scope is an explicit directory below
`/srv` with trusted ownership and permissions. No recursive traversal,
wildcards or arbitrary system directories. Choose dedicated data
directories. Never include a service's essential files. Even an ordinary
file in a temporary directory may be operationally important.

- Single-link regular files up to 16 MiB on supported local Linux
  filesystems. The agent rejects links, cross-mount targets, special
  modes, ACLs and extended attributes, including file capabilities.
  Paths require valid UTF-8. Filesystems with mandatory labels or
  unsupported system calls may refuse these actions.
- A root-only directory, `/var/lib/darkaegis/quarantine`, holds a private
  SQLite catalog and up to 256 MiB of retained content. Space checks
  reserve 128 MiB plus working room. Protect the volume and backups.
  The catalog relies on OS access controls and any volume encryption
  you provide. SHA-256 checks data integrity against the catalog.
  An administrator with root access can change both.
- Content remains until successful restore. The catalog keeps the
  metadata and audit history. There is no automatic purge, arbitrary
  extraction or bulk restore. Plan for catalog growth. Do not remove
  the vault, its journal or a protected `.darkaegis-hold` staging
  directory during cleanup or downgrade.

## If an operation fails

| Observation | Action |
| --- | --- |
| Changed file, expired review or stale host | Inspect again and compare the new identity. Confirm the original request's outcome before repeating it. |
| Destination occupied | Leave the replacement in place. Identify its creator and assess it separately. Never delete it just to satisfy a restore. |
| Digest mismatch or changed directory | Preserve the catalog and investigate the mismatch. Restore is unavailable. |
| Timeout, lost connection or agent restart | Read the host catalog, then verify the item. A missing reply cannot tell you whether the host acted. |
| Pending, unconfirmed or needs review | Preserve the vault and staging directory. Compare the original path and metadata with the receipt under local administrator supervision. Escalate for manual recovery if the final state is uncertain. No automatic retry or name replacement. |

The agent uses Linux [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html)
to restrict path resolution, [renameat2](https://man7.org/linux/man-pages/man2/rename.2.html)
to publish without replacing an existing name and
[fsync](https://man7.org/linux/man-pages/man2/fsync.2.html) for file and
directory persistence. A filesystem rename and a database commit are
separate operations. Interrupted work can require manual reconciliation.
