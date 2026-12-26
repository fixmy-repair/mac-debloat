# Phase 1 backup rehearsal

Run from the development checkout outside `~/.mac-debloat`, as the logged-in
desktop user on arm64 build 26B118. The local `bin/uaf-inventory` built by
`build-native.sh` is needed for native archive verification. The rehearsal
never builds or runs software from an external copy.

## Inspect the sources and Time Machine

```sh
./bin/mac-debloat compatibility
./bin/mac-debloat phase1 --dry-run
./bin/mac-debloat phase1 --dry-run --deep
./bin/mac-debloat subscription-history --dry-run
```

Every Phase 1 invocation is read-only, including verification. The command
prints JSON to standard output. It has no save, output, mount, copy, restore,
permission-change or security-change option. An exit code of 2 is expected
while manual recovery checks remain. No result authorizes a reboot or policy
change.

### Local recovery observations

Phase 1 compares the console account and internal APFS identities before
and after the scan. It checks the mounted System snapshot and Data volume
against the same volume group, a populated Recovery volume named by both
mounts, and a unique local console account owner entry on each mount.
Only booleans appear in `bootRecovery`. Missing, ambiguous or changed
evidence adds `volume-owner-or-recovery-unconfirmed`. This is independent
of the file comparison in `archiveComparisonPassed`.

Even with `stableVolumeOwnerAndRecoveryMapping` true, Recovery might fail
to start or reject authentication. The CLI cannot test either from the
running system. It never attempts a password, changes a policy or sets
`readyForSecurityChanges`. Check credentials and a fallback independently.

### Source trees

The two sources have fixed names in the report and in a future archive.

| Directory | Content to preserve |
| --- | --- |
| `checkout` | Entire current repository, including Git objects, references, reflogs, working files and ignored files |
| `recovery` | Entire `~/.mac-debloat` directory, including the older repository under `tools/mac-debloat`, its stash, legacy code, reports, historical applications, service records, assets, UAF databases and subscription archives |

The command checks both source repositories with Git, counts stash entries,
inspects Time Machine configuration and source exclusions, and checks the
historical UAF database structure and account association. Only standalone
database copies in timestamped UAF directories are eligible. A sidecar,
unexpected schema or ownership mismatch blocks the check. Files ending in
`.uaf.json` are independently reconstructed and compared to a current uniquely
owned subscription. Missing binaries, an absent live row or a failed comparison
leave evidence incomplete. A successful check cannot prove daemon restoration.

Each source repository needs its own complete Git metadata. The rehearsal
rejects shallow or partial stores, alternate object databases, linked worktrees,
index submodules, configuration includes and symlinks under `.git`. Preserve
any outside dependencies separately and investigate before relying on a copy.
The checks do not fetch objects, change Git settings or rewrite history.

The normal scan inventories entries. Deep mode reads file contents and
metadata and can take a while. A partial scan reports only observed bytes.
Allow space for unreadable entries, metadata and future growth. Do not infer
whole-Mac backup requirements from this number. Time Machine source inclusion
does not establish that an item has been backed up.

### Historical subscription coverage

`subscription-history` checks the local timestamped database copies separately
from the saved subscription envelopes. It inspects only reviewed subscriber
and subscription pairs. For each matching row it compares the database
expiration, the decoded archive and a fresh native reconstruction through
standard input. The native helper runs in verify mode only. A present live
row must agree. Missing live rows remain absent.

`reconstructedBySnapshot` counts observations in directory timestamp order.
`targetsCovered` counts distinct pairs across all snapshots. A target can
appear in several snapshots. Conflicts and expired copies block recovery.
An incomplete check discards partial counts. Paths, owner identifiers and
subscription contents are omitted from the report.

Exit 2 is intentional even with complete coverage. The build in the report
identifies the verifier's host. A historical database cannot establish its
originating build or prove that the daemon would accept an archived object.
Never promote these rows to current backup envelopes, replace the live
database or use this check to bypass the transaction gates.

### Historical locker evidence

`phase1 --dry-run --deep` reports `historicalLockers` in the recovery
source. It pairs the archived absolute link with the exact saved sibling
file and the single configuration from that snapshot's MobileAsset folder.
It never follows the link, searches for a replacement in the active system
or rewrites either copy. Only a complete matching archive tree qualifies
for an independent `copyHistoricalLockers` inspection.

For the observed single-instance format, the domain, asset set, instance,
catalog, build hints and configured entry must agree. The two data files
must be singly linked and match the deep scan by identity and SHA-256.
Ambiguous, missing or malformed pairs block verification. A consistent pair
is historical evidence only. Writable ancestors, missing provenance and a
different active instance prevent using it to authorize live recovery.
Review `scanComplete` separately. A count of zero cannot prove absence
from unreadable directories. The external link review remains mandatory.

## With a mounted SSD

Use a dedicated encrypted APFS volume with ownership enabled for the
development archive. Keep Time Machine on its own backup volume. Two volumes
on a single SSD still share a hardware failure risk. Use a separate physical
copy where possible. Preserve personal data and other projects through a
separately verified whole-Mac backup.

With one drive, preserve the existing Time Machine volume. Apple describes
using an [additional APFS volume on the same device](https://support.apple.com/en-gb/guide/mac-help/mh15139/mac)
and [volume quota options](https://support.apple.com/en-ie/guide/disk-utility/dskua9e6a110/mac).
An encrypted sibling does not encrypt existing Time Machine backups. After
each unlock check ownership handling before copying. The physical test saw
an initial mount that ignored owners. Check the actual mounted filesystem
again even if the passphrase was accepted.

For planning, supply a **new** leaf under an existing canonical parent.
Replace the example volume and directory names.

```sh
./bin/mac-debloat phase1 --dry-run --destination "/Volumes/Archive/Phase1"
```

The command checks mount identity, external physical backing, APFS encryption
evidence, ownership handling, writability and available space. Both planning
and verification cross-check the volume, container and physical stores with
APFS before and after the scan. Use an ordinary APFS volume with no special
role. Backup and system roles, mounted snapshots, locked volumes and ongoing
encryption changes are rejected. Identifiers stay out of the report.
It also rejects internal paths, symlinks and existing destinations in plan mode.
If macOS cannot confirm these properties, leave the gate closed. Physical
planning on the encrypted SSD passed the destination checks. A full
ordinary-user verification remains blocked by restricted source directories.

The Time Machine check expects unique destination IDs and an exact response
for each source path. Unrecognized output remains unknown. Confirm the actual
Time Machine volume, backup dates and restore results separately.

### Reading Time Machine evidence

`phase1 --dry-run` also works while Time Machine is copying. For a single
configured, mounted, external APFS backup volume, `timeMachine.backup`
reports the observed encryption state and activity. It matches the active
destination ID and mount point to the configuration and checks APFS identity,
role and encryption separately. It never mounts a disk, starts or stops
Time Machine, requests elevated privileges or changes encryption.

- `running` can include the first-backup flag, copied bytes and an estimate.
  The estimate can change. Even 100% progress cannot confirm completion.
- `idle` means no transfer was reported. A completed timestamp from
  `tmutil latestbackup -t` is required for `completionObserved`. The age
  in whole hours is advisory. Missing permissions, an empty result or an
  invalid timestamp leave completion unconfirmed.
- `unknown` includes ambiguous destinations, unsupported storage, conflicting
  identity or a changed mount. Review the backup in Time Machine.

Neither a timestamp nor inclusion proves that a particular file is
recoverable. Test an isolated restore, including the latest project changes.
Time Machine can use an unencrypted disk, but anyone who obtains it can read
its contents. See [Apple's backup security guidance](https://support.apple.com/guide/mac-help/keep-your-time-machine-backup-disk-secure-mh21241/mac).
The separate development archive check still requires encryption and rejects
Time Machine volumes. Never place project files inside the backup volume.

## Verify an independently created copy

After a separately authorized backup, the archive directory must be private,
owned by the current user, mode 0700, ACL-free and contain exactly `checkout`
and `recovery`. Preserve the source trees' own metadata below that directory.
Keep the working copies quiet while the comparison runs.

```sh
./bin/mac-debloat phase1 --dry-run --verify --destination "/Volumes/Archive/Phase1"
```

Verification includes deep inspection. It checks relative names, object types,
SHA-256 contents, ownership, modes, flags, modification times, ACLs, extended
attributes including resource forks, link counts, hard-link relationships within
each tree and symbolic link targets. It does not traverse symbolic links.
Nested mounts, inaccessible items and special files block a complete match.
A hard-link group must be fully accounted for within one tree. Matching link
counts alone cannot rule out a file linked outside the archive. Absolute
symlinks and relative targets that climb above the tree are counted under
`symlinksRequiringReview`. Review those dependencies separately, even when
the link text itself matches. The check never follows a link to its target
and cannot establish that a linked resource will be available after a restore.
A second pass checks for observed changes. This is not an atomic snapshot.
The report exposes aggregate differences without file names or per-file hashes.

Read each comparison from the original toward the copy. The same fields
apply to comparisons between the archive and an isolated restore.

| Field | Meaning |
| --- | --- |
| `matchedFileContents` | Regular file paths with the same size and SHA-256 on both sides. Each hard-linked path counts separately. |
| `restrictedFlagsLost` | Entries where the original had the Darwin restricted flag and the copy did not. |
| `compressionFlagsLost` | Paired regular files that lost the Darwin compressed flag. |
| `matchedCompressionRecords` | Paired compressed files with matching stored compression headers and resource fork data. |
| `filesGainingWritePermission` | Regular files with any new owner, group or other write bit. This does not measure effective access through ACLs. |
| `maxMtimeDeltaNs` | Largest absolute modification time difference in nanoseconds among paired entries. Even one nanosecond blocks a match. |

These counts cover paired entries only. Check `missing`, `unexpected` and
`differences` even when both scans completed. An unreadable subtree makes
`complete` and `match` false. Missing required evidence in a scan record
fails verification. Identical readable content cannot clear a metadata failure.

The source inventory counts `compressedFiles`. Deep mode also reports
`hashedCompressionRecords`. It reads compression metadata from the same
open file descriptor as the logical bytes and streams large resource forks
in bounded chunks. Recompression can change `differences.compression` even
if the same logical data and compressed flag survive. A missing header,
unknown storage layout, failed read or unexpected length blocks verification.

Git runs only against the source repositories. Their complete copies, including
`.git`, are compared as data. Copied UAF artifacts must match readable
originals before independent inspection. The two restricted historical folders
require separate authorized preservation and verification. Never change their
ownership or run this checkout with sudo to clear the warnings.

`archiveComparisonPassed` covers only the two inspected trees. Even a matching
copy leaves `readyForSecurityChanges` false. Before proceeding, independently
confirm backup completeness, unlock the encrypted backup, test isolated file
restores, verify recovery of other projects and personal data, and resolve all
restricted evidence. See the [physical validation checklist](releases/v0.8.0-dev.md).

## Compare an isolated restore of both checkouts

After an independently authorized restore, use `--restored-checkouts` to
compare the two restored repositories. This option requires `--verify`.
It never copies data or executes Git or other programs from restored files.
Keep the sample outside both live trees on a different volume from the
archive. Use an absolute, canonical, ACL-free directory owned by the current
user with mode 0700 and exactly the following two entries.

| Restored directory | Content from the archive |
| --- | --- |
| `checkout` | `checkout`, including its hidden and ignored files |
| `legacy` | `recovery/tools/mac-debloat`, including Git objects and stash history |

Keep all three copies quiet. Replace both example paths.

```sh
./bin/mac-debloat phase1 --dry-run --verify \
  --destination "/Volumes/Archive/Phase1" \
  --restored-checkouts "$HOME/Phase1-Restore-Test"
```

The JSON separates source-to-archive and archive-to-sample differences.
`restoredCheckouts.comparisonPassed` requires a complete archive comparison
and both checkout matches. A matching sample cannot establish how the files
were restored, whether another machine can unlock the disk or whether the
other data is recoverable. The manual checks remain open. Physical validation
is pending. Do not run copied tools to test them on the working Mac.

### Time Machine restore observations

The [physical rehearsal](../research/security-release-plan.md#physical-time-machine-restore-rehearsal-on-26b118)
tested a Time Machine restore separately from the encrypted archive workflow
above. Use a new isolated destination for each restore. Keep the source
checkouts quiet and record their commit IDs before backup. Check the latest
snapshot after a push because remote-tracking references can change even when
the working files stay the same.

Compare the restored contents, link relationships and metadata before
attempting repairs. In the physical test the ordinary-user restore changed
Git object modes and lost ownership and restricted flags on historical data.
Even when every readable file matches by SHA-256, keep the recovery gate
closed for unreadable directories or metadata drift. The CLI does not infer
that a manual restore was tested from a Time Machine timestamp.

A separate administrator rehearsal verified the contents of both restricted
directories. The restored trees still lost restricted flags and differed in
extended attributes and timestamps. The ordinary account still cannot
enumerate them. Keep that finding separate from the CLI report and do not
grant the checkout elevated access.

### Preserve the separate link archive

The [encrypted copy rehearsal](../research/security-release-plan.md#encrypted-copy-and-isolated-link-restoration-on-26b118)
used a private main tree plus a links-only Apple Archive. Keep the original
source and copy manifests and the separate link extraction manifest with
them. They contain private names and identifiers. Do not publish them.

1. Compare the source and copy with physical traversal. Preserve the raw
   metadata, SHA-256, link targets and hard-link group membership. Repeat
   the source scan to catch changes. Never follow saved absolute links.
2. Inspect the supplement as data. Require exactly the original set of
   symbolic links, with unique relative paths, no traversal, no path below
   another link and no extra entry types. Check targets, owner, group, mode,
   flags and timestamps without converting decimal time to floating point.
3. Test only in an empty, private, non-executable destination. The physical
   trial used strict Apple Archive extraction with `-no-ignore-eperm`.
   Require independent readback. Never overlay a link archive on a live
   installation, a working checkout or the only copy of a backup.
4. Keep raw mismatches visible. A successful link-only test cannot certify
   a complete combined restore. Do not infer that another installation
   can reproduce the result under full protections.

### Cross-volume recovery rehearsal

The [physical cross-volume test](../research/security-release-plan.md#cross-volume-restore-on-26b118)
used two previously verified backup trees as inputs. The compression-preserving
copy supplied the files. A separate Apple Archive extraction supplied the
original directory and symlink metadata. Keep both until an alternative has
passed all the same checks. The earlier same-volume sample failed.

1. Unlock the archive and verify a read-only mount with ownership enabled.
   Match both input manifests to the original evidence. Check that the
   empty, private destination is on a different encrypted APFS volume with
   ownership enabled and execution, devices and set-ID behavior disabled.
2. Validate the directory and link metadata against the original manifest.
   Reject unexpected types, missing paths, traversal, normalization or case
   collisions and paths below links. Preserve absolute link text as data.
3. Copy into the new destination with compression preservation. Compare the
   entire intermediate tree. Stop on unexplained differences. Restore only
   the validated directory and link metadata within the new isolated copy.
4. Compare one complete result, then repeat after a read-only remount.
   Recheck both inputs. Keep raw observations, including changed stream IDs.
   Verify attribute digests independently of those IDs. Never drop changed
   attributes, security flags or timestamps to make a comparison pass.

The CLI performs comparisons only. The separately authorized physical
procedure grants no runtime privileges and does not certify live UAF
restoration, an external boot path or full-security compatibility.
