# Security-first release plan

Stable release target: normal Apple security protections enabled, with no requirement to disable SIP, authenticated root, AMFI, Gatekeeper or Full Security. Preserve a valid sealed system volume and support FileVault and normal software updates. These are acceptance targets, not verified capabilities.

1. Finish minimal native UAF backup/recovery and targeted CacheDelete reclamation. Keep mutations disabled until verified and explicitly authorized.
2. Record disk allocation/free space, memory pressure, idle CPU, service state and asset regeneration baselines on 26B118.
3. Verify independent recovery backups and a bootable Apple-sealed system before changing security settings. Existing physical system-app removals are incompatible with an intact original seal; do not blindly enable authenticated root on the modified volume.
4. Restore a valid Apple system volume using supported recovery procedures as needed, then restore normal security policy. Verify boot and essential functionality.
5. Repeat native contract checks and functional tests with security enabled. Treat unsupported operations as unavailable, not as reasons to weaken security.
6. Test an OS update, revalidate exact build-specific native contracts before mutation, measure regeneration and repeat performance measurements.
7. Publish supported build/security matrix and measured outcomes. No stable release until security and recovery gates pass.

Protected system application removal is outside the default secure profile. Never automatically disable security or modify the sealed system volume. Private API compatibility is build-specific; unknown builds fail closed. No update or security-setting changes are authorized by this document.

## Advanced reduced-security profile

Retain an explicitly opt-in advanced profile for operations that require reduced security, including protected system application removal and system-volume modifications. The secure profile remains the default and must independently satisfy the stable release gates. Advanced operations must declare their exact security prerequisites, build compatibility, expected impact, recovery requirements and update implications. Never silently weaken protections or automatically fall back to advanced mode. Require explicit operation-specific authorization and verified recovery prerequisites; unknown builds fail closed. Report advanced compatibility separately and document how to return to a valid sealed system and normal security policy. This profile currently enables planning only.

## Implementation and acceptance checklist for both profiles

- [x] Shared operation catalog: exact build, required security state, protected dependencies, expected benefit, reversibility, recovery prerequisites and verification.
- [ ] Read-only security status: SIP (including partial configuration), authenticated root, actual booted snapshot/seal, boot security, AMFI, Gatekeeper and FileVault. Unknown is not equivalent to disabled or enabled.
- [x] Explicit secure/advanced selection in CLI and plans; secure by default. Advanced selection alone does not authorize mutation.
- [ ] Per-operation prerequisite checks: require only the security changes actually demonstrated necessary; never change security settings automatically.
- [ ] Shared native backup, restoration, journal and CacheDelete implementation; no duplicated execution engines.
- [ ] Advanced protected app removal and system-volume operations: validate dependencies, backup, rollback, bootability and post-update regeneration; preserve essential services.
- [ ] Test current reduced-security 26B118 environment before restoring normal security; record baseline and advanced results.
- [ ] Verify a supported recovery route to a valid sealed Apple system, then test secure profile on the same build if available.
- [ ] Test normal software updates in secure mode and separately document/test advanced update and recovery behavior; revalidate native contracts on new builds before execution.
- [x] Regression tests for default secure selection, explicit advanced authorization, unknown build/security state, insufficient prerequisites, failed backup, interrupted operation and recovery.
- [ ] Measure both profiles separately: actual free-space delta, allocated bytes, idle CPU, memory pressure, service counts, essential functionality and regeneration after reboot/update.
- [x] Publish a per-build, per-profile operation support matrix, known limitations and recovery instructions. Mark unsupported or untested operations explicitly.

Release gate: secure profile must pass its full acceptance suite independently. Advanced profile must pass its own safety and recovery suite before being advertised as supported; unfinished advanced operations remain unavailable. Neither profile may silently downgrade security or bypass build gates. Existing advanced functionality is retained for review and validation, not discarded merely because it cannot run with full security.

See the [operation matrix and recovery procedure](../docs/releases/v0.8.0-dev.md).
Open checklist items include partial implementations that still need physical
validation. The CLI can read the configured boot policy. Positive AMFI
attestation and a physical Full Security boot remain open.

## Implementation log

- Integrated the four stacked PR #5 commits locally on the PR #4 branch. On
  arm64 26B118 the temporary and permanent paths passed independent readback,
  native reconstruction, account and database stability checks. One preserved
  speech subscription was backed up outside the repository. No live restoration.
  Native inventory matched 54 rows over 40 queries. All eight allowlisted
  targets were absent, so withdrawal testing requires a different fixture Mac.
  Local Python suite passed 117 tests after correcting the Darwin temporary path
  assertion. Native evidence fixtures passed under UBSan.
- Added a shared operation catalog, explicit profile selection and a read-only
  security and build report. Secure plans exclude protected app removal.
  Unprivileged boot policy and positive AMFI evidence remain unknown. Current
  reduced-security 26B118 sample (2026-12-25 UTC) saw 265 bundles, 1,942,417,408
  allocated bytes, 33,063,804,928 Data bytes available, 54 subscriptions, 488
  user jobs, 76.93% CPU idle, 7557M physical memory used and pressure level 1.
  This was a working machine, not a controlled idle or stock benchmark.
  The booted snapshot reported a broken seal. No policy changes performed.
- Transaction preparation, exclusive journal, full native comparison, dependency
  projection, paired withdrawal/restore state machine and restart reconciliation
  implemented. Submission and receipt handling tested with fixtures only. No
  live transport. Blocked by absent targets, unverified completion semantics,
  independent recovery and daemon acceptance evidence. Never automatically replay.
- Consolidated read-only preflight passed the 16 encoding checks and native
  inventory comparisons on 26B118. Correlation reported 295 unmatched selectors,
  16 identity-unresolved bundles and nine unmatched bundles. These block cleanup.
  Eight paired CacheDelete queries agreed on MobileAsset estimates of 0, 0,
  25,238,297 and 116,744,579 bytes at urgencies 1 through 4. Eligibility was
  positive. Download idleness, purge ABI, isolation and regeneration remain
  unverified. No purge request was sent.
- Added advisory baseline comparisons, dry-run CLI checks and console account
  gates for legacy planning. Two same-boot baseline captures agreed on the
  subscription and bundle sets. No reboot, OS update or security restoration.
  144 Python fixtures and three eligibility fixtures passed. Apple Clang UBSan
  and Homebrew LLVM 22.1.8 ASan plus UBSan passed. Apple Clang ASan timed out
  before fixture setup. Remote PR #4 run 51456263674 did not acquire a runner.
- Final two-profile checks repeated the 16 contracts, 54 subscriptions and
  21 aggregated usage comparisons. Secure planned zero protected applications,
  Advanced listed 30. Both preflights returned blocked as intended. The
  permanent archive passed a later CLI readback, and withdrawal of its
  unapproved target was rejected without a journal write.
- GitHub recorded #5 as merged into the development branch at `83ade32`.
  PR #4 run 51865758918 also exhausted hosted runner acquisition before any
  tests started. Move automatic fixtures to macOS 26 arm64 and allow manual
  retries on macOS 15 arm64 or Intel. Keep the same test steps and sanitizer
  requirements on each image. Hosted runs do not change the supported build.

- Added the unprivileged structured System Information probe. The development
  Mac reports Permissive Security, disabled kernel CTRR and boot argument
  filtering, and permission for all kernel extensions. SIP and signed system
  volume policy agree with the disabled settings. The actual seal is broken.
- Implemented [Phase 1 rehearsal](../docs/phase1.md). The local deep scan
  hashed 9,540 accessible files in the recovery tree, found the older stash,
  passed both source Git checks and four historical database checks, and
  reconstructed one subscription. Two restricted directories remain unreadable.
  No Time Machine destination or independent external copy was verified.
  External comparison has fixture coverage only. Physical SSD validation,
  backup unlock and isolated restores remain outstanding.
- Added read-only `subscription-history` with stable owner and snapshot checks,
  bounded keyed archive expansion, native reconstruction and comparison against
  live rows when present. On 26B118, four snapshots yielded 8, 7, 5 and 2
  matching observations. All eight reviewed pairs were covered, none present
  live, expired or conflicting at inspection. Source builds and daemon
  acceptance remain unverified. No backup envelopes were created.
- Added Phase 1 APFS topology checks and a destination identity recheck in
  both modes. Fixtures reject backup roles, incomplete encryption, conflicting
  IDs, volume replacement and ambiguous Time Machine selection. Confirm the
  actual external volume and configured Time Machine response formats when
  hardware is available. No external media was required for the fixtures.
- Live preflight caught an atomic locker with 39,296 expanded archive nodes.
  Keep the 16,384-node subscription bound and use a separate 262,144-node
  atomic state bound. Added regression coverage for both limits. Both profiles
  again checked 16 native contracts, 54 subscriptions and 21 usage collections.
  Neither preflight authorized execution.
- Added `compatibility --before` to compare boot session hints, platform,
  profile and Secure requirements across an independently approved reboot
  or update. Unknown builds stay diagnostics-only. Two in-memory samples
  agreed on the current boot and security state. Physical reboot, a sealed
  system, positive AMFI evidence and normal update testing remain open.
- Strengthened Phase 1 Git and link checks. Both local object stores passed,
  including the older checkout with one stash. The readable recovery tree
  accounted for all 87 observed hard-link groups. One absolute symlink to a
  system location needs independent review. Its target was not followed.
  Both restricted directories remain unverified.
- Added an optional Phase 1 comparison for independently restored development
  and legacy checkouts. Fixtures cover Git stash differences, overlapping
  paths, shared files, concurrent edits, incomplete archive data and privacy.
  Git runs only on the source repositories. Physical restore testing
  and independent confirmation of restore provenance remain open.
- On physical external APFS storage, confirmed that the Time Machine backup
  role, configured destination and active first transfer can be correlated
  without elevated privileges. Phase 1 now reports progress separately from
  a completed-backup timestamp. No archive files were added to the Time
  Machine volume. A completed backup, independent encrypted archive and
  isolated restores still require verification.
- Bound fixture receipts to the exact persisted intent, operation, transaction
  and build. Recheck the backup and journal before reporting a result or
  crossing a simulated submission boundary. Tests cover replacement during
  dry-run inspection, late edits, wrong receipts and recovery without replay.
  No live transport or trusted daemon receipt source is installed.
- Physical Phase 1 update on 26B118. The first Time Machine snapshot captured
  the branch at `e6ea8dd`, before two later commits. An incremental backup
  captured `edc55dd`. For that snapshot, SHA-256 contents matched all 430
  readable checkout files and 9,540 readable recovery files, including the
  older repository, its stash reference and reflog, four historical databases
  and one saved subscription. All four database copies also passed structural
  and owner checks. Both source scans were stable during comparison.
  The mounted read-only snapshot differed in ACLs, extended attributes and
  modification times. Two restricted directories remained unreadable on
  both sides. The backup is unencrypted. Content comparison alone cannot
  verify metadata after restore, restricted data, daemon recovery or overall
  recoverability. A separate private archive and isolated restores remain open.

### Physical Time Machine restore rehearsal on 26B118

At `0fd87c4`, refreshed the Time Machine backup after pushing the branch.
Used the ordinary console account and `tmutil restore` against the mounted
read-only snapshot. Restored into new directories on a temporary encrypted
APFS image with ownership enabled and `noexec,nosuid,nodev,nobrowse`.
Neither checkout was replaced. No code or Git commands ran from restored
files. Released the snapshot view, detached the test image and removed the
temporary workspace after comparison.

| Check | Observed result |
| --- | --- |
| Active checkout | 434 of 434 regular file contents matched, including local and remote branch references |
| Readable recovery data | 9,540 of 9,540 regular file contents matched by SHA-256, including the 942-file legacy checkout, stash reference and reflog |
| Links | 87 hard-link groups and 133 symlink targets preserved. One absolute historical locker target is absent from the active system. The adjacent historical locker matched across the source, snapshot and restore. No link was rewritten. |
| Subscription data | Four restored databases passed structure and ownership checks. One saved subscription and 22 historical records across eight targets reconstructed. No live restoration was attempted. |
| Time Machine checksums | Both repositories and all 15 readable top-level recovery items passed individually. The whole recovery tree returned status 255 with enumeration error 257 on both restricted directories. Their entries retained root ownership and mode 0700 in the snapshot. Contents remain unverified. |
| Git metadata | 265 active and 750 legacy Git objects changed from 0444 to 0644. Reapplying the snapshot modes only to disposable copies restored the modes. Modification times still differed from the live sources. |
| Recovery metadata | 16,946 owner, 16,934 group, 16,770 restricted-flag, 752 mode and 2,534 modification-time differences. ACLs and extended attributes matched across the readable entries. No protected flags or owners were changed on the Mac. |

At this stage the two unreadable directories still needed an authorized
comparison and restore test. The unencrypted Time Machine volume
cannot satisfy the separate encrypted archive requirement. Retest ownership,
flags and timestamps before relying on a metadata-preserving restore. The
internal APFS container has a Recovery volume. Its presence does not prove
that Recovery boots. The broken seal, permissive boot policy and unknown AMFI
state remain unresolved. No system security settings changed.

### Restricted directory restore rehearsal on 26B118

At `dcc1511`, a separately authorized administrator check covered both
restricted directories using a later read-only Time Machine snapshot.
Both passed `tmutil verifychecksums`. Restored each to a fresh disposable
encrypted APFS image with ownership enabled and execution disabled. Rechecked
the source and the isolated copies with the image mounted read-only. No
repository code ran as root. The test image and snapshot view were released.

| Source compared with restore | First tree | Second tree |
| --- | ---: | ---: |
| Regular files matching by SHA-256, also matched in snapshot | 762 of 762 | 6 of 6 |
| Entries including directories | 780 | 10 |
| Lost restricted flags | 778 | 8 |
| Entries gaining an extended attribute | 1 | 1 |
| Changed modification times | 16 | 4 |
| Largest absolute time difference | 59 ns | 45 ns |

Types, structure, ownership, modes and restored ACL digests matched the
source. Restricted flags survived in the snapshot but were lost on restore.
The timestamp differences were already present in the snapshot. The extra
attributes have not been identified. No changes were made to the originals
or to system security. The ordinary account still reports two permission
errors. Keep those errors visible. These results cover different snapshots
and cannot establish one complete restore.

Phase 1 comparisons now report content matches, lost restricted flags,
write permission gains and maximum timestamp drift independently. Missing
evidence, unreadable entries and metadata differences still block a match.

### Clean source and release checks

All four hosted runs passed at `dcc1511` on macOS 26 Apple silicon
(automatic and manual), macOS 15 Apple silicon and macOS 15 Intel. Each ran
198 Python tests, three eligibility tests, syntax checks and native sanitizer
fixtures. On arm64 26B118, extracted a fresh Git archive of that revision
without Git metadata or built helpers. Help, the five native builds and
policy validation passed. Secure by default and explicit Advanced each
checked 16 contracts, 54 subscriptions and 21 usage collections. Compatibility
and preflight returned exit 2 in both profiles with execution disabled.
The dry runs left all built and tracked files unchanged.

**Recovery and release remain blocked.** Next steps in order of dependency

1. Preserve the existing Time Machine copy. Verify a separate encrypted
   archive and independent unlock. Confirm coverage of personal data and
   other work. Two volumes on one SSD share a failure risk.
2. Repeat the entire isolated restore from a single consistent backup.
   Compare metadata at source, backup and restore before any repairs. Account
   for the extra attributes and absent historical locker. Require exact
   evidence for owners, ACLs, flags, modes, link relationships and times.
3. Independently verify a bootable recovery route. Secure still needs a
   sealed installation, Full Security, positive AMFI evidence, essential
   function tests, reboot and a normal update. No changes are authorized here.
4. Keep daemon operations and purges unavailable pending isolated validation
   of an eligible target, live restoration, interruption handling, scope and
   regeneration. Reconstructed archives establish no daemon acceptance.
5. Confirm licensing and distribution terms before publishing. Keep PR #4
   in draft until the remaining support and recovery claims are reviewed.

### Encrypted copy and isolated link restoration on 26B118

Kept Time Machine intact. Added an encrypted, role-free APFS volume with a
50 GB quota in the same container. Confirmed a locked state and a successful
passphrase unlock. The first mount ignored owners. Verified the second mount
with ownership enabled and execution, devices and set-ID behavior disabled.
This was temporary. Recheck after each unlock. The original Time Machine
volume remains unencrypted. Both copies depend on the same SSD.

The first experiment copied both repositories into a disposable encrypted
image. After a read-only remount, all 452 active and 942 legacy files matched
with exact observed metadata using `ditto`. A separate fixture showed that
recursive `cp` split hard links and that `ditto` changed a symlink time.
Do not generalize the repository result to protected recovery data.

With separate local administrator approval, used Apple tools in a new private
directory on the encrypted volume. Scanned the source with physical traversal
and no mount crossing, copied with `ditto`, then scanned both sides. The source
manifest stayed identical. No project code ran as root.

| Measurement | Outcome |
| --- | --- |
| Complete historical source | 19,138 entries including the two restricted directories. No paths missing or added. |
| Regular files | 10,308 SHA-256 matches. All 87 hard-link groups retained their membership. |
| Metadata | All owners, groups, modes, ACL digests and non-link modification times matched. |
| Extended attributes | All digest bodies matched. Keep 5,889 raw suffix differences on compressed files visible. A resource fork fixture showed equal bytes and digest bodies with different numeric suffixes. Changing the bytes changed the digest. This observation does not authorize ignoring a raw mismatch. |
| Symlinks in the main copy | All 133 target strings matched. All 133 modification times changed and three restricted flags were lost. |
| Separate Apple Archive | Read back exactly 133 links with original targets, owners, groups, modes, flags and integer nanosecond times. A strict extraction into another empty private directory preserved all those fields, including the three restricted flags. No existing files were replaced. |

Comparing the main copy plus the separately restored link records in memory
left only the raw extended attribute suffix differences. Preserve both
manifests, the link supplement and the isolated test evidence together. The
main copy still contains the link differences. At this point a complete
combined restore was still pending. Keep the ordinary-user access failures
and raw comparisons blocking.

### Historical locker reconciliation

Found a separate saved configuration under a historical snapshot whose
filename did not encode the asset set. Its SHA-256 and the sibling locker's
SHA-256 matched both inventories. The absolute link identifies the same
instance as the saved configuration and downloaded locker. All three
references, the domain, asset set, catalog, build hints and configured entry
agree. The current system reconciles all 19 active references but uses a
different instance and selector set for this asset. Preserve the original
text. Do not redirect it to the active file.

Deep Phase 1 now reports this historical consistency separately from
provenance. The physical scan found one consistent pair and two inaccessible
directories. The historical paths include writable ancestors. Matching
contents and historical build hints cannot prove original ownership,
compatibility or live daemon acceptance. External link review, complete
combined recovery, independent boot verification and Secure validation
remain open. Neither profile may use these results as execution authority.

### Complete Apple Archive trial on 26B118

Copied the active checkout at `42d42b9` and the legacy repository into the
encrypted volume. Restored both into a disposable encrypted image, remounted
read-only, and checked all 468 active and 942 legacy regular files. All
observed metadata matched, including Git object modes and modification
times. Verified the active branch reference and the legacy stash reference
and reflog as data. Only the source repositories ran Git.

Rechecked the historical source against its original manifest and captured
the entire folder with Apple Archive. Used a new private directory and
explicitly disabled ignoring permission errors during extraction. The
original manifest was stable before and after the test.

| Complete isolated restore | Evidence |
| --- | --- |
| Contents and structure | 19,138 entries, all 10,308 SHA-256 hashes, 87 hard-link groups and 133 symlinks matched |
| Permissions and times | Owners, groups, modes, ACL digests, restricted flags and all modification times matched |
| Compression | 111 regular files lost the compressed flag. All 6,244 originally compressed files had different compression-inclusive attribute digests. |
| Other extended attributes | The two complete `mtree -D` reports matched exactly. Keep the default compression-inclusive comparison as well. |

Synthetic tests in a disposable APFS image reproduced differences after
recompression. A compression-preserving copy retained the original digest
bodies across four tested compression algorithms. In the same fixture,
restoring directory and link metadata into that new copy preserved both
the timestamps and the original compression. Never apply a metadata
overlay to a live path, the original archive or a previous test result.

### Combined SSD-only test on 26B118

Rechecked the two SSD inputs against the saved manifests. An initial path
filter stopped on three literal colons before extraction. Tested that case
with disposable files, then checked all 8,697 directory paths and 133 link
paths and types against the original manifest, including normalization,
collisions and link ancestors. A fresh private sample used the first SSD
copy for file contents and the Apple Archive extraction for directory and
link metadata. Both SSD input manifests matched again after the comparison.

**Reject the combined sample.** Its file hashes, compression flags,
attribute digest bodies, ACLs, owners, groups, modes, timestamps, hard-link
groups and symlink records matched. Numeric attribute suffixes still
differed on 5,889 files. More importantly, 9,209 regular files lost the
restricted flag, including all 6,244 compressed files. The same-volume
result differs from the cross-volume trial. The specific cause remains
unconfirmed. Do not reapply flags on the live Mac or relax verification.

Preserve the standalone Apple Archive, its isolated extraction, the
compression-preserving copy, the supplemental links and all raw evidence.
The standalone extraction retained the restricted flags but still differs
in compression. Next compare a fresh restore across volume boundaries on an
isolated system, with an intermediate scan before restoring any directory
or link metadata. Check storage representation and security flags separately.
Do not accept a union of successful fields from different trees.

At `c278e16`, automatic macOS 26 and both manual macOS 15 runs passed
202 Python tests, three eligibility tests, syntax checks and native ASan
and UBSan fixtures. Two manual macOS 26 attempts failed to acquire a
hosted runner. No test steps ran in those attempts. Local follow-up
validation passed 211 Python tests, three eligibility tests, syntax
checks, Apple Clang UBSan and Homebrew LLVM ASan plus UBSan fixtures.

### Hosted CI availability at `493a5cc`

Both macOS 15 runs passed 211 Python tests, three eligibility tests,
syntax checks and the native ASan and UBSan fixtures. The automatic
macOS 26 run exhausted hosted runner acquisition after 15 minutes with
no steps started. Two manual macOS 26 runs on the preceding revision
had the same allocation failure. Use macOS 15 Apple silicon as the
automatic runner. Keep macOS 26 and macOS 15 Intel available manually.
No test step, sanitizer, build gate or runtime support claim changed.

### Cross-volume restore on 26B118

After pushing `493a5cc`, unlocked the encrypted SSD archive and mounted it
read-only. Both historical input trees matched the previously recorded
manifests. The destination was a fresh encrypted APFS disk image on internal
storage, mounted with ownership enabled and `nodev,noexec,nosuid,nobrowse`.
The test used Apple tools with local administrator authentication. No project
code ran as root. No system security or original file settings changed.

Validated the set of 8,697 directories and 133 links from the standalone
extraction against the original manifest. Copied the compression-preserving
tree across volumes using `ditto` with compression, ACL, resource fork and
extended attribute preservation. Scanned the intermediate result before
using Apple Archive to restore only the verified directories and links in
the isolated tree. Permission errors were fatal. Scanned again, then detached
and remounted the image read-only for a third scan.

| Field | Before directory and link pass | After pass | Read-only remount |
| --- | ---: | ---: | ---: |
| Paths present, none extra | 19,138 | 19,138 | 19,138 |
| Regular file SHA-256 matches | 10,308 | 10,308 | 10,308 |
| Hard-link groups preserved | 87 | 87 | 87 |
| Compressed files | 6,244 | 6,244 | 6,244 |
| Restricted flags retained | 17,553 | 17,556 | 17,556 |
| Symlink records matching all fields | 0 | 133 | 133 |
| Modification time differences | 133 | 0 | 0 |
| Extended attribute digest changes | 0 | 0 | 0 |
| Numeric stream ID differences | 5,889 | 5,889 | 5,889 |

All three intermediate flag differences were on links. The final and
remounted manifests were byte-identical. Ownership, modes, ACLs and
non-compression attribute checks matched. Both SSD input manifests matched
again after the trial. Removed the disposable image and relocked the archive.

All 5,889 changed numeric suffixes occurred on compressed files. Apple's
[`mtree` writer](https://github.com/apple-oss-distributions/file_cmds/blob/main/mtree/create.c#L393-L400)
records an attribute digest and a separate stream identifier. Its
[ordinary comparison](https://github.com/apple-oss-distributions/file_cmds/blob/main/mtree/compare.c#L581-L599)
checks the digest. In a separate cross-volume resource fork fixture the
installed tool returned 0 for identical bytes with different IDs and 2
after a same-length byte change. Retain the ID differences in the record.
They do not indicate changed attribute content in this trial.

**The final tree preserved both compression and restricted flags.** The
same-volume sample remains rejected. This trial used a disposable volume
on the same reduced-security Mac. It does not prove the cause of the
same-volume loss, a full-security restore, live daemon acceptance or
bootability. Repeat on a sealed installation and check other projects and
personal data independently. Keep both backup inputs and the historical
link review requirement.

Deep Phase 1 scans now hash the compression header and stream stored
resource fork bytes separately from logical contents. The ordinary-user
scan read all 6,244 compression records among 9,540 accessible files.
Two permission errors still block the complete scan. Tests cover equal
logical data with different compression, missing evidence, short or changed
forks and separate stream IDs. No automatic recovery authorization was added.

### Recovery access before full security restoration

At `8d57b28`, macOS 15 Apple silicon and Intel each passed 217 Python
tests, three eligibility tests, syntax checks and ASan and UBSan fixtures.
The follow-up Phase 1 checks passed 222 Python tests locally along with
the eligibility, syntax and sanitizer checks. The reviewed development
host remained on 26B118 with reduced protections.

The console account matched an APFS volume owner on System and Data.
Both mounts identified the same populated Recovery volume. The mapping
remained stable across the deep scan. Recovery startup and authentication
remain untested. Two directories still deny ordinary-user enumeration.
Historical locker provenance and live restoration remain unresolved.
Both profiles kept execution disabled. Private before reports confirmed
the same boot session and no subscription or bundle set drift.

A scoped Time Machine readback and isolated restore outside the checkout
passed for sampled files after a read-only remount. Some included parent
folders had excluded descendants. Active writes also prevented a stable
comparison. Neither the samples nor a successful copy of the backed-up
subset prove full personal data coverage. Keep details and paths private.

Follow the [restoration checklist](../docs/security-restoration.md).
Settle application-specific backups, local-only work, independent access
and a fallback first. Then rehearse Recovery without changing policy.
Review repair of the broken seal separately from restoring Full Security.
Repeat the cross-volume test on a sealed host. No live mutation or release
is authorized by these checks.

### Backup coverage before the Recovery boot rehearsal

After pushing `dd3da7f`, a new Time Machine readback matched the checkout,
legacy repository, stash, readable recovery data and compression records.
The two elevated-only paths and historical link remain separate checks.
In a wider scoped scan all inspected Git file hashes and link targets
matched. Some working files changed. Refresh and compare those files
again once writers have stopped. Keep private paths outside this repository.

The earlier encrypted supplement still matched the stored receipt and
covered the known excluded development files. A second authorized private
copy covered additional library packages outside the main personal folder.
Their files and checked metadata matched in an isolated restore after a
read-only remount. Database structure checks passed on disposable copies.
The source and backup remained stable and the SSD archive was relocked.

Local cloud folder hashes matched in the inspected scope with downloads
suppressed. Original media availability remains unresolved. Keep cloud
access, excluded files, linked external sources and independent storage
as distinct checks. No app was used to import, sync or restore this data.
Use the [offline checklist](../docs/recovery-rehearsal.html) only after
resolving the outstanding data risks and confirming a restart with the
operator. No Recovery startup, authentication or policy change was tested.
