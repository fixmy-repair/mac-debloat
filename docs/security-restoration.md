# Full security restoration on Apple silicon

**Hold at step 1 until recovery gaps are resolved.** This is a checklist
for a person at the Mac. The CLI cannot authorize a restart, reinstall,
policy change or erase. Save this page and the Apple instructions on
another device before taking the Mac offline. Keep evidence private.
The [printable boot rehearsal checklist](recovery-rehearsal.html) covers
the observation-only visit and return to normal startup. It works offline.

## 1. Protect the work while macOS still runs

- [ ] Record the current build, branch, HEAD, dirty work, stashes, linked
  checkouts, unpushed branches and local-only dependencies. Close writers
  once work has been saved. Take a fresh backup after the final edits.
- [ ] Read back the latest completed snapshot. Match file hashes, Git
  objects, references, reflogs, ignored files, links and recovery databases.
  Use the [Phase 1 rehearsal](phase1.md). Resolve every mismatch or record
  the specific residual risk for review. A timestamp only shows completion.
  Keep both verified inputs to the cross-volume procedure. Never redirect
  the historical absolute link or replace a live locker from an archive.
- [ ] Check other projects, app databases, personal folders, keys and
  cloud-only or externally referenced files separately. Check exclusions
  below included folders. Restore representative files to an isolated
  destination, then verify they are usable. For Photos, confirm access to
  full originals and referenced files and test a separate restored library
  on an isolated system without syncing. See
  [Apple's Photos backup guidance](https://support.apple.com/guide/photos/back-up-your-library-pht6d60d10f/mac).
  Compare local files against the backup without fetching placeholders.
  Review [iCloud Drive status](https://support.apple.com/en-gb/guide/mac-help/mchlc994344b/mac)
  separately. A matching asset ID in another library, a derivative or a
  successful database check cannot prove access to an original.
- [ ] Confirm the archive passphrase works independently of this Mac's
  keychain. Keep an unencrypted backup physically secured. Two volumes on
  one SSD share a failure risk. Preserve another verified copy of
  irreplaceable work on independent storage before risking the originals.
  Do not erase or repurpose the backup drive as an installer.
- [ ] Confirm local volume-owner administrator access, Apple Account and
  second-factor access from another device, and a FileVault recovery
  route if applicable. Keep secrets out of reports. Arrange power,
  reliable internet and a way to reach Apple Support if Recovery fails.
  Verify installer space requirements for the offered version.
- [ ] From a trusted checkout, collect the read-only observations below.
  Exit 2 means there are blockers. On an unreviewed platform run only
  compatibility. Never run the checkout as root.

```sh
./bin/mac-debloat compatibility --dry-run
./bin/mac-debloat phase1 --dry-run --deep
./bin/mac-debloat preflight --profile secure --dry-run
```

Use a fresh private directory outside the verified trees for the
[before reports](releases/v0.8.0-dev.md#comparing-security-observations).
Set `$reports` to its absolute path. These two commands write new reports.
Keep the previous set, refresh after changes and verify the new backup.

```sh
./bin/mac-debloat compatibility --output "${reports:?Set a private report directory}/security-before.json"
./bin/mac-debloat baseline --output "${reports:?Set a private report directory}/before.json"
```

## 2. Rehearse Recovery with separate approval for a restart

1. Verify that all transfers have finished. Eject the backup volumes safely
   and disconnect the SSD. Leave the backup offline during system work.
2. Shut down. Hold the power button until startup options appear. Choose
   **Options → Continue**. Authenticate locally for the intended installation.
   Follow [Apple silicon Recovery](https://support.apple.com/en-gb/guide/mac-help/mchl82829c17/27/mac/27).
3. Confirm that the correct internal installation and Data volume are
   available. Inspect the selected system in Startup Security Utility
   without applying anything. Check network access. Record the offered
   macOS version if visible. Quit Recovery and restart normally.
4. Confirm login, local work and the backup route survived. Refresh the
   before reports and backup if they changed. Stop on any uncertainty.
   APFS ownership and a populated Recovery volume cannot prove this step.

If Recovery fails, stop and seek assistance. For a firmware failure Apple
describes a separate [revive procedure](https://support.apple.com/en-us/108900)
using another Mac. Firmware **Restore** erases the Mac. No firmware action,
erase, partition change or migration is part of this rehearsal.

## 3. Repair the operating system before enforcing a broken seal

**Separate decision and approval required.** If the current seal is broken,
do not enable authenticated root against it or attempt to bless an old
snapshot. Review the [signed system volume](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web)
and the offered installation with Apple if the route is uncertain.

1. With recovery and data protection confirmed, plan Apple's
   [non-erasing reinstall](https://support.apple.com/en-us/102655) in
   Recovery. Confirm the offered version is acceptable. Select the existing
   internal system volume, never its Data sibling. Stop if the target is
   missing, an erase is proposed, space is inadequate or the offered OS
   is unexpected. A reinstall may change the build.
2. Allow installation to finish on power. After a successful login verify
   personal work and check the booted snapshot and seal independently.
   Compare the current observations with the saved report below. If the
   seal is broken, unknown or inconsistent, stop and seek Apple guidance.

## 4. Review Full Security for the repaired installation

**Separate policy approval required.** Policy is specific to each
[installed OS](https://support.apple.com/guide/security/startup-disk-security-policy-control-sec7d92dc49f/web).
Review any required third-party extensions before proceeding. In Recovery,
use **Utilities → Startup Security Utility** and select the repaired system.
Review **Security Policy → Full Security**. Apply only the approved change
to that installation, then restart. Stop on incompatible software, an
unexpected prompt or unresolved overrides. If SIP or authenticated root
remains disabled, obtain an Apple-supported procedure for that installation
before making further changes. Never clear NVRAM or change unrelated policy
as a shortcut. FileVault is a separate decision with its own key recovery plan.

## 5. Verify after each boot

```sh
./bin/mac-debloat compatibility --before "${reports:?Locate the before reports}/security-before.json" --dry-run
```

- [ ] Confirm the same physical Mac and intended OS, a new boot session,
  a read-only sealed snapshot, Full Security, SIP, authenticated root,
  Gatekeeper, kernel integrity protection, boot argument filtering and
  no unrestricted kernel extension policy. Check FileVault separately.
  Reconcile policy and running state. Obtain independent AMFI evidence.
  Unknown remains unresolved even if all other checks pass.
- [ ] On a changed build or architecture stop at compatibility until reviewed.
  On a reviewed platform rebuild trusted helpers before private API checks.
  Repeat Secure preflight and compare
  `./bin/mac-debloat baseline --before "$reports/before.json" --dry-run`.
  Check login, apps, networking, Spotlight, speech, Shortcuts, Find My,
  update availability, repositories, backups and personal data.
- [ ] Repeat after another approved normal reboot. Plan a normal update as
  a separate trial with a fresh backup. Log any regeneration or regression.
  Preserve the old evidence until the new installation and recovery work
  have been independently verified.

Restoring host security does not clear the [release gates](releases/v0.8.0-dev.md#physical-validation-required).
Repeat isolated cross-volume verification under full protections. Archive
reconstruction cannot demonstrate live daemon acceptance. No withdrawal,
live restore, purge or privileged operation belongs in this procedure.
