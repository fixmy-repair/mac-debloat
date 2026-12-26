# Changelog

## 0.8.0-dev

- Integrate independently reconstructed, non-overwriting subscription backups.
- Add profile-aware planning, security and compatibility diagnostics, baseline
  comparisons and read-only native preflight.
- Add a private transaction journal, restart inspection, and fixture coverage
  for interrupted withdrawal and restoration.
- Report strictly scoped MobileAsset estimates. Live mutations remain disabled.
- Document pending physical validation and independent recovery requirements.
- Check historical UAF coverage, boot policy and post-update security drift.
- Rehearse Phase 1 backups, validate archive media and Git dependencies,
  compare isolated checkout restores and distinguish Time Machine transfer
  progress from completed-backup evidence.
- Separate file content matches from restricted flag loss, write permission
  gains and timestamp drift. Reject incomplete Phase 1 comparison records.
- Check historical locker links against saved configurations and sibling
  files without resolving them against the live system. Test an isolated
  symlink archive round trip with nanosecond timestamps.
- Verify stored compression data in deep scans. Report recompression,
  compression flag loss and restricted flag loss separately. Document the
  isolated cross-volume restore and read-only remount.

## 0.6.1-dev

- Correct recovery catalog error propagation.
- Distinguish incomplete inspection from authorization.
- Add ten dedicated recovery regression tests.
- Establish local version control.
- Document supported builds and recovery limitations.
- 46 passing regression tests.

## 0.6.0-dev

- Recovery directory inventory.
- SHA-256 asset content fingerprinting.
- Duplicate bundle detection.
- File-level APFS clone planning.
- Allocated storage analysis.
- Consolidated recovery catalog.
- Native Darwin extended attribute inspection.
- Native APFS clone fixture tests.
- ACL preservation using CLONE_ACL.
- Historical subscription simulation validation.

## 0.5.0-dev

- Physical MobileAsset inventory.
- Atomic configuration and locker inspection.
- Validated latest locker references.
- Atomic instance reconciliation.
- Physical and atomic asset correlation.

## 0.4.0-dev

- Native usage alias resolution.
- Subscription dependency graph.
- Dependency reconciliation.
- Subscription removal simulation.
- Protected asset requirement validation.

## Earlier development

- Build-specific service policy.
- System application policy.
- Protected service policy.
- System and subscription inventory.
- Read-only configuration planning.
