# Persistent UAF backup validation

This milestone is read-only with respect to macOS assets and subscriptions. It
does not provide withdrawal, live restoration, CacheDelete purging, or
authorization to perform those actions.

Schema 1 remains compatible with existing archives. The reader requires a
current-user-owned mode-0700 directory and mode-0600 regular file, rejects
symlinks, hard links, duplicate JSON keys, oversized files and incorrect
subscription identities. It verifies the archive SHA-256 and checks the file for
observable changes during the read. The checksum does not authenticate metadata
or protect against modification by the same user. On Darwin the reader and writer reject recorded extended ACLs on the parent
and file. Use a trusted private directory and do not run as root.

Publication uses an exclusive temporary file, file sync, non-overwriting hard
link, temporary-file removal and directory sync. If directory sync fails, the
destination might exist but durability has not been confirmed. Never treat a
failed save as approval to withdraw a subscription.

## Local macOS acceptance (26B118, arm64)

Run the offline suite and temporary backup probe:

    /usr/bin/python3 -m unittest discover -s tests -p test_uaf_backup.py -v
    /bin/bash test-uaf-backup-live.sh

Then select a uniquely identified existing subscription and an unused absolute
destination under a trusted current-user-owned mode-0700 directory:

    /bin/bash test-uaf-backup-live.sh SUBSCRIBER SUBSCRIPTION /absolute/private/path/backup.json

Use the actual subscriber and subscription identifiers from local read-only
inventory. Keep backup files outside the repository. The permanent path must
report native export, saved archive and independent reconstruction verified,
database stable, temporaryBackup false and executionAuthorized false.
The persisted archive is independently reconstructed and compared with the
original configuration, and account/database evidence is checked again afterward.

The permanent-path test must pass on the actual Mac. Native reconstruction is
not live restoration. No backup alone authorizes native mutations. The next
execution milestone requires owner/dependency and exact-build gating, a durable
intent journal, verified postconditions, and a separately validated recovery
path. Do not change the security profile or update macOS as part of this test.
