# mac-debloat

A version-aware macOS inspection, debloat planning,
dependency analysis and recovery utility.

## Development status

Version: 0.6.1-dev

The current primary CLI is read-only.
Native research utilities may expose mutation commands,
but those commands are not integrated into an authorized
execution workflow.

## Validated environment

- macOS 27.2
- Build 26B118
- Apple Silicon arm64
- APFS
- Python 3 standard library
- Objective-C native framework interoperability

Unsupported macOS builds are rejected by policy.

## Design principles

- Deny unlisted mutations.
- Preserve essential operating system infrastructure.
- Resolve dependencies before proposing removals.
- Reconcile subscription graphs against stored requirements.
- Preserve independent recovery information.
- Separate inspection, planning and execution.
- Fail closed when evidence is incomplete.
- Never assume matching filenames imply matching contents.
- Never assume logical storage equals reclaimable storage.

## Build native utilities

    ./build-native.sh

## Usage

    ./bin/mac-debloat --help
    ./bin/mac-debloat validate-policy
    ./bin/mac-debloat audit
    ./bin/mac-debloat status
    ./bin/mac-debloat plan --summary

### Subscription analysis

    ./bin/mac-debloat dependencies
    ./bin/mac-debloat reconcile --summary
    ./bin/mac-debloat simulate --summary

### Physical asset analysis

    ./bin/mac-debloat assets --summary
    ./bin/mac-debloat atomic --summary
    ./bin/mac-debloat atomic-reconcile --summary
    ./bin/mac-debloat correlate --summary

### Recovery analysis

    ./bin/mac-debloat recovery --summary
    ./bin/mac-debloat duplicates --summary
    ./bin/mac-debloat clone-plan --summary
    ./bin/mac-debloat recovery-catalog --summary
    ./bin/mac-debloat recovery-catalog --deep --summary

Deep recovery scans may read several gigabytes of data.

## Exit codes

- 0: Requested checks passed.
- 1: Execution or validation error.
- 2: Warnings, incomplete evidence or blocked authorization.

## Regression tests

    PYTHONPATH=src /usr/bin/python3 \
      -m unittest discover -s tests -v

## Security and recovery

The current utility does not authorize permanent backup
deletion or replacement.

Historical system modifications were performed separately
during controlled research on a specific macOS build.

System Integrity Protection, authenticated root and
FileVault changes affect platform security and must not
be treated as ordinary installation prerequisites.

APFS snapshots do not independently protect all Data
volume configuration and recovery information.

An independent verified backup and tested restoration
procedure are required before destructive operations.

## Privacy

Generated reports, local recovery manifests, database
backups and machine-specific evidence are excluded
from version control.


## Historical recovery planning

Run as the logged-in desktop user on a supported macOS build:

```sh
./bin/mac-debloat restore-plan --summary
./bin/mac-debloat restore-plan --deep --output reports/restore-deep.json
```

Create the output directory first and use a new filename; reports are not overwritten.
Exit status 2 is expected because restoration is intentionally blocked.

The planner reconciles historical asset manifests, checks backup and original
paths, and compares observed bundle metadata with recorded fields. Deep mode
measures current content and filesystem metadata fingerprints and compares
copies of the same original destination. It never selects a copy or authorizes
restoration or deletion.

Backup categories are inferred from directory names, not verified contents.
Non-asset backups are reported separately and are not restored by this command.
Inaccessible directories remain inspection errors; do not change ownership or
permissions or run this user-writable application as root to bypass them.

Matching fingerprints are current observations, not proof of historical integrity,
native asset compatibility, or an atomic snapshot. Preserve independent backups.
Reports may contain private local paths and should not be committed.


### Historical evidence import

Run as the ordinary account, never with sudo:

```sh
./bin/mac-debloat restore-plan --evidence /path/to/private-evidence.json --deep --summary
```

The schema-1 JSON envelope contains `schemaVersion`, `build` and `backups`.
Each backup contains a timestamped `name` and a historical `manifest` (object or list).
Only CoreSuggestions and Photos Curated Music categories are supported by this importer.
The reader limits input to 4 MiB and 1,024 mappings, rejects duplicate keys and
validates category and metadata types. Imported claims are not authenticated.
Keep reports private; they contain local paths and asset metadata.

Imported comparisons are advisory: import-only, mapping-match, mapping-conflict
or metadata-conflict. They never replace direct observations or clear inspection
errors. Deep comparisons distinguish incompatible algorithms and limit detailed
pair comparisons to 128 per destination group. This is not a global resource limit.
A missing parent is a destination conflict, unlike a missing leaf.

All restoration operations remain blocked (exit status 2). Current fingerprints
are not historical integrity proofs or atomic snapshots. No privileged collector,
transactional restoration or deletion is provided by this planner.
