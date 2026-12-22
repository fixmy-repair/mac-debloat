# Native evidence collector (experimental)

Do not install or execute this code as root. No privileged entry point exists.

The invoking user's recovery directory is user-controlled, even when individual
backup directories are root-owned. A root-owned directory can be renamed or
substituted by someone with write access to its parent. Ownership and mode alone
do not establish provenance. ACLs may also grant additional access.

## Boundary requirements

- Resolve the caller through an authenticated OS mechanism, not an arbitrary
  command-line UID, HOME, or unverified environment variable.
- Never accept an arbitrary absolute path or inherited directory descriptor from
  an untrusted caller as a privileged read authority.
- Establish an independently trusted recovery root or explicit administrator
  approval of a narrowly scoped source. Legacy user-controlled roots are not
  trusted merely because their children have mode 0700.
- Validate ownership, ACLs, file type, link count and identity at each boundary.
- Keep privileged acquisition separate from unprivileged JSON parsing.
- Treat exported manifests as untrusted historical claims, not proof of origin.
- Do not install setuid binaries or grant unrestricted sudo rules.

Until these requirements are implemented and reviewed, compile and test only
unprivileged primitives with synthetic fixtures. No privileged executable,
fingerprinting or restore operation is authorized.

## Fixed recovery root policy

The experimental root opener starts at / and walks Library, Application Support,
mac-debloat and recovery using root-owned, ACL-free, non-group/other-writable
directory checks. It accepts no path or inherited descriptor and creates nothing.
A missing or incompatible ancestor fails closed; do not change system directory
permissions to make it pass. This policy is not yet validated on a provisioned
installation. It does not authenticate callers, verify mount provenance or migrate
legacy backups. Existing home-directory backups remain untrusted imports.

## Provisioning boundary

The synthetic md_provision_child primitive is not an installer. Production
provisioning must use a separately authorized, fixed-path operation, with a
root-owned executable and independently validated ancestors. Effective UID zero
alone is not caller authentication. Existing objects are never repaired or
removed automatically. A failed validation after mkdirat may leave a directory
behind. Do not run the fixture executable with sudo.
