# Upstream research (advisory, not execution policy)

Target build: 26B118. No upstream behavior is locally verified merely by inclusion here.

## MacSpace

Pinned source: https://github.com/1architect/macspace-releases/tree/b222fdde50d1b0e6ef62cf9ce0c0d246433d921a

- Platform/Helper/HelperXPC.swift: OS code-signing requirement and connection effective UID. Adopt the architecture, not an assumption that client identity authorizes every operation.
- Platform/Helper/HelperService.swift: serialized dispatch, protocol version, compiled handlers, admin membership for mutations. Require bounded strict requests, sensitive-read authorization, explicit operation approval, replay protection and unknown-outcome handling.
- Platform/Helper/HelperInstaller.swift: SMAppService registration and health checks. Require signed installed code; never run the checkout as root.
- Platform/CacheDelete/CacheDelete.swift: query export CacheDeleteCopyItemizedPurgeableSpaceWithInfo, purge export CacheDeletePurgeSpaceWithInfoSync. Start with symbol presence only; validate ABI independently. Upstream reports 12.04 GB reclaimed on 26B5091g, not our build. Missing/empty/malformed filtered query must block any future purge; a successful query is not proof of purge scope.
- Platform/CacheDelete/SystemAssetGuard.swift: eligibility domain OS_ELIGIBILITY_DOMAIN_SIRI_MODE, observed answers 2 and 4; staging and model download checks. Unknown state blocks cleanup.
- Platform/AssetOwners/AssetOwners.swift: Speech, AssistantServices, DataDeliveryServices and UAF owner interfaces; runtime type encodings; secure archive rollback and prepared/submitted/removed/restoring/restored journal. Inspect contracts before invoking mutations.
- Modules/Siri/Privileged/UAFSubscriptionDatabase.swift and OrphanSubscriptions.swift: deleted-account subscriptions may retain assets. Absence from local account enumeration is not sufficient proof of orphanhood. Do not adopt live immutable SQLite reads or separate DB/WAL/SHM copies as consistent snapshots. Prefer native owner APIs and verified SQLite online backups.

## mac-os-debloat

Pinned source: https://github.com/OleksandrKrupko/mac-os-debloat/blob/4d2749b8eb16335a19246716afd8c6b3723fd901/debloat

- Lines 832–871: plist filename discovery and live launchctl domain parsing. Parse actual Label values, preserve unknown/error states and domain-specific overrides.
- Lines 962–1029: disable, bootout, force-kill and verification. Do not adopt unconditional SIGKILL; verify identity and dependencies, use explicit escalation policy.
- Lines 1714–1848: root-owned persistence script and periodic reapplication. Prefer narrow signed helper; do not install downloaded privileged code based on version string alone.
- Lines 1849–1873: label-set restore. Preserve per-domain tri-state overrides and report when exact rollback is unsupported.

## Integration order

1. Read-only framework symbol/contract inspection and eligibility inventory.
2. Review helper authorization design before enabling privileged execution.
3. Cross-reference upstream service catalog as advisory evidence, not an allowlist.
4. Native owner journal and dependency reconciliation.
5. Scoped cleanup only after independent build validation and recovery review.

Both projects declare MIT licensing. Verify license and third-party notices before copying code. This document contains independent summaries, not imported implementation. No privileged execution, migration, deletion or restore is authorized.
