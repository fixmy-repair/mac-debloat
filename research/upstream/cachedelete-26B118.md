# CacheDelete local observation — 2026-12-23

User-reported terminal validation at commit 96fd3149a2dab34bb66ce207abd5b9b031719b6e, build 26B118, ordinary user. Both queries returned structured JSON at urgency 1. All-services response contained 34 services; three nonzero estimates:

- App container caches: 35,360,768 bytes
- Filesystem purgeable data: 61,214,720 bytes
- Spotlight index: 3,551,232 bytes
- MobileAsset: 0 bytes in both queries

The filtered query returned exactly com.apple.mobileassetd.cache-delete, with filterHonored=true. This is evidence of successful query interoperability, not independent ABI proof or evidence of purge filtering. No purge invoked. Estimates are not additive guarantees of reclaimed space. Prior eligibility observation was eligible; downloadsIdleVerified remains false. No cleanup authorized.

Next: compare read-only estimates across reviewed urgency levels, inspect native owner contracts and reconcile current subscription/locker inventory. Do not interpret zero at urgency 1 as absence of installed assets or proof of retention by any particular owner. Machine-specific service identifiers omitted for privacy.
