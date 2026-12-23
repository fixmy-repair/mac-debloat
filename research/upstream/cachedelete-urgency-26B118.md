# Local urgency measurements

User-reported validation at 30a0b32dcb63683dd2f2291d5a31a373a4a4ad6c, build 26B118, 2026-12-23. Eight query responses succeeded; each filtered response contained exactly the MobileAsset service and matched the corresponding unfiltered estimate.

| Service (bytes) | 1 | 2 | 3 | 4 |
|---|---:|---:|---:|---:|
| App container caches | 35360768 | 58101760 | 58101760 | 1060851712 |
| Filesystem data | 61222912 | 67231744 | 2463019008 | 2463027200 |
| Spotlight index | 3551232 | 3551232 | 3551232 | 1905500160 |
| MobileAsset | 0 | 0 | 32346400 | 131027046 |
| Documents | 0 | 0 | 0 | 250527744 |
| AssetCache | 0 | 0 | 73728 | 73728 |
| Spotlight knowledge | 0 | 0 | 0 | 266240 |

Estimates are not guarantees of unique or reclaimed bytes. No purge was invoked. Query filtering is not proof of purge filtering. Preserve Spotlight and documents by default; no execution authorized. Machine-specific identifiers omitted.
