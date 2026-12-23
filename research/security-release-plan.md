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
