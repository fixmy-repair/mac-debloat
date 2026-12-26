"""Operation availability and release gates. Selection never conveys authority."""
import re

from subscriptions.backup import BUILD

PROFILES = ("secure", "advanced")
SECURE = {"sip": "enabled", "authenticatedRoot": "enabled", "bootedSnapshot": "present",
          "seal": "sealed", "gatekeeper": "enabled", "amfi": "enabled", "bootSecurity": "full",
          "policySIP": "enabled", "policySSV": "enabled", "kernelCTRR": "enabled",
          "bootArgumentFiltering": "enabled", "allowAllKernelExtensions": "disabled"}

# Each row documents the boundary before a handler can be considered for review.
CATALOG = {
    "backup": ("Preserve one subscription", "console account and database owner",
               "exclusive private file", "independent archive readback"),
    "subscription": ("Release an unused requirement", "protected subscribers, aliases and retained usages",
                     "verified archive and tested daemon restore", "native and database reconciliation"),
    "restore": ("Reinstate one subscription", "same owner and unchanged unrelated requirements",
                "matching withdrawn journal and archive", "daemon acceptance and exact live configuration"),
    "cachedelete": ("Estimate MobileAsset reclamation", "downloads, staging and unrelated caches",
                    "no guaranteed rollback, require verified regeneration", "isolated scope and Data free-space delta"),
    "service": ("Reduce background activity", "essential services and domain overrides",
                "exact prior launchd state", "verify service health after reboot"),
    "application": ("Reclaim protected application storage", "preserved apps, Spotlight and boot services",
                    "independent backup and Apple recovery", "sealed boot and post-update regeneration"),
}


def compatible(build, architecture):
    return build == BUILD and architecture == "arm64"


def security_blockers(status, profile):
    if profile not in PROFILES:
        raise ValueError("Unknown profile")
    if profile == "secure":
        blockers = [key for key, expected in SECURE.items() if status.get(key) != expected]
    else:
        # No reduced-security prerequisite has been validated for execution.
        known = {"sip": ("enabled", "disabled", "partial"), "authenticatedRoot": ("enabled", "disabled"),
                 "seal": ("sealed", "broken"), "bootedSnapshot": ("present", "absent"),
                 "amfi": ("enabled", "disabled"), "gatekeeper": ("enabled", "disabled"),
                 "bootSecurity": ("full", "reduced", "permissive")}
        for key in ("policySIP", "policySSV", "kernelCTRR", "bootArgumentFiltering",
                    "allowAllKernelExtensions"):
            known[key] = ("enabled", "disabled")
        blockers = [key for key, values in known.items() if status.get(key) not in values]
        if (status.get("policySIP") != status.get("sip")
                or status.get("policySSV") != status.get("authenticatedRoot")):
            blockers.append("conflicting-boot-policy")
    if status.get("fileVault") not in ("enabled", "disabled"):
        blockers.append("fileVault")
    return blockers


def compatibility(build, architecture, profile, status):
    reviewed = compatible(build, architecture)
    blockers = security_blockers(status, profile)
    if not reviewed:
        blockers.append("unreviewed-build-or-architecture")
    operations = {}
    for name, (benefit, protected, recovery, verification) in CATALOG.items():
        if name == "application" and profile != "advanced":
            continue
        operations[name] = {
            "benefit": benefit, "dependencies": protected, "recovery": recovery,
            "verification": verification, "reviewedBuild": BUILD,
            "available": ("unavailable" if not reviewed else
                          "private-backup" if name == "backup" else
                          "filtered-query-only" if name == "cachedelete" else "planning-only"),
            "security": ("ordinary user, no changes" if name == "backup" else
                         "full protections" if profile == "secure" else "execution prerequisites unvalidated"),
            "update": "revalidate before reuse", "executionAuthorized": False,
        }
    return {"build": build, "architecture": architecture, "profile": profile,
            "security": status, "reviewedPlatform": reviewed, "blockers": blockers,
            "operations": operations, "executionAuthorized": False, "releaseValidated": False}


def compare_compatibility(previous, current):
    """Untrusted drift hints. Recompute Secure requirements even for Advanced reports."""
    fields = set(SECURE) | {"fileVault"}
    for sample in (previous, current):
        if (not isinstance(sample, dict) or sample.get("reportType") != "compatibility"
                or type(sample.get("schemaVersion")) is not int or sample["schemaVersion"] != 1
                or sample.get("executionAuthorized") is not False or sample.get("releaseValidated") is not False
                or sample.get("profile") not in PROFILES
                or any(not isinstance(sample.get(key), str) or not sample[key]
                       for key in ("architecture", "build"))
                or not isinstance(sample.get("security"), dict) or set(sample["security"]) != fields
                or any(not isinstance(v, str) or not v for v in sample["security"].values())):
            raise ValueError("Incomplete compatibility evidence")
        session = sample.get("bootSessionSHA256")
        if session is not None and (not isinstance(session, str) or not re.fullmatch("[0-9a-f]{64}", session)):
            raise ValueError("Invalid boot session evidence")

    before, after = previous["security"], current["security"]
    old = set(security_blockers(before, "secure"))
    new = set(security_blockers(after, "secure"))
    first, last = previous.get("bootSessionSHA256"), current.get("bootSessionSHA256")
    return {
        "advisoryOnly": True, "revalidationRequired": True, "restorationVerified": False,
        "bootSessionChanged": first != last if first and last else None,
        "buildChanged": previous["build"] != current["build"],
        "architectureChanged": previous["architecture"] != current["architecture"],
        "profileChanged": previous["profile"] != current["profile"],
        "securityChanged": sorted(key for key in fields if before[key] != after[key]),
        "newSecureBlockers": sorted(new - old), "clearedSecureBlockers": sorted(old - new),
        "currentSecureBlockers": sorted(new),
    }
