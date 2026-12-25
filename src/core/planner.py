from core.policy import load_profile, validate_profiles

from core.profiles import PROFILES


def create_plan(root, inventory, security_profile="secure"):
    if security_profile not in PROFILES:
        raise ValueError("Unknown profile")
    build = inventory["system"]["build"]

    validation = validate_profiles(root, build)

    services = load_profile(
        root / "profiles" / f"services-{build}.json",
        build
    )

    applications = load_profile(
        root / "profiles" / f"applications-{build}.json",
        build
    )

    protected = load_profile(
        root / "profiles" / "protected-services.json",
        build
    )

    operations = []
    warnings = []

    for profile, domains in services["profiles"].items():
        for domain, labels in domains.items():
            overrides = inventory["overrides"][domain]

            for label in labels:
                current = overrides.get(label, "unset")

                operations.append({
                    "type": "service",
                    "profile": profile,
                    "domain": domain,
                    "target": label,
                    "current": current,
                    "desired": "disabled",
                    "status": (
                        "satisfied"
                        if current == "disabled"
                        else "pending"
                    )
                })

    installed = set(
        inventory["applications"]["system"]
    )

    for name in applications["remove"] if security_profile == "advanced" else ():
        operations.append({
            "type": "application",
            "target": name,
            "current": (
                "present" if name in installed
                else "absent"
            ),
            "desired": "absent",
            "status": (
                "pending" if name in installed
                else "satisfied"
            )
        })

    for name in applications["preserve"]:
        if name not in installed:
            warnings.append({
                "type": "missing-protected-application",
                "target": name
            })

    for domain, overrides in inventory["overrides"].items():
        protected_labels = set(
            protected["protected"]["allDomains"]
        )

        protected_labels.update(
            protected["protected"].get(domain, [])
        )

        for label in sorted(protected_labels):
            if overrides.get(label) == "disabled":
                warnings.append({
                    "type": "disabled-protected-service",
                    "domain": domain,
                    "target": label
                })

    campo = inventory["featureFlags"].get(
        "IntelligenceFlow/Campo"
    )

    campo_disabled = (
        isinstance(campo, dict)
        and campo.get("Enabled") is False
    )

    if security_profile == "advanced" and not campo_disabled:
        warnings.append({
            "type": "missing-feature-prerequisite",
            "target": "IntelligenceFlow/Campo",
            "requiredBeforeRemoving": "Siri AI.app"
        })

    return {
        "schemaVersion": 1,
        "build": build,
        "mode": "read-only",
        "profile": security_profile,
        "executionAuthorized": False,
        "policy": validation,
        "summary": {
            "totalOperations": len(operations),
            "satisfied": sum(
                op["status"] == "satisfied"
                for op in operations
            ),
            "pending": sum(
                op["status"] == "pending"
                for op in operations
            ),
            "warnings": len(warnings)
        },
        "operations": operations,
        "warnings": warnings,
        "notEvaluated": [
            "UAF subscriptions",
            "Asset payloads",
            "Live Mach service dependencies",
            "APFS snapshot readiness",
            "Backup integrity"
        ]
    }
