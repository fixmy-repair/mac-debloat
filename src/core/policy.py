import json
import re
from pathlib import Path

LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]+$")

class PolicyError(RuntimeError):
    pass

def require(condition, message):
    if not condition:
        raise PolicyError(message)

def unique_object(pairs):
    result = {}

    for key, value in pairs:
        require(key not in result, f"Duplicate JSON key: {key}")
        result[key] = value

    return result

def load_profile(file, build):
    data = json.loads(
        file.read_text(),
        object_pairs_hook=unique_object
    )

    require(
        data.get("schemaVersion") == 1,
        f"Unsupported schema: {file.name}"
    )

    require(
        build in data.get("supportedBuilds", []),
        f"Unsupported build: {file.name}"
    )

    return data

def validate_label(label):
    require(
        isinstance(label, str) and LABEL.fullmatch(label),
        f"Invalid service label: {label!r}"
    )

def validate_profiles(root, build):
    profiles = root / "profiles"

    services = load_profile(
        profiles / f"services-{build}.json", build
    )

    protected = load_profile(
        profiles / "protected-services.json", build
    )

    apps = load_profile(
        profiles / f"applications-{build}.json", build
    )

    subscriptions = load_profile(
        profiles / f"subscriptions-{build}.json", build
    )

    require(
        protected["defaultPolicy"] == "deny-unlisted-mutations",
        "Unexpected default mutation policy"
    )

    global_protected = set(
        protected["protected"]["allDomains"]
    )

    deferred = set(protected["deferred"])

    targets = set()

    for name, profile in services["profiles"].items():
        for domain, labels in profile.items():
            require(
                domain in {"gui", "user", "system"},
                f"Invalid domain: {domain}"
            )

            require(
                isinstance(labels, list),
                f"Invalid service list: {name}/{domain}"
            )

            domain_protected = set(
                protected["protected"].get(domain, [])
            )

            for label in labels:
                validate_label(label)

                require(
                    label not in global_protected,
                    f"Protected service: {label}"
                )

                require(
                    label not in domain_protected,
                    f"Protected domain service: {domain}/{label}"
                )

                require(
                    label not in deferred,
                    f"Deferred service: {label}"
                )

                key = (domain, label)

                require(
                    key not in targets,
                    f"Duplicate service target: {key}"
                )

                targets.add(key)

    removed_apps = apps["remove"]
    retained_apps = set(apps["preserve"])

    require(
        len(removed_apps) == len(set(removed_apps)),
        "Duplicate application targets"
    )

    for name in removed_apps:
        require(
            isinstance(name, str)
            and name.endswith(".app")
            and Path(name).name == name
            and "/" not in name
            and "\\" not in name,
            f"Invalid application target: {name!r}"
        )

        require(
            name not in retained_apps,
            f"Protected application: {name}"
        )

    subscription_targets = set()

    for item in subscriptions["remove"]:
        subscriber = item["subscriber"]
        subscription = item["subscription"]

        validate_label(subscriber)
        validate_label(subscription)

        require(
            subscriber not in subscriptions["protectedSubscribers"],
            f"Protected subscriber: {subscriber}"
        )

        key = (subscriber, subscription)

        require(
            key not in subscription_targets,
            f"Duplicate subscription: {key}"
        )

        subscription_targets.add(key)

    return {
        "build": build,
        "serviceTargets": len(targets),
        "applicationTargets": len(removed_apps),
        "subscriptionTargets": len(subscription_targets),
        "protectedServiceLabels": len(global_protected),
        "status": "valid"
    }
