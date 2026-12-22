import json
import subprocess

class DependencyError(RuntimeError):
    pass

def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    )

def resolve_alias(root, build, alias, value):
    if not isinstance(alias, str) or not alias:
        raise DependencyError("Invalid alias name")

    if not isinstance(value, str) or not value:
        raise DependencyError("Invalid alias value")

    binary = root / "bin" / "resolve-alias"

    result = subprocess.run(
        [str(binary), alias, value],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        raise DependencyError(
            f"Cannot resolve {alias}/{value}: "
            f"exit={result.returncode}; "
            f"{result.stderr.strip()}"
        )

    data = json.loads(result.stdout)

    if (
        data.get("schemaVersion") != 1
        or data.get("build") != build
        or data.get("alias") != alias
        or data.get("value") != value
    ):
        raise DependencyError(
            f"Unexpected resolver response: {alias}/{value}"
        )

    asset_sets = data.get("assetSets")

    if not isinstance(asset_sets, dict) or not asset_sets:
        raise DependencyError(
            f"Empty or invalid alias resolution: {alias}/{value}"
        )

    return asset_sets

def build_dependency_graph(root, build, inventory):
    graph = {}
    cache = {}
    subscription_keys = set()

    direct_edges = 0
    alias_edges = 0

    def add_edge(asset_set, requirements, entry, source):
        if not isinstance(asset_set, str) or not asset_set:
            raise DependencyError("Invalid asset set identifier")

        if not isinstance(requirements, dict):
            raise DependencyError(
                f"Invalid requirements for {asset_set}"
            )

        graph.setdefault(asset_set, []).append({
            "subscriber": entry["subscriber"],
            "subscription": entry["subscription"],
            "ownerUUID": entry["ownerUUID"],
            "requirements": requirements,
            "source": source
        })

    for entry in inventory["subscriptions"]:
        identity = (
            entry["ownerUUID"],
            entry["subscriber"],
            entry["subscription"]
        )

        if identity in subscription_keys:
            raise DependencyError(
                f"Duplicate subscription identity: {identity}"
            )

        subscription_keys.add(identity)

        configuration = entry["configuration"]

        if not isinstance(configuration, dict):
            raise DependencyError(
                f"Invalid configuration: {identity}"
            )

        direct = configuration.get("assetSets")
        aliases = configuration.get("usageAliases")

        if direct is None:
            direct = {}

        if aliases is None:
            aliases = {}

        if not isinstance(direct, dict):
            raise DependencyError(
                f"Invalid direct asset mapping: {identity}"
            )

        if not isinstance(aliases, dict):
            raise DependencyError(
                f"Invalid usage alias mapping: {identity}"
            )

        for asset_set, requirements in direct.items():
            add_edge(
                asset_set,
                requirements,
                entry,
                {"type": "direct"}
            )

            direct_edges += 1

        for alias, value in aliases.items():
            if not isinstance(alias, str):
                raise DependencyError("Invalid alias name")

            if not isinstance(value, str):
                raise DependencyError(
                    f"Unsupported alias value: {alias}"
                )

            key = (alias, value)

            if key not in cache:
                cache[key] = resolve_alias(
                    root, build, alias, value
                )

            for asset_set, requirements in cache[key].items():
                add_edge(
                    asset_set,
                    requirements,
                    entry,
                    {
                        "type": "alias",
                        "alias": alias,
                        "value": value
                    }
                )

                alias_edges += 1

    return {
        "schemaVersion": 1,
        "build": build,
        "summary": {
            "subscriptions": len(subscription_keys),
            "uniqueAliasesResolved": len(cache),
            "assetSets": len(graph),
            "directEdges": direct_edges,
            "aliasEdges": alias_edges,
            "totalEdges": direct_edges + alias_edges
        },
        "assetSets": graph,
        "resolvedAliases": [
            {
                "alias": alias,
                "value": value,
                "assetSets": assets
            }
            for (alias, value), assets in sorted(cache.items())
        ]
    }
