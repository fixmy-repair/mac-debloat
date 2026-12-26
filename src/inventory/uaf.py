import json
import plistlib
import sqlite3
from pathlib import Path

DB = Path(
    "/private/var/db/assetsubscriptiond/"
    "UAFAssetSubscriptions.db"
)

class InventoryError(RuntimeError):
    pass

def decode_archive(blob, *, max_nodes=16384):
    if blob is None:
        return None

    archive = plistlib.loads(blob)

    if "$top" not in archive:
        return archive

    return decode_keyed(archive, max_nodes=max_nodes)


def decode_keyed(archive, *, max_nodes=16384):
    if archive.get("$archiver") != "NSKeyedArchiver":
        raise InventoryError("Unsupported archive format")

    objects = archive["$objects"]

    # A shallow acyclic graph can still expand exponentially via shared UIDs.
    remaining = max_nodes

    def resolve(value, depth=0, active=frozenset()):
        nonlocal remaining
        remaining -= 1
        if remaining < 0:
            raise InventoryError("Archive expansion limit exceeded")
        if depth > 64:
            raise InventoryError("Archive depth exceeded")

        if isinstance(value, plistlib.UID):
            index = value.data

            if index == 0:
                return None

            if index >= len(objects):
                raise InventoryError("Invalid object reference")

            if index in active:
                raise InventoryError("Cyclic archive reference")

            return resolve(
                objects[index],
                depth + 1,
                active | {index}
            )

        if isinstance(value, dict):
            if "NS.keys" in value:
                keys = value["NS.keys"]
                values = value.get("NS.objects")

                if values is None or len(keys) != len(values):
                    raise InventoryError(
                        "Invalid archived dictionary"
                    )

                result = {}

                for key, item in zip(keys, values):
                    decoded_key = resolve(
                        key, depth + 1, active
                    )

                    if not isinstance(decoded_key, str):
                        raise InventoryError(
                            "Non-string dictionary key"
                        )

                    if decoded_key in result:
                        raise InventoryError(
                            "Duplicate archived dictionary key"
                        )

                    result[decoded_key] = resolve(
                        item, depth + 1, active
                    )

                return result

            if "NS.objects" in value:
                return [
                    resolve(item, depth + 1, active)
                    for item in value["NS.objects"]
                ]

            return {
                key: resolve(item, depth + 1, active)
                for key, item in value.items()
                if key != "$class"
            }

        if isinstance(value, list):
            return [
                resolve(item, depth + 1, active)
                for item in value
            ]

        if isinstance(value, bytes):
            return {"hex": value.hex()}

        return value

    return resolve(archive["$top"]["root"])

def collect_uaf(database=DB):
    connection = sqlite3.connect(
        database.as_uri() + "?mode=ro",
        uri=True,
        timeout=5
    )

    try:
        connection.execute("PRAGMA query_only = ON")
        connection.execute("BEGIN")

        integrity = [
            row[0]
            for row in connection.execute(
                "PRAGMA quick_check"
            )
        ]

        if integrity != ["ok"]:
            raise InventoryError(
                f"Database integrity failure: {integrity}"
            )

        versions = connection.execute(
            "SELECT k0 FROM DbVersion"
        ).fetchall()

        if versions != [(2,)]:
            raise InventoryError(
                f"Unsupported database version: {versions}"
            )

        subscriptions = []
        dependencies = {}
        usages = {}

        rows = connection.execute("""
            SELECT k0, k1, k2, k3, k4, k5
            FROM Subscriptions
            ORDER BY k4, k0, k1
        """)

        for subscriber, name, blob, expiration, owner, updated in rows:
            configuration = decode_archive(blob)

            if not isinstance(configuration, dict):
                raise InventoryError(
                    f"Invalid subscription: {subscriber}/{name}"
                )

            entry = {
                "subscriber": subscriber,
                "subscription": name,
                "ownerUUID": owner,
                "expiration": expiration,
                "updated": updated,
                "configuration": configuration
            }

            subscriptions.append(entry)

            asset_sets = configuration.get("assetSets") or {}

            if not isinstance(asset_sets, dict):
                raise InventoryError("Invalid asset set mapping")

            for asset_set, requirements in asset_sets.items():
                dependencies.setdefault(asset_set, []).append({
                    "subscriber": subscriber,
                    "subscription": name,
                    "ownerUUID": owner,
                    "requirements": requirements
                })

        for name, blob in connection.execute("""
            SELECT k0, k1
            FROM SystemAssetSetUsages
            ORDER BY k0
        """):
            if name in usages:
                raise InventoryError("Duplicate asset set")

            usages[name] = decode_archive(blob)

        keys = [row[0] for row in connection.execute("SELECT k0 FROM UserInformation")]
        registered = set(keys)
        if len(registered) != len(keys):
            raise InventoryError("Ambiguous user registration")
        owner_counts = {}
        for entry in subscriptions:
            owner = entry["ownerUUID"]
            owner_counts[owner] = owner_counts.get(owner, 0) + 1
        owner_evidence = {
            "distinctSubscriptionOwners": len(owner_counts),
            "distinctUserInformationKeys": len(registered),
            "ownersWithMatchingKey": sum(owner in registered for owner in owner_counts),
            "rowsWithMatchingKey": sum(count for owner, count in owner_counts.items() if owner in registered),
            "rowsWithoutMatchingKey": sum(count for owner, count in owner_counts.items() if owner not in registered),
            "accountIdentityVerified": False
        }
        return {
            "ownerEvidence": owner_evidence,
            "schemaVersion": 1,
            "databaseVersion": 2,
            "integrity": "ok",
            "subscriptionCount": len(subscriptions),
            "assetSetCount": len(usages),
            "owners": sorted({
                item["ownerUUID"]
                for item in subscriptions
            }),
            "subscriptions": subscriptions,
            "directDependencies": dependencies,
            "aggregatedUsages": usages
        }

    finally:
        connection.close()
