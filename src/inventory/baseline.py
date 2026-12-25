"""Point-in-time observations for before/after comparisons, never a savings claim."""
import hashlib
import os
import re

from assets.inventory import collect_assets
from inventory.security import observe
from subscriptions.dependencies import canonical
from subscriptions.verified import owned_inventory


def baseline():
    assets = collect_assets()
    if assets["errors"]:
        raise ValueError("Incomplete MobileAsset inventory")
    usage = os.statvfs("/System/Volumes/Data")
    rows = owned_inventory()["subscriptions"]
    identities = sorted((row["subscriber"], row["subscription"]) for row in rows)
    bundles = sorted((item["assetType"], item["layout"], item["bundle"]) for item in assets["bundles"])
    samples = observe("/usr/bin/top", "-l", "2", "-s", "1", "-n", "0") or ""
    cpu = re.findall(r"CPU usage: .*?([0-9.]+)% idle", samples)
    memory = re.findall(r"PhysMem: ([0-9.]+[KMGTP]) used", samples)
    services = observe("/bin/launchctl", "list")
    pressure = observe("/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level")
    if (len(cpu) != 2 or len(memory) != 2 or not services or not services.startswith("PID")
            or not pressure or not pressure.isdigit()):
        raise ValueError("Incomplete performance sample")
    return {"capturedAt": assets["capturedAt"], "assetSummary": assets["summary"],
            "availableBytes": usage.f_bavail * usage.f_frsize,
            "cpuIdlePercent": float(cpu[-1]), "physicalMemoryUsed": memory[-1],
            "pressureLevel": int(pressure), "userServiceCount": len(services.splitlines()) - 1,
            "subscriptionCount": len(rows),
            "subscriptionSetSHA256": hashlib.sha256(canonical(identities).encode()).hexdigest(),
            "bundleSetSHA256": hashlib.sha256(canonical(bundles).encode()).hexdigest()}
