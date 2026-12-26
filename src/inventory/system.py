import os
import plistlib
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from inventory.security import read_boot_policy

OVERRIDE = re.compile(
    r'^\s*"([^"]+)"\s*=>\s*(enabled|disabled)\s*$'
)

def run_command(arguments, timeout=30):
    result = subprocess.run(
        arguments,
        capture_output=True,
        text=True,
        timeout=timeout
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed: {arguments!r}\n"
            f"{result.stderr.strip()}"
        )

    return result.stdout

def read_overrides(domain):
    output = run_command([
        "/bin/launchctl",
        "print-disabled",
        domain
    ])

    overrides = {}

    for line in output.splitlines():
        match = OVERRIDE.fullmatch(line)

        if match:
            label, state = match.groups()

            if label in overrides:
                raise RuntimeError(
                    f"Duplicate override: {label}"
                )

            overrides[label] = state

        elif "=>" in line:
            raise RuntimeError(
                f"Unrecognized override: {line}"
            )

    return overrides

def read_feature_flag(domain, feature):
    file = (
        Path("/Library/Preferences/FeatureFlags/Domain")
        / f"{domain}.plist"
    )

    if not file.exists():
        return None

    data = plistlib.loads(file.read_bytes())

    return data.get(feature)

def list_applications(directory):
    root = Path(directory)

    return sorted(
        item.name
        for item in root.iterdir()
        if item.name.endswith(".app")
        or item.name == "Utilities"
    )

def collect_system():
    uid = os.getuid()

    storage = os.statvfs("/System/Volumes/Data")

    return {
        "schemaVersion": 1,
        "capturedAt": datetime.now(
            timezone.utc
        ).isoformat(),
        "system": {
            "productVersion": run_command([
                "/usr/bin/sw_vers", "-productVersion"
            ]).strip(),
            "build": run_command([
                "/usr/bin/sw_vers", "-buildVersion"
            ]).strip(),
            "architecture": run_command([
                "/usr/bin/uname", "-m"
            ]).strip(),
            "uid": uid
        },
        "security": {
            **read_boot_policy(),
            "sip": run_command([
                "/usr/bin/csrutil", "status"
            ]).strip(),
            "authenticatedRoot": run_command([
                "/usr/bin/csrutil",
                "authenticated-root", "status"
            ]).strip()
        },
        "overrides": {
            "gui": read_overrides(f"gui/{uid}"),
            "user": read_overrides(f"user/{uid}"),
            "system": read_overrides("system")
        },
        "applications": {
            "system": list_applications(
                "/System/Applications"
            ),
            "user": list_applications(
                "/Applications"
            )
        },
        "featureFlags": {
            "IntelligenceFlow/Campo":
                read_feature_flag(
                    "IntelligenceFlow", "Campo"
                ),
            "Shortcuts/generative_experience":
                read_feature_flag(
                    "Shortcuts", "generative_experience"
                )
        },
        "storage": {
            "totalBytes":
                storage.f_blocks * storage.f_frsize,
            "availableBytes":
                storage.f_bavail * storage.f_frsize
        },
        "swap": run_command([
            "/usr/sbin/sysctl", "vm.swapusage"
        ]).strip()
    }
