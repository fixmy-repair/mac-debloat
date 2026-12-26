import os
import pwd
import re
import subprocess
import uuid

def account_evidence(inventory):
    result = {"accountIdentityVerified": False, "consoleUserVerified": False,
              "matchingOwnerCount": 0, "matchingSubscriptionCount": 0}
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        return result
    if os.stat("/dev/console").st_uid != os.getuid():
        return result
    result["consoleUserVerified"] = True
    name = pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or name.startswith("-"):
        return result
    try:
        output = subprocess.run(["/usr/bin/dscl", ".", "-read", "/Users/" + name,
                                 "GeneratedUID"], capture_output=True, text=True,
                                timeout=10, check=True).stdout
        match = re.fullmatch(r"GeneratedUID:\s+([0-9A-Fa-f-]{36})\s*", output)
        if not match:
            return result
        account = uuid.UUID(match.group(1))
        if not account.int or os.stat("/dev/console").st_uid != os.getuid():
            return result
        def matches(value):
            try:
                return uuid.UUID(value) == account
            except (ValueError, TypeError, AttributeError):
                return False
        result["matchingOwnerCount"] = sum(matches(x) for x in inventory["owners"])
        result["matchingSubscriptionCount"] = sum(matches(x["ownerUUID"]) for x in inventory["subscriptions"])
        result["accountIdentityVerified"] = bool(inventory["owners"]) and (
            result["matchingOwnerCount"] == len(inventory["owners"]))
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return result
