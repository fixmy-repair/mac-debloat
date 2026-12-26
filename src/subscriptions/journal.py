"""One private backup directory per transaction. No native write transport is installed."""
import fcntl
import hashlib
import os
import re
import time
import uuid
from contextlib import contextmanager

from core.profiles import PROFILES, compatible, security_blockers
from .backup import BUILD, load_backup, validate_backup
from .dependencies import canonical
from .private import open_parent, publish, read_private

PHASES = ("prepared", "withdrawing", "withdrawn", "restoring", "restored")
FILES = tuple(f"{n:02}.journal.json" for n in range(len(PHASES)))
LIMIT = 4096


def digest(data):
    return hashlib.sha256(canonical(data).encode()).hexdigest()


@contextmanager
def locked(backup):
    if not backup.is_absolute() or backup.name in FILES:
        raise ValueError("Use a dedicated absolute backup path")
    fd, leaf = open_parent(backup)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not os.path.samestat(os.fstat(fd), backup.parent.stat()):
            raise ValueError("Backup directory changed")
        entries = set(os.listdir(fd))
        if leaf not in entries or entries - {leaf} - set(FILES):
            raise ValueError("Missing backup or unexpected transaction files")
        if entries - {leaf} != set(FILES[:len(entries) - 1]):
            raise ValueError("Incomplete journal chain")
        yield fd, len(entries) - 1
    finally:
        os.close(fd)


def read_chain(backup, count, profile, binding):
    if profile not in PROFILES:
        raise ValueError("Unknown profile")
    previous = None
    transaction = None
    for index in range(count):
        entry = read_private(backup.parent / FILES[index], LIMIT)
        if index == 0:
            transaction = uuid.UUID(entry["transaction"]).hex
        expected = event(index, transaction, profile, binding, previous, entry["timeNs"])
        if canonical(entry) != canonical(expected):
            raise ValueError("Transaction binding, order or integrity mismatch")
        previous = entry
    return previous


def event(index, transaction, profile, binding, previous, timestamp):
    if type(timestamp) is not int or timestamp <= 0:
        raise ValueError("Invalid journal time")
    payload = {"schemaVersion": 1, "build": BUILD, "profile": profile,
               "transaction": transaction, "timeNs": timestamp, "phase": PHASES[index],
               "binding": binding, "previous": previous and previous["sha256"]}
    return dict(payload, sha256=digest(payload))


def require_authorization(transport, transaction, operation, profile, binding):
    evidence = transport.authorize(transaction, operation, profile, dict(binding))
    if not isinstance(evidence, dict):
        raise PermissionError("Missing operation and recovery authorization")
    expected = {"transaction": transaction, "operation": operation, "profile": profile,
                "binding": binding, "authorized": True, "liveRecoveryTested": True,
                "nativeContractVerified": True, "independentBackupVerified": True}
    if (not compatible(evidence.get("build"), evidence.get("architecture"))
            or not isinstance(evidence.get("security"), dict)
            or security_blockers(evidence["security"], profile)
            or any(canonical(evidence.get(key)) != canonical(value) for key, value in expected.items())
            or (profile == "advanced" and evidence.get("advancedPrerequisitesVerified") is not True)):
        raise PermissionError("Incomplete security, operation or recovery evidence")


def matching_receipt(transport, intent, operation):
    """Fixture contract only. A boolean or an observation cannot identify a submission."""
    if transport is None:
        return False
    transaction = intent["transaction"]
    receipt = transport.receipt_for(transaction, operation)
    expected = {"schemaVersion": 1, "transaction": transaction, "operation": operation,
                "build": BUILD, "intentSHA256": intent["sha256"], "accepted": True}
    return isinstance(receipt, dict) and canonical(receipt) == canonical(expected)


def inspect(backup, target, profile, observer, operation="recover", *, prepare=False, transport=None):
    """Reconcile from disk on every invocation. Only fixtures supply a transport.

    The observer verifies independent reconstruction and both live data sources.
    Submitted transitions require a separate operation-specific daemon receipt.
    A matching observation alone cannot finish a submitted operation.
    """
    if operation not in ("withdraw", "restore", "recover"):
        raise ValueError("Unknown transaction operation")
    if prepare and (operation != "withdraw" or transport is not None):
        raise ValueError("Preparation only applies to withdrawal")
    with locked(backup) as (fd, count):
        owner = observer.owner()
        record = load_backup(backup, owner, *target)
        original = digest(record)
        state = observer.observe(record)
        if (digest(record) != original or type(state["present"]) is not bool
                or not isinstance(state["context"], str)
                or not re.fullmatch("[0-9a-f]{64}", state["context"])):
            raise ValueError("Incomplete observation")
        binding = {"backup": original, "context": state["context"]}
        last = read_chain(backup, count, profile, binding)
        transaction = last["transaction"] if last else uuid.uuid4().hex
        phase = last["phase"] if last else "none"
        present = state["present"]

        def recheck_storage():
            current = load_backup(backup, observer.owner(), *target)
            if (digest(current) != binding["backup"]
                    or not os.path.samestat(os.fstat(fd), backup.parent.stat())
                    or set(os.listdir(fd)) != {backup.name, *FILES[:count]}
                    or read_chain(backup, count, profile, binding) != last):
                raise ValueError("Backup or journal changed")
            return current

        def recheck(expected):
            current = recheck_storage()
            live = observer.observe(current)
            if live["present"] is not expected or live["context"] != binding["context"]:
                raise ValueError("Unconfirmed live postcondition or collateral change")

        def append():
            nonlocal count, last, phase
            recheck_storage()
            item = event(count, transaction, profile, binding, last, time.time_ns())
            path = backup.parent / FILES[count]
            publish(path, item, LIMIT)
            if canonical(read_private(path, LIMIT)) != canonical(item):
                raise ValueError("Journal readback mismatch")
            last, phase = item, item["phase"]
            count += 1

        pending = {"withdrawing": "withdraw", "restoring": "restore"}.get(phase)
        blockers = []
        if pending:
            if operation != "recover" or present != (pending == "restore"):
                blockers.append("unresolved-submission")
            elif not matching_receipt(transport, last, pending):
                blockers.append("missing-daemon-receipt")
            else:
                recheck(present)
                append()
        elif present != (phase != "withdrawn"):
            blockers.append("journal-live-conflict")
        elif operation == "recover":
            if not last:
                blockers.append("missing-journal")
        elif phase not in (("none", "prepared") if operation == "withdraw" else ("withdrawn",)):
            blockers.append("invalid-transition")
        elif prepare:
            if not last:
                recheck(present)
                append()
        elif transport is None:
            blockers.append("live-execution-unavailable")
        else:
            # No CLI switch, persisted file or query result supplies this capability.
            require_authorization(transport, transaction, operation, profile, binding)
            if not last:
                append()
            recheck(present)
            append()  # durable intent before crossing the process boundary
            recheck(present)
            require_authorization(transport, transaction, operation, profile, binding)
            recheck_storage()
            archive = validate_backup(record, owner) if operation == "restore" else None
            transport.submit(transaction, operation, target, archive, intent_digest=last["sha256"])
            if not matching_receipt(transport, last, operation):
                raise ValueError("Unknown daemon outcome")
            recheck(not present)
            present = not present
            append()

        # The advisory directory lock cannot prevent an unrelated writer.
        # Reject stale observations even for read-only recovery and blocked paths.
        recheck_storage()
        guidance = {
            "none": "verify-backup", "prepared": "no-submission-recorded",
            "withdrawing": "verify-withdrawal-receipt", "withdrawn": "review-restoration",
            "restoring": "verify-restoration-receipt", "restored": "review-live-state",
        }
        return {"build": BUILD, "profile": profile, "operation": operation,
                "recoveryGuidance": guidance[phase], "automaticRetry": False,
                "phase": phase, "present": present, "blockers": blockers,
                "independentReconstruction": True, "executionAuthorized": False,
                "liveRestorationVerified": False, "dryRun": transport is None and not prepare}
