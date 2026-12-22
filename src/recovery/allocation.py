import stat
from pathlib import Path

SF_RESTRICTED = 0x00080000
UF_COMPRESSED = 0x00000020

def analyze_allocation(plan):
    identities = set()
    groups = []
    errors = []

    for group in plan["candidates"]:
        members = []

        for member in group["members"]:
            file = Path(member["location"])

            try:
                info = file.lstat()

                if not stat.S_ISREG(info.st_mode):
                    raise RuntimeError(
                        "Not a regular file"
                    )

                if info.st_size != member["size"]:
                    raise RuntimeError(
                        "File size changed"
                    )

                identity = (
                    info.st_dev,
                    info.st_ino
                )

                if identity in identities:
                    raise RuntimeError(
                        "Repeated filesystem identity"
                    )

                identities.add(identity)

                flags = getattr(info, "st_flags", 0)

                members.append({
                    **member,
                    "device": info.st_dev,
                    "inode": info.st_ino,
                    "allocatedBytes": info.st_blocks * 512,
                    "uid": info.st_uid,
                    "gid": info.st_gid,
                    "linkCount": info.st_nlink,
                    "flags": flags,
                    "restricted": bool(
                        flags & SF_RESTRICTED
                    ),
                    "compressed": bool(
                        flags & UF_COMPRESSED
                    ),
                    "mtimeNs": info.st_mtime_ns,
                    "ctimeNs": info.st_ctime_ns
                })

            except Exception as error:
                errors.append({
                    "location": str(file),
                    "error": str(error)
                })

        complete = (
            len(members) == len(group["members"])
        )

        same_device = len({item['device'] for item in members}) == 1
        single_links = all(item['linkCount'] == 1 for item in members)
        allocated = sum(
            item["allocatedBytes"]
            for item in members
        )

        potential = (
            allocated - max(
                item["allocatedBytes"]
                for item in members
            )
            if complete and members and same_device and single_links
            else 0
        )

        groups.append({
            "sha256": group["sha256"],
            "complete": complete,
            "sameDevice": same_device,
            "singleLinks": single_links,
            "members": members,
            "allocatedBytes": allocated,
            "potentialAllocatedSavings": potential,
            "executionAuthorized": False
        })

    files = [
        item
        for group in groups
        for item in group["members"]
    ]

    return {
        "schemaVersion": 1,
        "mode": "simulation-only",
        "executionAuthorized": False,
        "summary": {
            "groups": len(groups),
            "candidateFiles": len(files),
            "restrictedFiles": sum(
                item["restricted"]
                for item in files
            ),
            "compressedFiles": sum(
                item["compressed"]
                for item in files
            ),
            "logicalBytes": sum(
                item["size"] for item in files
            ),
            "allocatedBytes": sum(
                item["allocatedBytes"]
                for item in files
            ),
            "potentialAllocatedSavings": sum(
                item["potentialAllocatedSavings"]
                for item in groups
            ),
            "existingSharedBlocksMeasured": False,
            "contentRevalidated": False,
            "authorizedReplacements": 0,
            "errors": len(errors)
        },
        "groups": groups,
        "errors": errors
    }
