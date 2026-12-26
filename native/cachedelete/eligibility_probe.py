"""Compatibility entry point for the ordinary-user eligibility probe."""
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from assets.eligibility import classify, eligibility, evidence, staging


def main():
    if os.getuid() == 0 or os.geteuid() == 0:
        return 1
    if subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], timeout=5, text=True).strip() != "26B118":
        return 2
    result = evidence()
    print(json.dumps(result, sort_keys=True))
    return 0 if result["eligibility"] is not None and result["staging"] is not None else 2

if __name__ == "__main__":
    raise SystemExit(main())
