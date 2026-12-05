#!/usr/bin/env python3
"""Compare control Write requests and their responses against archived captures."""
# @TEST-REQUIRES: test -n "$MMS_CONTROL_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_CONTROL_REPLAYS" direct

import json
from pathlib import Path
import subprocess
import sys


def check(tool, directory, case):
    result = subprocess.run([sys.executable, tool, directory / case, "--service", "write"],
                            capture_output=True, text=True)
    assert result.returncode == 0, (case, result.stdout[:1800], result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert records and all(record["status"] == "match" for record in records), records
    requests = [r["actual"] for r in records if r["pdu_type"] == "confirmed_request"]
    controls = [item["control"] for items in requests for item in items if "control" in item]
    if case == "direct":
        control, = controls
        assert control == {
            "action": "operate",
            "ctlVal": {"type": "boolean", "value": True},
            "operTm": {"type": "utc-time", "value": [0, 0, 0]},
            "origin": {"orCat": "station-control", "orIdent": "ST1"},
            "ctlNum": 1,
            "T": {"type": "utc-time", "value": [1705320000, 0, 24]},
            "test": False,
            "check": {"interlockcheck": True, "synchrocheck": False},
        }, control
    print(f"{case}: Write fields and results match")


if __name__ == "__main__":
    compare, root, *cases = sys.argv[1:]
    for name in cases:
        check(compare, Path(root), name)
