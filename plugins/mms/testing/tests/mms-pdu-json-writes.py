"""Compare ordered writes and IEC 61850 control structures against EVE."""
# @TEST-REQUIRES: test -n "$MMS_JSON_WRITE_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_WRITE_REPLAYS"

import json
from pathlib import Path
import subprocess
import sys

comparator, directory = map(Path, sys.argv[1:])
for fixture, action in (
    ("mms-fields-write", None),
    ("mms-data-write-budget-array", None),
    ("mms-control-write-direct", "operate"),
    ("mms-control-write-sbo", "select_with_value"),
    ("mms-control-write-cancel", "cancel"),
):
    result = subprocess.run([sys.executable, str(comparator), str(directory / fixture), "--service", "write"],
                            capture_output=True, text=True)
    assert result.returncode == 0, (fixture, result.stdout, result.stderr)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    items = [item for row in rows if row["pdu_type"] == "confirmed_request"
             for item in row["actual"]["write_items"]]
    if fixture == "mms-fields-write":
        assert [item["variable"]["item"] for item in items] == ["XCBR1$CO$Pos", "GlobalWrite"]
        assert items[0]["data"]["type"] == "structure" and items[1]["data"]["value"] == "ON"
    if action:
        selected = [item["control"] for item in items if item.get("control", {}).get("action") == action]
        assert selected
        assert ("check" in selected[0]) == (action != "cancel")
