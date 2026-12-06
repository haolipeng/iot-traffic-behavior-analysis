"""Verify report JSON against EVE on the configured nonstandard TPKT port."""
# @TEST-REQUIRES: test -n "$MMS_JSON_REPORT_PORT_REPLAY"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_REPORT_PORT_REPLAY"

import json
from pathlib import Path
import subprocess
import sys

comparator, run = map(Path, sys.argv[1:])
result = subprocess.run([sys.executable, str(comparator), str(run), "--service", "information_report"],
                        capture_output=True, text=True)
assert result.returncode == 0, (result.stdout, result.stderr)
rows = [json.loads(line) for line in result.stdout.splitlines()]
assert len(rows) == 4
assert all(row["status"] == "match" and row["invoke_id"] is None for row in rows)
assert any([item["data"]["value"] for item in row["actual"]["results"]] == [-123, True]
           for row in rows if len(row["actual"]["results"]) == 2 and
           all("value" in item.get("data", {}) for item in row["actual"]["results"]))
