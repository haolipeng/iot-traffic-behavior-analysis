"""Check that decoded file handles, responses and associations survive PRES."""
# @TEST-REQUIRES: test -n "$MMS_JSON_FILE_TRANSFER"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_FILE_TRANSFER/mms-file-transfer-download"

import json
from pathlib import Path
import subprocess
import sys

comparator, run = map(Path, sys.argv[1:])
cmd = [sys.executable, str(comparator), str(run), "--service", "file_open",
       "--service", "file_read", "--service", "file_close"]
result = subprocess.run(cmd, capture_output=True, text=True)
assert result.returncode == 0, (result.stdout, result.stderr)
rows = [json.loads(line) for line in result.stdout.splitlines()]
assert len(rows) == 8
raw = [json.loads(line) for line in (run / "zeek/mms_pdu.log").read_text().splitlines()]
calls = [r for r in raw if r.get("invoke_id") in (101, 102, 103, 104)]
for request, response in zip(calls[::2], calls[1::2]):
    assert request["invoke_id"] == response["invoke_id"]
    assert response["call_status"] == "matched" and response["request_pdu_seq"] == request["pdu_seq"]
