"""Check the archived ObtainFile request and its constructed empty ACK."""
# @TEST-REQUIRES: test -n "$MMS_JSON_FILE_TRANSFER"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_FILE_TRANSFER/mms-file-transfer-upload"

import json
from pathlib import Path
import subprocess
import sys

comparator, run = map(Path, sys.argv[1:])
result = subprocess.run([sys.executable, str(comparator), str(run), "--service", "obtain_file"],
                        capture_output=True, text=True)
assert result.returncode == 0, (result.stdout, result.stderr)
request, response = map(json.loads, result.stdout.splitlines())
assert request["pdu_type"] == "confirmed_request"
assert request["actual"]["file_destination_name"] == "IED1LD0/report.bin"
assert response["pdu_type"] == "confirmed_response" and response["actual"] == {}
