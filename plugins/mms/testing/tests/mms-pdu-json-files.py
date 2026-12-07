"""Check file metadata and directory membership without legacy file rows."""
# @TEST-REQUIRES: test -n "$MMS_JSON_FILE_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_FILE_REPLAYS"

import json
from pathlib import Path
import subprocess
import sys

comparator, directory = map(Path, sys.argv[1:])
for fixture, service in (
    ("mms-expect-file-rename", "file_rename"),
    ("mms-expect-file-delete", "file_delete"),
    ("mms-expect-file-directory-continue-after", "file_directory"),
):
    cmd = [sys.executable, str(comparator), str(directory / fixture), "--service", service]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, (fixture, result.stdout, result.stderr)
    request, response = map(json.loads, result.stdout.splitlines())
    assert request["pdu_type"] == "confirmed_request" and response["pdu_type"] == "confirmed_response"
    if service == "file_directory":
        assert request["actual"]["file_continue_after"] == "IEDSERVER1.BIN"
        assert response["actual"]["files"][0]["file_size"] == 2087744
    else:
        assert response["actual"] == {}
