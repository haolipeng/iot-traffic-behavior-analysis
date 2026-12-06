"""Compare native JSON for GetNameList and the two attribute services."""
# @TEST-REQUIRES: test -n "$MMS_JSON_DIRECTORY_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_DIRECTORY_REPLAYS"

import json
from pathlib import Path
import subprocess
import sys

comparator, directory = map(Path, sys.argv[1:])
for name, service in (
    ("mms-expect-get-name-list-continue-after", "get_name_list"),
    ("mms-name-list-identifier-limit", "get_name_list"),
    ("mms-expect-gva-structure", "get_variable_access_attributes"),
    ("mms-expect-named-list-segmented", "get_named_variable_list_attributes"),
):
    cmd = [sys.executable, str(comparator), str(directory / name), "--service", service]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, (name, result.stdout, result.stderr)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert {r["pdu_type"] for r in rows} == {"confirmed_request", "confirmed_response"}
    responses = [r["actual"] for r in rows if r["pdu_type"] == "confirmed_response"]
    if name == "mms-name-list-identifier-limit":
        assert len(responses[0]["identifiers"]) == 128 and responses[0]["name_list_truncated"] is True
    elif service == "get_variable_access_attributes":
        assert responses[0]["type_description_tree"]["kind"] == "structure"
    elif service == "get_named_variable_list_attributes":
        assert [len(res["variables"]) for res in responses] == [36, 11, 9]
