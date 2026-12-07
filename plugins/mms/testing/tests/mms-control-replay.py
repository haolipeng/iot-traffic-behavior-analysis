#!/usr/bin/env python3
"""Compare control Write requests and their responses against archived captures."""
# @TEST-REQUIRES: test -n "$MMS_CONTROL_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_CONTROL_REPLAYS" direct sbo cancel non-control malformed failure

import json
from pathlib import Path
import runpy
import subprocess
import sys


ACTIONS = {
    "direct": ["operate"],
    "sbo": ["select_with_value", "operate"],
    "cancel": ["select_with_value", "cancel"],
    "non-control": [],
    "malformed": [],
    "failure": ["operate"],
}


def check(tool, directory, case, log_rows, decode_json):
    result = subprocess.run([sys.executable, tool, directory / case, "--service", "write"],
                            capture_output=True, text=True)
    assert result.returncode == 0, (case, result.stdout[:1800], result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert records and all(record["status"] == "match" for record in records), records
    requests = [r["actual"] for r in records if r["pdu_type"] == "confirmed_request"]
    controls = [item["control"] for items in requests for item in items if "control" in item]
    assert [control["action"] for control in controls] == ACTIONS[case], controls
    responses = [r for r in records if r["pdu_type"] == "confirmed_response"]
    assert responses and all(r["call_status"] == "matched" for r in responses), responses
    rows = [row for _, row in log_rows(directory / case / "zeek/mms_pdu.log")
            if row["service"] == "write"]
    request_seqs = {row["invoke_id"]: row["pdu_seq"] for row in rows
                    if row["pdu_type"] == "confirmed_request"}
    for row in rows:
        if row["pdu_type"] == "confirmed_request":
            assert all("data" in item for item in decode_json(row["write_items"])), row
        else:
            assert row["request_pdu_seq"] == request_seqs[row["invoke_id"]], row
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
    elif case == "sbo":
        assert all(control["check"] == {"interlockcheck": True, "synchrocheck": True}
                   for control in controls), controls
    elif case == "cancel":
        cancel = controls[-1]
        assert cancel["ctlNum"] == 5 and cancel["test"] is False, cancel
        assert "check" not in cancel and "operTm" not in cancel, cancel
    elif case == "non-control":
        assert requests[0][0]["value_canonical"] == "boolean:true", requests
    elif case == "malformed":
        item, = requests[0]
        assert item["object"].endswith("$SBOw") and item["data"]["type"] == "structure", item
    elif case == "failure":
        assert responses[0]["actual"][0]["success"] is False, responses
    print(f"{case}: Write fields and results match")


if __name__ == "__main__":
    compare, root, *cases = sys.argv[1:]
    helpers = runpy.run_path(compare)
    for name in cases:
        check(compare, Path(root), name, helpers["zeek_log_rows"], helpers["zeek_json"])
