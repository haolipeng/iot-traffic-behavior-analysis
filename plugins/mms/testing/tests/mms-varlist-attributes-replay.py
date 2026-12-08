#!/usr/bin/env python3
"""Check ordered named variable list attributes in offline replays."""
# @TEST-REQUIRES: test -n "$MMS_VARLIST_ATTRIBUTES_REPLAYS" || test -n "$MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_VARLIST_ATTRIBUTES_REPLAYS" "$MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS"

import json
from pathlib import Path
import runpy
import subprocess
import sys

SERVICE = "get_named_variable_list_attributes"


def compare(tool, run, code=0):
    result = subprocess.run([sys.executable, tool, run, "--service", SERVICE], capture_output=True, text=True)
    assert result.returncode == code, (run, result.stdout[-2600:], result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert records, run
    if code == 0:
        assert all(record["status"] == "match" for record in records), run
    return records


def call_status(run, comparison):
    if "call_status" in comparison:
        return comparison["call_status"]
    line, = comparison["zeek_pdus"]
    log = run / "zeek/mms_pdu.log"
    return json.loads(log.read_text().splitlines()[line - 1])["call_status"]


def check_loss(tool, run, log_rows):
    records = compare(tool, run, code=1)
    requests = [r for r in records if r["pdu_type"] == "confirmed_request"]
    assert [(r["invoke_id"], r["status"]) for r in requests] == [(i, "match") for i in (3, 4, 5)], requests
    response, = [r for r in records if r["pdu_type"] == "confirmed_response"]
    assert response["invoke_id"] == 5 and response["status"] == "eve_pdu_not_logged", response
    _, conn = next(log_rows(run / "zeek/conn.log"))
    assert int(conn["missed_bytes"]) == 944, conn
    _, diagnostic = next(log_rows(run / "zeek/mms_parse_status.log"))
    assert diagnostic["parse_error"] == "pres_parse_error", diagnostic
    assert response["zeek_pdus"], response
    print("Removed fragment: TCP missed 944 bytes, followed by a PRES parse error")


def main(tool, root):
    log_rows = runpy.run_path(tool)["zeek_log_rows"]
    cases = ("mms-expect-named-list", "mms-expect-named-list-segmented",
             "mms-service-anomaly-get-named-variable-list-attributes", "empty", "absent", "exact", "overflow")
    records = {case: compare(tool, root / case) for case in cases}
    request, response = records["mms-expect-named-list"]
    name = request["actual"].get("object_name", request["actual"])
    assert name["item"] == "LLN0$dsMmtr1", request
    named = response["actual"]
    assert len(named["variables"]) == named["variable_count"] == 20
    assert named["variables"][0]["item"] == "MMTR1$MX$SupWh" and named["mms_deletable"] is False

    segmented = [row for row in records["mms-expect-named-list-segmented"]
                 if row["pdu_type"] == "confirmed_response"]
    assert [(r["invoke_id"], r["actual"]["variable_count"]) for r in segmented] == [(3, 36), (4, 11), (5, 9)]
    assert all(call_status(root / "mms-expect-named-list-segmented", row) == "matched" for row in segmented)
    assert len(records["mms-service-anomaly-get-named-variable-list-attributes"]) == 1

    _, empty = records["empty"]
    assert empty["actual"] == empty["expected"] == {
        "mms_deletable": True, "variable_list_present": True, "variable_list_truncated": False,
        "variable_count": 0, "variables": [],
    }, empty
    _, absent = records["absent"]
    assert absent["actual"] == absent["expected"] == {
        "mms_deletable": False, "variable_list_present": False, "variable_list_truncated": False,
    }, absent
    assert call_status(root / "absent", absent) == "matched", absent
    _, business_response = next(
        (line, row) for line, row in log_rows(root / "absent/zeek/mms_varlist_attributes.log")
        if row["uid"] == absent["uid"] and int(row["pdu_seq"]) == absent["pdu_seq"]
    )
    assert business_response["parse_status"] == "partial", business_response

    _, exact = records["exact"]
    _, overflow = records["overflow"]
    assert exact["actual"]["variable_count"] == 256 and not exact["actual"]["variable_list_truncated"], exact
    assert overflow["actual"]["variable_count"] == 256 and overflow["actual"]["variable_list_truncated"], overflow
    assert overflow["actual"]["variable_list_truncation_reason"] == "variable_limit", overflow
    members = overflow["actual"]["variables"]
    assert members == exact["actual"]["variables"] and members[0] == members[1]
    assert members[2] == {"scope": "aa_specific", "item": "AssociationMember"}
    assert members[-1]["item"] == "Member255"

    check_loss(tool, root / "missing-segment", log_rows)
    print(f"{sum(map(len, records.values()))} named variable list attribute PDUs match")


if __name__ == "__main__":
    compare_tool, *replays = sys.argv[1:]
    for evidence in filter(None, replays):
        main(compare_tool, Path(evidence))
