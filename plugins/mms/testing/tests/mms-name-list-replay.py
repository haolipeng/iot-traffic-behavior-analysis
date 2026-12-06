#!/usr/bin/env python3
"""Check GetNameList projections in same-capture offline replays."""
# @TEST-REQUIRES: test -n "$MMS_NAME_LIST_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_NAME_LIST_REPLAYS"

import json
from pathlib import Path
import subprocess
import sys


def compare(tool, run):
    result = subprocess.run([sys.executable, tool, run, "--service", "get_name_list"],
                            capture_output=True, text=True)
    assert result.returncode == 0, (run, result.stdout[-1800:], result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert records and all(record["status"] == "match" for record in records), run
    return records


def main(tool, root):
    records = {run.name: compare(tool, run) for run in sorted(root.iterdir()) if run.is_dir()}
    request, page = records["mms-expect-get-name-list-continue-after"]
    assert request["actual"] == {"object_class": "domain", "object_scope": "vmd_specific",
                                 "continue_after": "generic"}, request
    assert page["call_status"] == "matched" and page["actual"]["more_follows"] is False, page
    request_only, = records["mms-expect-get-name-list"]
    orphan, = records["derived-response-only"]
    assert request_only["pdu_type"] == "confirmed_request", request_only
    assert orphan["pdu_type"] == "confirmed_response" and orphan["call_status"] == "unmatched", orphan
    assert orphan["actual"]["identifiers"] == page["actual"]["identifiers"], orphan

    _, duplicates = records["mms-name-list-duplicates"]
    assert duplicates["actual"]["identifiers"] == ["Same", "Same", "Same"], duplicates
    responses = {name: {row["invoke_id"]: row["actual"] for row in rows
                        if row["pdu_type"] == "confirmed_response"} for name, rows in records.items()}
    limit = responses["mms-name-list-identifier-limit"][100]
    assert limit["identifier_count"] == len(limit["identifiers"]) == 128, limit
    assert limit["observed_identifier_count"] == 129 and limit["name_list_truncated"], limit
    assert limit["name_list_truncation_reason"] == "identifier_limit", limit

    boundaries = responses["mms-name-list-boundaries"]
    assert boundaries[100]["identifiers"] == [] and not boundaries[100]["more_follows_present"], boundaries[100]
    assert boundaries[100]["more_follows"] is True and boundaries[101]["more_follows_present"], boundaries[101]
    errors = responses["mms-name-list-response-errors"]
    assert "identifiers" not in errors[100] and errors[100]["name_list_parse_error"] == "missing_identifier_list"
    assert errors[102]["identifiers"] == ["LLN0$ST$Name000"]
    assert errors[102]["name_list_parse_error"] == "invalid_response_tlv"
    assert "identifiers" not in errors[103] and errors[103]["name_list_parse_error"] == "invalid_response_tlv"
    assert errors[104]["name_list_parse_error"] == "invalid_more_follows"
    print(f"{sum(map(len, records.values()))} GetNameList PDUs match across {len(records)} replays")


if __name__ == "__main__":
    compare_tool, evidence = sys.argv[1:]
    main(compare_tool, Path(evidence))
