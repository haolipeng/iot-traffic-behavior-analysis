#!/usr/bin/env python3
"""Check GetNameList projections in same-capture offline replays."""
# @TEST-REQUIRES: test -n "$MMS_NAME_LIST_REPLAYS" || test -n "$MMS_NAME_LIST_JSON_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_NAME_LIST_REPLAYS" "$MMS_NAME_LIST_JSON_REPLAYS"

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


def call_status(run, comparison):
    if "call_status" in comparison:
        return comparison["call_status"]
    line, = comparison["zeek_pdus"]
    log = run / "zeek/mms_pdu.log"
    return json.loads(log.read_text().splitlines()[line - 1])["call_status"]


def main(tool, root):
    records = {run.name: compare(tool, run) for run in sorted(root.iterdir()) if run.is_dir()}
    request, page = records["mms-expect-get-name-list-continue-after"]
    assert request["actual"] == {"object_class": "domain", "object_scope": "vmd_specific",
                                 "continue_after": "generic"}, request
    assert call_status(root / "mms-expect-get-name-list-continue-after", page) == "matched", page
    assert page["actual"]["more_follows"] is False, page
    request_only, = records["mms-expect-get-name-list"]
    orphan, = records["derived-response-only"]
    assert request_only["pdu_type"] == "confirmed_request", request_only
    assert orphan["pdu_type"] == "confirmed_response", orphan
    assert call_status(root / "derived-response-only", orphan) == "unmatched", orphan
    assert orphan["actual"]["identifiers"] == page["actual"]["identifiers"], orphan

    _, duplicates = records["mms-name-list-duplicates"]
    assert duplicates["actual"]["identifiers"] == ["Same", "Same", "Same"], duplicates
    responses = {name: {row["invoke_id"]: row["actual"] for row in rows
                        if row["pdu_type"] == "confirmed_response"} for name, rows in records.items()}
    limit = responses["mms-name-list-identifier-limit"][100]
    assert limit["identifier_count"] == len(limit["identifiers"]) == 128, limit
    assert limit.get("observed_identifier_count") == 129, "expected 129 observed identifiers"
    assert limit["name_list_truncated"] is True, limit
    assert limit["name_list_truncation_reason"] == "identifier_limit", limit

    boundaries = responses["mms-name-list-boundaries"]
    for invoke, more_follows, present in [(100, True, False), (101, True, True), (102, False, True)]:
        response = boundaries[invoke]
        assert response["identifiers"] == [], response
        assert response["observed_identifier_count"] == 0, response
        assert response["more_follows"] is more_follows, response
        assert response["more_follows_present"] is present, response
    errors = responses["mms-name-list-response-errors"]
    assert "identifiers" not in errors[100] and errors[100]["name_list_parse_error"] == "missing_identifier_list"
    assert errors[102]["identifiers"] == ["LLN0$ST$Name000"]
    assert errors[102]["name_list_parse_error"] == "invalid_response_tlv"
    assert "identifiers" not in errors[103] and errors[103]["name_list_parse_error"] == "invalid_response_tlv"
    assert errors[104]["name_list_parse_error"] == "invalid_more_follows"
    assert errors[104]["more_follows_present"] is True, errors[104]
    print(f"{sum(map(len, records.values()))} GetNameList PDUs match across {len(records)} replays")


if __name__ == "__main__":
    compare_tool, *replays = sys.argv[1:]
    for evidence in filter(None, replays):
        main(compare_tool, Path(evidence))
