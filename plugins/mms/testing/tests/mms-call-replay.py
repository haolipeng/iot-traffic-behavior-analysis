#!/usr/bin/env python3
"""Check call association against the two issue #139 offline replays."""
# @TEST-REQUIRES: test -n "$MMS_CALL_READ" && test -n "$MMS_CALL_ORPHAN"
# @TEST-EXEC: python3 %INPUT "$MMS_CALL_READ" "$MMS_CALL_ORPHAN"

import json
import sys
from pathlib import Path


def rows(path):
    fields = []
    for line in path.read_text().splitlines():
        if line.startswith("#fields\t"):
            fields = line.split("\t")[1:]
        elif line and not line.startswith("#"):
            yield dict(zip(fields, line.split("\t"), strict=True))


def source_pdus(run):
    return [event["iec61850_mms"] for line in (run / "suricata/eve.json").read_text().splitlines()
            if "iec61850_mms" in (event := json.loads(line))]


def business_row(run, log, pdu):
    matches = [row for row in rows(run / "zeek" / log)
               if (row["uid"], row["pdu_seq"]) == (pdu["uid"], pdu["pdu_seq"])]
    assert len(matches) == 1, matches
    return matches[0]


def main(read, orphan):
    for run in (read, orphan):
        assert (run / "suricata/input.sha256").read_bytes() == (run / "zeek/input.sha256").read_bytes()
        assert all((run / side / "engine.exit").read_text().strip() == "0"
                   for side in ("suricata", "zeek"))

    pdu = {(row["invoke_id"], row["pdu_type"]): row for row in rows(read / "zeek/mms_pdu.log")}
    eve = {(r.get("invoke_id"), r["pdu_type"]): r for r in source_pdus(read)}
    error = pdu["303731", "confirmed_error"]
    request = pdu["303731", "confirmed_request"]
    assert eve[303731, "confirmed_error"]["error_code"] == "object-non-existent"
    assert error["service"] == "-", error
    assert error["call_status"] == "matched" and error["request_pdu_seq"] == request["pdu_seq"], error
    assert error["request_service"] == request["service"] == "get_variable_access_attributes", error
    assert business_row(read, "mms_var_attributes.log", error)["error_code"] == "object_non_existent"

    response = pdu["303732", "confirmed_response"]
    result = eve[303732, "confirmed_response"]["results"][0]
    assert not result["success"] and result["error"]["name"] == "object-non-existent", result
    assert response["service"] == "read" and response["result_count"] == "1", response
    assert response["request_pdu_seq"] == pdu["303732", "confirmed_request"]["pdu_seq"], response
    assert business_row(read, "mms_var_access.log", response)["error_code"] == "object_non_existent"

    response, = [p for p in rows(orphan / "zeek/mms_pdu.log") if p["service"] == "write"]
    source_response, = [p for p in source_pdus(orphan) if p.get("service") == "write"]
    assert source_response["write_results"] == [{"success": True}], source_response
    assert (response["pdu_type"], response["invoke_id"], response["call_status"],
            response["request_pdu_seq"], response["request_service"], response["result_count"],
            response["result_statuses"]) == ("confirmed_response", "1", "unmatched", "-", "-", "1", "success"), response
    print("303731 confirmed error, 303732 Read result and orphan Write verified")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
