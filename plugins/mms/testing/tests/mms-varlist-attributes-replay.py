#!/usr/bin/env python3
"""Check ordered named variable list attributes in offline replays."""
# @TEST-REQUIRES: test -n "$MMS_VARLIST_ATTRIBUTES_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_VARLIST_ATTRIBUTES_REPLAYS"

import json
from pathlib import Path
import runpy
import sys

SERVICE = "get_named_variable_list_attributes"


def check(run, helpers):
    helpers["verify_run"](run)
    expected = []
    with (run / "suricata/eve.json").open() as stream:
        for line in stream:
            pdu = json.loads(line).get("iec61850_mms", {})
            if pdu.get("service") == SERVICE:
                expected.append((pdu["invoke_id"], pdu["pdu_type"], pdu))

    logs = helpers["zeek_log_rows"]
    pdus = {(pdu["uid"], pdu["pdu_seq"]): pdu
            for _, pdu in logs(run / "zeek/mms_pdu.log") if pdu["service"] == SERVICE}
    actual = []
    for _, row in logs(run / "zeek/mms_varlist_attributes.log"):
        sequence = row["uid"], row["pdu_seq"]
        assert (pdus[sequence]["pdu_type"], pdus[sequence]["invoke_id"]) == (row["pdu_type"], row["invoke_id"])
        actual.append((int(row["invoke_id"]), row["pdu_type"], row))
    assert [(i, kind) for i, kind, _ in actual] == [(i, kind) for i, kind, _ in expected], (run, actual)
    for (_, kind, row), (_, _, pdu) in zip(actual, expected):
        values = helpers["zeek_json"]
        if kind == "confirmed_request":
            assert values(row["object_name"]) == pdu["object_name"], row
            assert row["object_path"] == helpers["object_path"](pdu["object_name"]), row
        else:
            assert values(row["variables"]) == pdu["variables"], row
            assert int(row["variable_count"]) == pdu["variable_count"], row
            assert (row["mms_deletable"] == "T") is pdu["mms_deletable"], row
            assert (row["variable_list_truncated"] == "T") is pdu["variable_list_truncated"], row
    return actual


if __name__ == "__main__":
    tool, root = sys.argv[1:]
    helpers = runpy.run_path(tool)
    request, response = check(Path(root) / "mms-expect-named-list", helpers)
    row = response[2]
    assert int(row["variable_count"]) == 20
    first = helpers["zeek_json"](row["variables"])[0]
    assert first["item"] == "MMTR1$MX$SupWh", first
    assert request[2]["object_path"] == row["object_path"], row
    print("20 named-list members and their request match")
