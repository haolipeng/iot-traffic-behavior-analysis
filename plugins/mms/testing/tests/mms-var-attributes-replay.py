#!/usr/bin/env python3
"""Check GetVariableAccessAttributes logs against the replay evidence."""
# @TEST-REQUIRES: test -n "$MMS_VAR_ATTRIBUTES_REPLAY"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_VAR_ATTRIBUTES_REPLAY"

import json
from pathlib import Path
import runpy
import sys

SERVICE = "get_variable_access_attributes"


def check_requests(run, helpers):
    helpers["verify_run"](run)
    with (run / "suricata/eve.json").open() as stream:
        source = [pdu for line in stream if (pdu := json.loads(line).get("iec61850_mms", {}))
                  and (pdu.get("service"), pdu["pdu_type"]) == (SERVICE, "confirmed_request")]

    rows = helpers["zeek_log_rows"]
    requests = {(row["uid"], row["pdu_seq"]): row for _, row in rows(run / "zeek/mms_pdu.log")
                if (row["service"], row["pdu_type"]) == (SERVICE, "confirmed_request")}
    actual = []
    for _, row in rows(run / "zeek/mms_var_attributes.log"):
        if row["pdu_type"] != "confirmed_request":
            continue
        pdu = requests.pop((row["uid"], row["pdu_seq"]))
        assert row["invoke_id"] == pdu["invoke_id"], row
        fields = {key: row[column] for key, column in (("scope", "object_scope"), ("domain", "object_domain"),
                                                      ("item", "object_item")) if row[column] != "-"}
        actual.append((int(row["invoke_id"]), fields))
        if fields:
            assert row["object_path"] == helpers["object_path"](fields), row
    expected = [(pdu["invoke_id"], pdu.get("variable", {})) for pdu in source]
    assert actual == expected and not requests, (run, actual, expected, requests)
    return actual


if __name__ == "__main__":
    tool, evidence = sys.argv[1:]
    helpers = runpy.run_path(tool)
    root = Path(evidence)
    assert check_requests(root / "basic", helpers) == [(0, {"scope": "vmd_specific", "item": "mu"})]
    for run in (root / "structure", root / "optional-address"):
        if run.exists():
            check_requests(run, helpers)
    print("Variable attributes request names, scopes and PDU links match")
