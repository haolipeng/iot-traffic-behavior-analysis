#!/usr/bin/env python3
"""Check GetNameList projections in same-capture offline replays."""
# @TEST-REQUIRES: test -n "$MMS_NAME_LIST_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_NAME_LIST_REPLAYS"

import json
from pathlib import Path
import runpy
import sys


REQUEST_FIELDS = ("object_class", "object_scope", "domain", "continue_after")


def check_requests(run, helpers):
    helpers["verify_run"](run)
    requests = []
    with (run / "suricata/eve.json").open() as stream:
        for line in stream:
            pdu = json.loads(line).get("iec61850_mms", {})
            if (pdu.get("service"), pdu.get("pdu_type")) == ("get_name_list", "confirmed_request"):
                requests.append((pdu["invoke_id"], {key: pdu[key] for key in REQUEST_FIELDS if key in pdu}))

    logs = helpers["zeek_log_rows"](run / "zeek/mms_pdu.log")
    actual = [(int(row["invoke_id"]), helpers["zeek_json"](row["name_list_request"]))
              for _, row in logs if (row["service"], row["pdu_type"]) == ("get_name_list", "confirmed_request")]
    assert actual == requests, (run, requests, actual)
    return actual


if __name__ == "__main__":
    tool, evidence = sys.argv[1:]
    root = Path(evidence)
    helpers = runpy.run_path(tool)
    actual = check_requests(root / "mms-expect-get-name-list-continue-after", helpers)
    assert actual == [(1, {"object_class": "domain", "object_scope": "vmd_specific", "continue_after": "generic"})]
    for run in sorted(root.iterdir()):
        if run.is_dir():
            check_requests(run, helpers)
    print("GetNameList request fields and pagination origin match")
