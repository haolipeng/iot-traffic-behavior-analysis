#!/usr/bin/env python3
"""Check confirmed and unconfirmed service metadata using the issue's replays."""
# @TEST-REQUIRES: test -n "$MMS_SERVICE_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$MMS_SERVICE_REPLAYS"

import csv
import json
import sys
from collections import Counter
from pathlib import Path


def main(root):
    for service in ("unsolicited-status", "event-notification"):
        path = root / f"mms-expect-service-{service}" / "zeek/engine.log"
        log = path.read_text()
        assert "field value missing" not in log, f"{path}: {log}"
    for name, services in {
        "define-delete-named-variable-list": {"define_named_variable_list", "delete_named_variable_list"},
        "identify": {"identify"},
        "unsolicited-status": {"unsolicited_status"},
        "event-notification": {"event_notification"},
    }.items():
        run = root / f"mms-expect-service-{name}"
        with (run / "suricata/eve.json").open() as stream:
            records = [json.loads(line) for line in stream]
        expected = Counter()
        for event in records:
            pdu = event.get("iec61850_mms", {})
            if pdu.get("service") in services:
                expected[(pdu["service"], pdu["pdu_type"], pdu.get("invoke_id"),
                          event["src_ip"], event["src_port"], event["dest_ip"], event["dest_port"])] += 1
        assert {key[0] for key in expected} == services, (run, expected)
        actual = Counter()
        with (run / "zeek/mms-pdus.tsv").open() as stream:
            for row in csv.DictReader(stream, delimiter="\t"):
                if row["service"] in services:
                    origin = row["orig_h"], int(row["orig_p"])
                    responder = row["resp_h"], int(row["resp_p"])
                    src, dst = (origin, responder) if row["is_orig"] == "T" else (responder, origin)
                    invoke = None if row["invoke_id"] == "-" else int(row["invoke_id"])
                    actual[(row["service"], row["pdu_type"], invoke, *src, *dst)] += 1
        assert expected == actual, (run, expected - actual, actual - expected)
    print("Four replays match service, PDU direction and optional invoke ID")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
