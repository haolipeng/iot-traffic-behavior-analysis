#!/usr/bin/env python3
"""Verify that the archived domain download has four matched calls."""
import json
from pathlib import Path
import runpy
import sys

CALLS = {
    301: "initiate_download_sequence",
    302: "download_segment",
    303: "download_segment",
    304: "terminate_download_sequence",
}


def main(tool, run, observations=None):
    helpers = runpy.run_path(tool)
    helpers["verify_run"](run)
    with (run / "suricata/eve.json").open() as stream:
        eve = [pdu for line in stream if (pdu := json.loads(line).get("iec61850_mms", {}))
               and pdu.get("service") in CALLS.values()]
    rows = [row for _, row in helpers["zeek_log_rows"](run / "zeek/mms_pdu.log")
            if row["service"] in CALLS.values()]
    expected = [(kind, invoke, service) for invoke, service in CALLS.items()
                for kind in ("confirmed_request", "confirmed_response")]
    assert [(p["pdu_type"], p["invoke_id"], p["service"]) for p in eve] == expected, eve
    assert [(r["pdu_type"], int(r["invoke_id"]), r["service"]) for r in rows] == expected, rows
    for request, response in zip(rows[::2], rows[1::2]):
        assert response["call_status"] == "matched" and response["request_pdu_seq"] == request["pdu_seq"]
    weird_log = run / "zeek/weird.log"
    if weird_log.exists():
        assert not any(row["name"] == "mms_parse_error" for _, row in helpers["zeek_log_rows"](weird_log))
    segments = [p for p in eve if p["pdu_type"] == "confirmed_response" and p["service"] == "download_segment"]
    assert [(p["domain_data_length"], p["domain_more_follows"]) for p in segments] == [(16, True), (16, False)]

    if observations is not None:
        assert observations.read_text().splitlines() == [
            "301 initiate_download_sequence",
            "302 download_segment 16 T",
            "303 download_segment 16 F",
            "304 terminate_download_sequence",
        ]
    print("Download calls 301–304 match; segment lengths and continuation flags are 16/T and 16/F")


if __name__ == "__main__":
    main(sys.argv[1], *map(Path, sys.argv[2:]))
