"""Verify all download request and response projections on the archived capture."""
# @TEST-REQUIRES: test -n "$MMS_JSON_DOMAIN_REPLAY"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_DOMAIN_REPLAY"

import json
from pathlib import Path
import subprocess
import sys

comparator, run = map(Path, sys.argv[1:])
calls = {
    301: "initiate_download_sequence",
    302: "download_segment",
    303: "download_segment",
    304: "terminate_download_sequence",
}
rows = [json.loads(line) for line in (run / "zeek/mms_pdu.log").read_text().splitlines()]
rows = [row for row in rows if row.get("service") in calls.values()]
assert len(rows) == 8, rows
assert rows[0]["domain_name"] == "IED1LD0"
assert rows[0]["domain_capabilities"] == ["firmware"]
assert rows[0]["domain_sharable"] is False
for req, resp in zip(rows[::2], rows[1::2]):
    assert req["domain_name"] == "IED1LD0" and "domain_name" not in resp
    assert resp["call_status"] == "matched" and resp["request_pdu_seq"] == req["pdu_seq"]
assert [(row["domain_data_length"], row["domain_more_follows"])
        for row in rows[1::2] if row["service"] == "download_segment"] == [(16, True), (16, False)]

args = [sys.executable, str(comparator), str(run)]
for service in dict.fromkeys(calls.values()):
    args.extend(("--service", service))
result = subprocess.run(args, capture_output=True, text=True)
assert result.returncode == 0, (result.stdout, result.stderr)
assert len(result.stdout.splitlines()) == 8
