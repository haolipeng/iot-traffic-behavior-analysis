"""Replay evidence for synthesized success responses and retention boundaries."""
# @TEST-REQUIRES: test -n "$MMS_JSON_SYNTHETIC_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_SYNTHETIC_REPLAYS"

import json
from pathlib import Path
import runpy
import subprocess
import sys

comparator, directory = map(Path, sys.argv[1:])
compare = runpy.run_path(str(comparator))["compare"]
for service in (
    "initiate_upload_sequence", "upload_segment", "terminate_upload_sequence",
    "request_domain_download", "request_domain_upload", "load_domain_content",
    "store_domain_content",
):
    run = directory / ("mms-expect-service-" + service.replace("_", "-"))
    rows = list(compare(run, {service}))
    assert [(row["pdu_type"], row["status"]) for row in rows] == [
        ("confirmed_request", "match"), ("confirmed_response", "match")
    ], (service, rows)

for name, service, field, expected_value in (
    ("read-result-limit", "read", "original_count", 256),
    ("named-list-member-limit", "get_named_variable_list_attributes", "variable_list_truncation_reason", "variable_limit"),
    ("report-result-limit", "information_report", "original_count", 2048),
):
    run = directory / ("mms-expect-service-" + name)
    row, = compare(run, {service})
    assert row["status"] == "match" and row["actual"][field] == expected_value, (name, row["differences"])

row, = compare(directory / "mms-expect-service-read-generalized-time", {"read"})
assert row["status"] == "match", row
assert row["actual"]["results"] == [
    {"success": True, "data": {"type": "unknown", "tag": 11, "value_hex": b"20240101120000Z".hex()}},
    {"success": True, "data": {"type": "boolean", "value": True}},
], row

row, = compare(directory / "mms-expect-service-read-real", {"read"})
assert row["pdu_type"] == "confirmed_response" and row["status"] == "match", row
assert row["actual"]["result_count"] == 3, row
assert row["actual"]["results"] == [
    {"success": True, "data": {"type": "unknown", "tag": 8, "value_hex": "800101"}},
    {"success": True, "data": {"type": "boolean", "value": True}},
    {"success": True, "data": {
        "type": "structure", "truncated": False,
        "children": [{"index": 0, "type": "unknown", "tag": 8, "value_hex": ""}],
    }},
], row

rows = list(compare(directory / "mms-expect-service-obtain-source-server", {"obtain_file"}))
request, response = rows
assert request["status"] == "match" and response["status"] == "match"
assert request["actual"]["file_source_server_present"] is True
assert request["actual"]["file_source_server_raw"] == "a007060528ca220201"

row, = compare(directory / "mms-expect-service-report-unsupported-vas", {"information_report"})
assert row["status"] == "match"
assert row["actual"]["variable_access_unsupported_tag"] == 2
assert not {"variables", "variable_list_name"} & row["actual"].keys()

result = subprocess.run(
    [sys.executable, str(comparator), str(directory / "mms-expect-service-upload-segment"), "--all-services"],
    capture_output=True, text=True,
)
assert result.returncode == 0, (result.stdout, result.stderr)
assert {line["service"] for line in map(json.loads, result.stdout.splitlines())} == {"upload_segment"}
