"""Check that Read comparison uses only native per-PDU JSON data."""
# @TEST-REQUIRES: test -n "$MMS_JSON_READ_REPLAY"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_READ_REPLAY"

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

comparator, original = map(Path, sys.argv[1:])


def compare(run, expected_status):
    result = subprocess.run([sys.executable, str(comparator), str(run), "--service", "read"],
                            capture_output=True, text=True)
    assert result.returncode == expected_status, (result.returncode, result.stdout, result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    return next(row for row in records if row["pdu_type"] == "confirmed_response")


with tempfile.TemporaryDirectory() as tmp:
    run = Path(tmp) / "run"
    shutil.copytree(original, run)
    # Keep the independent observation, but exclude both legacy variable logs.
    for name in ("mms_var_access.log", "mms_varlist_access.log"):
        (run / "zeek" / name).unlink(missing_ok=True)
    response = compare(run, 0)
    assert response["status"] == "match"
    assert [row["data"]["value"] for row in response["actual"]["results"]] == [
        1234.5, -567.8900146484375,
    ]

    output = run / "zeek" / "mms_pdu.log"
    original_text = output.read_text()
    for mutation in ("reorder", "drop", "type"):
        packets = [json.loads(line) for line in original_text.splitlines()]
        read = next(row for row in packets if row.get("service") == "read"
                    and row["pdu_type"] == "confirmed_response")
        if mutation == "reorder":
            read["results"].reverse()
        elif mutation == "drop":
            read["results"].pop()
        else:
            read["results"][0]["data"]["value"] = "1234.5"
        output.write_text("".join(json.dumps(packet) + "\n" for packet in packets))
        assert "results" in compare(run, 1)["differences"], mutation
