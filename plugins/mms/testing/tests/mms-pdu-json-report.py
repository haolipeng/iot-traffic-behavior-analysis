"""Check default summary, explicit detail and explicit disabled projections."""
# @TEST-REQUIRES: test -n "$MMS_JSON_REPORT_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_JSON_REPORT_REPLAYS"

import json
from pathlib import Path
import subprocess
import sys

comparator, directory = map(Path, sys.argv[1:])
for mode in ("default", "detail", "off"):
    run = directory / mode
    reports = [row for line in (run / "zeek/mms_pdu.log").read_text().splitlines()
               if (row := json.loads(line)).get("service") == "information_report"]
    report, = reports
    assert "invoke_id" not in report
    if mode == "off":
        assert "iec61850_report" not in report and "result_count" not in report
    else:
        assert report["iec61850_report"]["rpt_id"] == "FixtureReport"
        assert report["iec61850_report"]["inclusion_count"] == 1
        assert report["result_count"] == 4
    if mode == "detail":
        assert len(report["results"]) == 4
        assert report["results"][-1]["data"] == {"type": "unsigned", "value": 7}
    else:
        assert "results" not in report
    result = subprocess.run([sys.executable, str(comparator), str(run), "--service", "information_report"],
                            capture_output=True, text=True)
    assert result.returncode == 0, (mode, result.stdout, result.stderr)
