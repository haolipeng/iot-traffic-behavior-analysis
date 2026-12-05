#!/usr/bin/env python3
"""Check the comparator against an unmodified replay and altered copies."""
# @TEST-REQUIRES: test -n "$MMS_COMPARE_READ" && test -n "$MMS_COMPARE_REPORT"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_COMPARE_READ" "$MMS_COMPARE_REPORT"

import csv
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def check(tool, run, code, status, service="read"):
    result = subprocess.run(
        [sys.executable, tool, str(run), "--service", service], capture_output=True, text=True
    )
    assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert any(record["status"] == status for record in records), records
    return records


def main(tool, read, report):
    records = check(tool, read, 0, "match")
    assert [record["status"] for record in records] == ["match", "match"], records
    assert [m["actual"]["value"] for m in records[1]["members"]] == [1234.5, -567.8900146484375]
    records = check(tool, report, 1, "zeek_pdu_missing", "information_report")
    assert len(records) == 2 and sum(len(record["eve_lines"]) for record in records) == 4, records
    assert all(record["invoke_id"] is None for record in records), records

    with tempfile.TemporaryDirectory() as tmp:
        run = Path(tmp) / "copy"
        shutil.copytree(read, run)
        log = run / "zeek/mms_var_access.log"
        original = log.read_text().splitlines(keepends=True)
        first, second = (
            [i for i, line in enumerate(original) if not line.startswith("#")][i] for i in (2, 3)
        )
        for variant, status, field in [
            ("swap", "member_mismatch", "object"),
            ("remove", "member_mismatch", "member_count"),
            ("type", "member_mismatch", "type"),
            ("missing", "business_log_missing", "member_count"),
        ]:
            changed = original.copy()
            if variant == "swap":
                changed[first], changed[second] = changed[second], changed[first]
            elif variant == "remove":
                del changed[first]
            elif variant == "type":
                changed[first] = changed[first].replace("floating_point", "integer")
            else:
                del changed[first:second + 1]
            log.write_text("".join(changed))
            records = check(tool, run, 1, status)
            assert any(field in record.get("differences", []) for record in records), records
        log.write_text("".join(original))

        sidecar = run / "zeek/mms-pdus.tsv"
        with sidecar.open() as stream:
            pdus = list(csv.DictReader(stream, delimiter="\t"))
        duplicate = pdus[2].copy()
        duplicate["seq"] = str(len(pdus) + 1)
        with sidecar.open("a") as stream:
            stream.write("\t".join(duplicate.values()) + "\n")
        (run / "zeek/engine.log").write_text("mms_pdu_count=7\n")
        check(tool, run, 1, "ambiguous_pdu")
    print("Read order, missing row, type, missing business log, duplicate PDU and one-sided report verified")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
