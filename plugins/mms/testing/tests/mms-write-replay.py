#!/usr/bin/env python3
"""Verify the ordered write projection against the issue's replay fixtures."""
# @TEST-REQUIRES: test -n "$MMS_WRITE_FIELDS" && test -n "$MMS_WRITE_TREE"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_WRITE_FIELDS" "$MMS_WRITE_TREE"

import json
import os
import runpy
import subprocess
import sys


def compare(tool, directory):
    result = subprocess.run([sys.executable, tool, directory, "--service", "write"],
                            capture_output=True, text=True)
    assert result.returncode == 0, (result.stdout[:1000], result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert records and all(r["status"] == "match" for r in records)
    return records


def main(tool, fields, tree):
    zeek_json = runpy.run_path(tool)["zeek_json"]
    assert zeek_json(r'{"value":"a\x5c"b"}') == {"value": 'a"b'}
    req, resp = compare(tool, fields)
    assert [item["object"] for item in req["actual"]] == ["domain:LD1/XCBR1$CO$Pos", "vmd:GlobalWrite"]
    assert resp["actual"] == [{"success": True}, {"success": False, "error": "object-access-denied"}]
    arrays = [r["actual"][0]["data"] for r in compare(tool, tree) if r["pdu_type"] == "confirmed_request"]
    assert [len(a["value"]) for a in arrays] == [4095, 4095]
    assert [a["truncated"] for a in arrays] == [False, True]
    print("Ordinary Write, ordered outcomes and nested value budgets match")
    if orphan := os.environ.get("MMS_WRITE_ORPHAN"):
        response, = compare(tool, orphan)
        assert response["call_status"] == "unmatched", response
        assert response["actual"] == [{"success": True}], response
        print("Orphan Write response matches its on-wire result")


if __name__ == "__main__":
    main(*sys.argv[1:])
