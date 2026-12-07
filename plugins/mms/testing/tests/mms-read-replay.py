#!/usr/bin/env python3
"""Check Read values in same-capture Suricata and Zeek replays."""
# @TEST-REQUIRES: test -n "$MMS_READ_OPTIONAL" && test -n "$MMS_READ_FAILURE"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_READ_OPTIONAL" "$MMS_READ_FAILURE"

import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def checked_responses(tool, run):
    result = subprocess.run([sys.executable, str(tool), str(run), "--service", "read"],
                            capture_output=True, text=True)
    assert result.returncode == 0, (run, result.stdout, result.stderr)
    return [r for line in result.stdout.splitlines()
            if (r := json.loads(line))["pdu_type"] == "confirmed_response"]


def check(tool, run, value_type, value):
    response, = checked_responses(tool, run)
    member, = response["members"]
    assert member["actual"] == member["expected"], member
    assert (member["actual"]["type"], member["actual"]["value"]) == (value_type, value), member


def check_tree(tool, directory, fixture, kind, counts, truncated):
    responses = checked_responses(tool, directory / fixture)
    nodes = [response["members"][0]["actual"] for response in responses]
    assert [node["type"] for node in nodes] == [kind] * len(counts)
    assert [len(node["value"]) for node in nodes] == counts
    assert [node["truncated"] for node in nodes] == truncated


def check_times(tool):
    project = runpy.run_path(str(tool))["zeek_data"]
    assert project({"type": "binary_time", "value": "0x000003e80002"}) == {
        "type": "binary-time", "value": (1000, 2)
    }
    assert project({"type": "utc_time", "value": "0x0000000201020380"}) == {
        "type": "utc-time", "value": (2, 0x010203, 0x80)
    }


def check_result_metadata(tool, run):
    response, = checked_responses(tool, run)
    assert response["result_metadata"]["actual"] == {
        "result_count": 1, "truncated": False, "original_count": None, "truncation_reason": None,
    }, response

    with tempfile.TemporaryDirectory() as tmp:
        altered = Path(tmp) / "run"
        shutil.copytree(run, altered)
        log = altered / "zeek/mms_pdu.log"
        lines = log.read_text().splitlines(keepends=True)
        fields = next(line.strip().split("\t")[1:] for line in lines if line.startswith("#fields\t"))
        idx = next(i for i, line in enumerate(lines) if "\tconfirmed_response\tread\t" in line)
        row = lines[idx].rstrip("\n").split("\t")
        row[fields.index("truncated")] = "T"
        lines[idx] = "\t".join(row) + "\n"
        log.write_text("".join(lines))
        result = subprocess.run([sys.executable, str(tool), str(altered), "--service", "read"],
                                capture_output=True, text=True)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert any("truncated" in r["differences"] for line in result.stdout.splitlines()
                   if (r := json.loads(line))["pdu_type"] == "confirmed_response")


if __name__ == "__main__":
    tool, optional, failure = map(Path, sys.argv[1:])
    check(tool, optional, "visible-string", "201507221626")
    check(tool, failure, "access-error", "object-non-existent")
    print("Optional Read variable specification and failed AccessResult match")
    check_times(tool)
    if trees := os.environ.get("MMS_READ_TREES"):
        directory = Path(trees)
        check_tree(tool, directory, "mms-data-read-budget-structure", "structure", [4095, 4095], [False, True])
        check_tree(tool, directory, "mms-data-read-budget-array", "array", [4095, 4095], [False, True])
        check_tree(tool, directory, "mms-data-read-depth-propagation", "structure", [2], [True])
        print("Read structure, array, unknown child and depth budget match")
    if limits := os.environ.get("MMS_READ_COUNTS"):
        check_result_metadata(tool, Path(limits))
        print("Read AccessResult metadata matches and detects an altered truncation flag")
