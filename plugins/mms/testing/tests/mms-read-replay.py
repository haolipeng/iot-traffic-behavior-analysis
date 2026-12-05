#!/usr/bin/env python3
"""Check Read values in same-capture Suricata and Zeek replays."""
# @TEST-REQUIRES: test -n "$MMS_READ_OPTIONAL" && test -n "$MMS_READ_FAILURE"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_READ_OPTIONAL" "$MMS_READ_FAILURE"

import json
import subprocess
import sys
from pathlib import Path


def check(tool, run, value_type, value):
    result = subprocess.run([sys.executable, str(tool), str(run), "--service", "read"],
                            capture_output=True, text=True)
    assert result.returncode == 0, (run, result.stdout, result.stderr)
    responses = [r for line in result.stdout.splitlines()
                 if (r := json.loads(line))["pdu_type"] == "confirmed_response"]
    response, = responses
    member, = response["members"]
    assert member["actual"] == member["expected"], member
    assert (member["actual"]["type"], member["actual"]["value"]) == (value_type, value), member


if __name__ == "__main__":
    tool, optional, failure = map(Path, sys.argv[1:])
    check(tool, optional, "visible-string", "201507221626")
    check(tool, failure, "access-error", "object-non-existent")
    print("Optional Read variable specification and failed AccessResult match")
