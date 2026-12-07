#!/usr/bin/env python3
"""Check the dual replay output for the archived two-float Read capture."""
# Run a fresh replay and use a copy of its logs for the negative checks.
# @TEST-REQUIRES: test -n "$MMS_READ_REPLAY"
# @TEST-EXEC: replay-mms "${MMS_READ_REPLAY_PCAP:?}" "$PWD/replay" "${MMS_READ_REPLAY_SURICATA:?}" "${MMS_READ_REPLAY_ZEEK_HOST:?}" "${MMS_READ_REPLAY_ZEEK_CHECKOUT:?}" "${MMS_READ_REPLAY_ZEEK_BINARY:-}"
# @TEST-EXEC: python3 %INPUT replay
# @TEST-EXEC: cp -r replay altered
# @TEST-EXEC: sed -i 's/0x08449a5000/0x08449a5001/g' altered/zeek/mms_var_access.log
# @TEST-EXEC-FAIL: python3 %INPUT altered 2> value.err
# @TEST-EXEC: grep -F 'Zeek response value' value.err
# @TEST-EXEC: rm altered/zeek/mms_var_access.log
# @TEST-EXEC-FAIL: python3 %INPUT altered 2> missing.err
# @TEST-EXEC: grep -F 'mms_var_access.log' missing.err

import argparse
import hashlib
import json
import struct
from pathlib import Path

CAPTURE_SHA256 = "3d0f70cb1d8c037ef4302ff04a80a9f2367a193734c098b9af0c38aaeabd284c"
OBJECTS = ["TestDomain/MMXU1$MX$TotW$mag$f", "TestDomain/MMXU1$MX$TotVAr$mag$f"]
VALUES = [1234.5, -567.8900146484375]


def expect(label, actual, expected):
    if actual != expected:
        raise ValueError(f"{label}: expected {expected!r}, got {actual!r}")


def zeek_rows(path):
    fields = []
    rows = []
    for line in path.read_text().splitlines():
        if line.startswith("#fields\t"):
            fields = line.split("\t")[1:]
        elif line and not line.startswith("#"):
            values = line.split("\t")
            expect("Zeek log column count", len(values), len(fields))
            rows.append(dict(zip(fields, values)))
    return rows


def check(run):
    # Match the archived pcap and both engines' input hashes to the reference capture.
    expect("archived input", hashlib.sha256((run / "input.pcap").read_bytes()).hexdigest(), CAPTURE_SHA256)
    for side in ["suricata", "zeek"]:
        expect(f"{side} input SHA", (run / side / "input.sha256").read_text().split(), [CAPTURE_SHA256, "-"])

    with (run / "suricata/eve.json").open() as stream:
        events = (json.loads(line) for line in stream)
        pdus = [e["iec61850_mms"] for e in events if e["event_type"] == "iec61850_mms"]
    expect("EVE PDU order", [p["pdu_type"] for p in pdus], [
        "initiate_request", "initiate_response", "confirmed_request", "confirmed_response",
        "conclude_request", "conclude_response",
    ])
    # The middle two PDUs form the Read call between session setup and teardown.
    request, response = pdus[2:4]
    for pdu, direction in [(request, "request"), (response, "response")]:
        expect("EVE Read call", (pdu["service"], pdu["invoke_id"], pdu["direction"]), ("read", 1, direction))
    names = [f'{v["domain"]}/{v["item"]}' for v in request["variables"]]
    expect("EVE request objects", names, OBJECTS)
    expect("EVE result count", (response["result_count"], len(response["results"])), (2, 2))
    for item, expected in zip(response["results"], VALUES):
        expect("EVE Read result", (item["success"], item["data"]["type"], item["data"]["value"]),
               (True, "floating-point", expected))

    # Check PDU delivery and script loading before inspecting the variable log.
    zeek = run / "zeek"
    counts = [line for line in (zeek / "engine.log").read_text().splitlines() if line.startswith("mms_pdu_count=")]
    expect("Zeek PDU observer", counts, ["mms_pdu_count=6"])
    if not any(line.strip().endswith("/scripts/var_access.zeek")
               for line in (zeek / "loaded_scripts.log").read_text().splitlines()):
        raise ValueError("Zeek did not load the variable log script; inspect zeek/loaded_scripts.log")
    # Zeek writes one row per variable in each direction, in request object order.
    rows = zeek_rows(zeek / "mms_var_access.log")
    expect("Zeek operations", [row["operation"] for row in rows], ["read_request"] * 2 + ["read"] * 2)
    expect("Zeek connection count", len({row["uid"] for row in rows}), 1)
    for row, name in zip(rows, OBJECTS * 2):
        expect("Zeek Read call", row["invoke_id"], "1")
        expect("Zeek object", row["object_path"], "domain:" + name)
    for row, expected in zip(rows[2:], VALUES):
        expect("Zeek response success", row["success"], "T")
        data = json.loads(row["value"])
        expect("Zeek response type", data["type"], "floating_point")
        literal = data["value"]
        expect("Zeek float prefix", literal[:2], "0x")
        # The 0x08 format byte precedes four bytes of big-endian IEEE 754 binary32.
        raw = bytes.fromhex(literal[2:])
        expect("Zeek float size and format", (len(raw), raw[:1]), (5, b"\x08"))
        expect("Zeek response value", struct.unpack(">f", raw[1:])[0], expected)
    print("MMS PDUs=6, invoke_id=1, Read requests/responses: EVE=1/1, Zeek rows=2/2")
    for name, value in zip(names, VALUES):
        print(f"{name} floating-point {value}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="output directory of replay-mms")
    args = parser.parse_args()
    try:
        check(args.run)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Read replay failed in {args.run}: {error}\n")
