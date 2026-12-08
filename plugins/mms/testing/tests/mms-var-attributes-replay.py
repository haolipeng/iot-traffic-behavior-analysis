#!/usr/bin/env python3
"""Check GetVariableAccessAttributes logs against the replay evidence."""
# @TEST-REQUIRES: test -n "$MMS_VAR_ATTRIBUTES_REPLAY"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_VAR_ATTRIBUTES_REPLAY"

import json
from pathlib import Path
import runpy
import subprocess
import sys

SERVICE = "get_variable_access_attributes"


def compare(tool, run):
    result = subprocess.run([sys.executable, tool, run, "--service", SERVICE], capture_output=True, text=True)
    assert result.returncode == 0, (run, result.stdout[-2600:], result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert records and all(record["status"] == "match" for record in records), records
    return records


def check_call_rows(run, readers):
    pdu_log = run / "zeek/mms_pdu.log"
    log_rows = readers["zeek_log_rows"]
    with pdu_log.open() as stream:
        read_pdus = readers["json_pdu_rows"] if stream.read(1) == "{" else log_rows
    pdus = {(row["uid"], str(row["pdu_seq"])): row for _, row in read_pdus(pdu_log)
            if row.get("service") == SERVICE}
    rows = {(row["uid"], row["pdu_seq"]): row for _, row in log_rows(run / "zeek/mms_var_attributes.log")}
    assert set(pdus) == set(rows), run
    for key, pdu in pdus.items():
        if pdu["pdu_type"] == "confirmed_response":
            request = rows[pdu["uid"], str(pdu["request_pdu_seq"])]
            assert pdu["call_status"] == "matched" and rows[key]["object_path"] == request["object_path"], pdu
    return rows


def main(tool, root):
    readers = runpy.run_path(tool)
    cases = ("basic", "structure", "optional-address", "array", "wide-array")
    records = {case: compare(tool, root / case) for case in cases}
    basic_request, basic_response = records["basic"]
    assert basic_request["pdu_type"] == "confirmed_request", basic_request
    basic_variable = basic_request["actual"].get("variable", basic_request["actual"])
    assert basic_variable == {"scope": "vmd_specific", "item": "mu"}, basic_request
    assert basic_response["pdu_type"] == "confirmed_response", basic_response
    assert basic_response["actual"] == {
        "mms_deletable": False,
        "type_description": "boolean",
        "type_description_tree": {"kind": "boolean"},
    }, basic_response

    _, structure, _, control = records["structure"]
    types = structure["actual"]["type_description_tree"]["components"]
    assert [member["name"] for member in types] == ["mag", "q", "t"], types
    assert types[0]["type"]["components"][0] == {
        "name": "f", "type": {"kind": "floating-point", "format_width": 32, "exponent_width": 8}
    }, types[0]
    assert types[1]["type"]["bit_length"] == -13 and types[2]["type"]["kind"] == "utc-time"
    assert control["actual"]["type_description"] == "structure", control

    _, address = records["optional-address"]
    assert address["actual"] == {
        "mms_deletable": False,
        "address": {"symbolicAddress": "simple"},
        "type_description": "structure",
        "type_description_tree": structure["actual"]["type_description_tree"],
        "source_type_limit": "primitive_optional_address",
    }, address
    address_rows = check_call_rows(root / "optional-address", readers)
    detail = address_rows[address["uid"], str(address["pdu_seq"])]
    assert (detail["parse_status"], detail["parse_error"]) == ("ok", "none"), detail
    assert readers["zeek_json"](detail["address"]) == {"symbolicAddress": "simple"}, detail

    _, array = records["array"]
    assert array["actual"]["mms_deletable"] is True, array
    assert array["actual"]["type_description_tree"] == {
        "kind": "array", "number_of_elements": 2,
        "element_type": {"kind": "structure", "components": [
            {"name": "stVal", "type": {"kind": "boolean"}},
            {"type": {"kind": "integer", "width": 8}},
        ]},
    }, array
    _, wide = records["wide-array"]
    members = wide["actual"]["type_description_tree"]["element_type"]["components"]
    assert len(members) == 82 and members[-1]["name"] == "member-079-" + "x" * 80, wide
    for case in ("basic", "structure", "array", "wide-array"):
        check_call_rows(root / case, readers)
    print(f"{sum(map(len, records.values()))} GetVariableAccessAttributes PDUs match")


if __name__ == "__main__":
    compare_tool, evidence = sys.argv[1:]
    main(compare_tool, Path(evidence))
