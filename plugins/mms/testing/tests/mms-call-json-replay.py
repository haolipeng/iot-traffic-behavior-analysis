"""Check call association and error projection in same-capture JSON replays."""
# @TEST-REQUIRES: test -n "$MMS_CALL_JSON_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_CALL_JSON_REPLAYS"

import json
from pathlib import Path
import runpy
import sys


def load_run(run):
    with (run / "suricata/eve.json").open() as eve:
        source = [(event, event["iec61850_mms"]) for line in eve
                  if "iec61850_mms" in (event := json.loads(line))]
    with (run / "zeek/mms_pdu.log").open() as target:
        return source, [json.loads(line) for line in target]


def check_direction(event, actual, direction):
    conn = actual["id"]
    orig = (conn["orig_h"], conn["orig_p"]["port"])
    resp = (conn["resp_h"], conn["resp_p"]["port"])
    endpoints = orig, resp
    if direction == "resp_to_orig":
        endpoints = resp, orig
    assert actual["direction"] == direction, actual
    assert endpoints == ((event["src_ip"], event["src_port"]), (event["dest_ip"], event["dest_port"])), actual


def check_call(source, target, kind, invoke, direction):
    (event, expected), = [(event, row) for event, row in source
                          if row["pdu_type"] == kind and row.get("invoke_id") == invoke]
    actual, = [row for row in target if row["pdu_type"] == kind and row.get("invoke_id") == invoke]
    check_direction(event, actual, direction)
    return expected, actual


def check_error_calls(root):
    source, target = load_run(root / "read-error")
    expected, error = check_call(source, target, "confirmed_error", 303731, "resp_to_orig")
    _, request = check_call(source, target, "confirmed_request", 303731, "orig_to_resp")
    assert "service" not in expected and "service" not in error, error
    assert error["uid"] == request["uid"] and error["call_status"] == "matched", error
    assert error["request_pdu_seq"] == request["pdu_seq"], error
    assert error["request_service"] == request["service"] == "get_variable_access_attributes", error
    for key, value in {"error_class": "access", "error_code": "object-non-existent"}.items():
        assert expected[key] == value and error.get(key) == value, (key, expected, error)

    expected, response = check_call(source, target, "confirmed_response", 303732, "resp_to_orig")
    _, request = check_call(source, target, "confirmed_request", 303732, "orig_to_resp")
    assert response["uid"] == request["uid"] and response["call_status"] == "matched", response
    assert response["request_pdu_seq"] == request["pdu_seq"], response
    assert response["service"] == "read" and "error_class" not in response and "error_code" not in response
    assert response["results"] == expected["results"] == [
        {"success": False, "error": {"code": 10, "name": "object-non-existent"}},
    ], response


def check_orphan_errors(root):
    source, target = load_run(root / "orphan-error")
    for invoke, error_class, error_code in ((7, "access", "object-non-existent"), (8, "others", "42")):
        expected, error = check_call(source, target, "confirmed_error", invoke, "resp_to_orig")
        assert error["call_status"] == "unmatched", error
        assert {"service", "request_pdu_seq", "request_service"}.isdisjoint(error), error
        assert error["error_class"] == expected["error_class"] == error_class, error
        assert error["error_code"] == expected["error_code"] == error_code, error


def check_orphan_write(root):
    source, target = load_run(root / "orphan")
    expected, response = check_call(source, target, "confirmed_response", 1, "resp_to_orig")
    assert response["service"] == "write" and response["call_status"] == "unmatched", response
    assert "request_pdu_seq" not in response and "request_service" not in response, response
    assert response["write_results"] == expected["write_results"] == [{"success": True}], response


def check_management(run, kinds, invoke_ids=None):
    source, target = load_run(run)
    expected = [(event, row) for event, row in source if row["pdu_type"] in kinds]
    actual = [row for row in target if row["pdu_type"] in kinds]
    assert {row["pdu_type"] for _, row in expected} == kinds, expected
    assert len(expected) == len(actual), (run, expected, actual)
    if invoke_ids is not None:
        assert [row.get("invoke_id") for _, row in expected] == invoke_ids, expected
    for (event, source_row), target_row in zip(expected, actual, strict=True):
        direction = {"request": "orig_to_resp", "response": "resp_to_orig"}[source_row["direction"]]
        check_direction(event, target_row, direction)
        expected_fields = {key: value for key, value in source_row.items() if key != "direction"}
        actual_fields = {key: value for key, value in target_row.items()
                         if key not in {"ts", "uid", "id", "pdu_seq", "direction"}}
        assert expected_fields == actual_fields, (run, expected_fields, actual_fields)


def check_same_id(run, compare):
    pairs = list(compare(run, None))
    assert len(pairs) == 8 and all(row["status"] == "match" for row in pairs), pairs
    _, target = load_run(run)
    requests = {(row["uid"], row["pdu_seq"]): row for row in target
                if row["pdu_type"] == "confirmed_request"}
    links = set()
    for response in (row for row in target if row["pdu_type"] == "confirmed_response"):
        request = requests[response["uid"], response["request_pdu_seq"]]
        assert request["invoke_id"] == response["invoke_id"] == 7, response
        assert request["direction"] != response["direction"], response
        assert response["call_status"] == "matched" and response["request_service"] == "identify", response
        links.add((response["id"]["orig_p"]["port"], response["pdu_seq"], request["pdu_seq"]))
    assert links == {(41000, 5, 3), (41000, 6, 4), (41000, 8, 7), (41001, 4, 3)}, links


if __name__ == "__main__":
    comparator, root = map(Path, sys.argv[1:])
    helpers = runpy.run_path(str(comparator))
    for name in ("read-error", "orphan", "cancel", "reject", "orphan-error"):
        helpers["verify_run"](root / name)
    check_error_calls(root)
    check_orphan_write(root)
    check_orphan_errors(root)
    check_management(root / "read-error", {"initiate_request", "initiate_response",
                                           "conclude_request", "conclude_response"})
    check_management(root / "cancel", {"cancel_request", "cancel_response"}, [42, 42])
    check_management(root / "reject", {"reject"}, [0, None])
    check_same_id(root / "same-id", helpers["compare"])
    print("ConfirmedError, Read, Write, management PDUs and legal invoke-ID reuse matched")
