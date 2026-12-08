#!/usr/bin/env python3
"""Compare MMS service projections in a replay-mms run.

Emit one JSON record per paired PDU or unresolved group, with 1-based log lines.
Repeated keys pair in observation order only when both sides have equal counts
and a single connection identity each. When replay uses --log-pdu, Zeek
business rows are linked by connection UID and PDU sequence. Older replays
use the business log timestamp and report collisions as ambiguous. JSON PDU
records are compared directly with EVE without loading legacy business rows.
Exit 1 for differences or incomplete evidence, and 2 for invalid replay input.
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import re
import struct
from collections import defaultdict
from pathlib import Path

OPERATIONS = {
    "read_request": ("read", "confirmed_request"),
    "read": ("read", "confirmed_response"),
    "report": ("information_report", "unconfirmed"),
}
PDU_FIELDS = {"pdu_type", "service", "direction", "invoke_id"}
ZEEK_METADATA = PDU_FIELDS | {"ts", "id", "uid", "pdu_seq", "call_status",
                              "request_service", "request_pdu_seq"}
PDU_COLUMNS = "seq ts uid orig_h orig_p resp_h resp_p is_orig pdu_type service invoke_id".split()
NAME_LIST_REQUEST_FIELDS = ("object_class", "object_scope", "domain", "continue_after")
NAME_LIST_RESPONSE_FIELDS = ("identifier_count", "more_follows", "name_list_truncated",
                             "name_list_truncation_reason", "name_list_parse_error")
DOMAIN_SERVICES = ("initiate_download_sequence", "download_segment", "terminate_download_sequence")
FILE_SERVICES = ("file_open", "file_read", "file_close", "file_directory",
                 "obtain_file", "file_rename", "file_delete")
VAR_ATTRIBUTES = "get_variable_access_attributes"
VARLIST_ATTRIBUTES = "get_named_variable_list_attributes"
ATTRIBUTE_LOGS = {
    VAR_ATTRIBUTES: "mms_var_attributes.log",
    VARLIST_ATTRIBUTES: "mms_varlist_attributes.log",
}


def endpoint(address, port):
    return str(ipaddress.ip_address(address)), int(port)


def verify_run(run):
    digest = hashlib.sha256()
    with (run / "input.pcap").open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    for side in ("suricata", "zeek"):
        if (run / side / "input.sha256").read_text().split() != [digest.hexdigest(), "-"]:
            raise ValueError(f"{side}/input.sha256 does not identify input.pcap")
        if (run / side / "engine.exit").read_text().strip() != "0":
            raise ValueError(f"{side} replay did not complete successfully")


def eve_pdus(path, services, json_mode=False):
    groups = defaultdict(list)
    connections = defaultdict(set)
    pending = {}
    with path.open() as stream:
        for line_no, line in enumerate(stream, 1):
            event = json.loads(line)
            if event["event_type"] != "iec61850_mms":
                continue
            pdu = event.get("iec61850_mms")
            if pdu is None:
                continue
            service, kind, invoke = pdu.get("service"), pdu["pdu_type"], pdu.get("invoke_id")
            src = endpoint(event["src_ip"], event["src_port"])
            dst = endpoint(event["dest_ip"], event["dest_port"])
            identity = event["flow_id"]
            connections[frozenset((src, dst))].add(identity)
            service_projection = service in ("write", "get_name_list", *ATTRIBUTE_LOGS) and kind in (
                "confirmed_request", "confirmed_response")
            if service not in services or (not json_mode and not service_projection
                                           and (service, kind) not in OPERATIONS.values()):
                continue
            variables = pdu.get("variables")
            if kind == "confirmed_request":
                call = identity, src, dst, invoke
                pending[call] = variables if call not in pending else None
            elif kind == "confirmed_response":
                variables = pending.pop((identity, dst, src, invoke), None)
            groups[src, dst, service, kind, invoke].append((line_no, identity, pdu, variables))
    return groups, connections


def zeek_log_rows(path):
    fields = []
    with path.open() as stream:
        for line_no, line in enumerate(stream, 1):
            line = line.rstrip("\n")
            if line.startswith("#fields\t"):
                fields = line.split("\t")[1:]
            elif line and not line.startswith("#"):
                yield line_no, dict(zip(fields, line.split("\t"), strict=True))


def json_pdu_rows(path):
    with path.open() as stream:
        for number, line in enumerate(stream, 1):
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"expected an object in {path}:{number}")
            yield number, row


def zeek_endpoints(row):
    if "id" in row:
        connection = row["id"]
        return (endpoint(connection["orig_h"], connection["orig_p"]["port"]),
                endpoint(connection["resp_h"], connection["resp_p"]["port"]))

    return (endpoint(row["id.orig_h"], row["id.orig_p"]),
            endpoint(row["id.resp_h"], row["id.resp_p"]))


def zeek_pdus(directory, services, sequence_mode, json_mode):
    groups = defaultdict(list)
    connections = defaultdict(set)
    connection_sequences = defaultdict(int)
    pdu_metadata = {}
    read_pdus = json_pdu_rows if json_mode else zeek_log_rows
    pdu_log = read_pdus(directory / "mms_pdu.log") if sequence_mode else None
    with (directory / "mms-pdus.tsv").open(newline="") as stream:
        observations = csv.DictReader(stream, delimiter="\t")
        if observations.fieldnames != PDU_COLUMNS:
            raise ValueError("invalid mms-pdus.tsv header")
        count = 0
        for count, row in enumerate(observations, 1):
            if int(row["seq"]) != count or row["is_orig"] not in ("T", "F"):
                raise ValueError(f"invalid Zeek PDU observation {count}")
            service, kind = row["service"], row["pdu_type"]
            orig = endpoint(row["orig_h"], row["orig_p"])
            resp = endpoint(row["resp_h"], row["resp_p"])
            uid = row["uid"]
            connections[frozenset((orig, resp))].add(uid)
            link = row["ts"]
            if pdu_log is not None:
                connection_sequences[uid] += 1
                link = connection_sequences[uid]
                _, logged = next(pdu_log, (None, None))
                direction = "orig_to_resp" if row["is_orig"] == "T" else "resp_to_orig"
                invoke = int(row["invoke_id"]) if row["invoke_id"] != "-" else None
                if json_mode and logged is not None:
                    actual_invoke = logged.get("invoke_id")
                    if actual_invoke is not None and type(actual_invoke) is not int:
                        raise ValueError(f"invalid invoke_id type at Zeek PDU {count}")
                else:
                    actual_invoke = None if logged is None or logged["invoke_id"] == "-" else int(logged["invoke_id"])
                if (logged is None or
                    (logged["uid"], int(logged["pdu_seq"]), *zeek_endpoints(logged),
                     logged["direction"], logged["pdu_type"], logged.get("service", "-"), actual_invoke)
                    != (uid, link, orig, resp, direction, kind, service, invoke)):
                    raise ValueError(f"mms_pdu.log disagrees with Zeek PDU observation {count}")
                pdu_metadata[count] = logged
            if service not in services:
                continue
            src, dst = (orig, resp) if row["is_orig"] == "T" else (resp, orig)
            invoke = None if row["invoke_id"] == "-" else int(row["invoke_id"])
            row_key = uid, orig, resp, service, kind, invoke, link
            groups[src, dst, service, kind, invoke].append((count, row_key))
    counts = [line for line in (directory / "engine.log").read_text().splitlines()
              if line.startswith("mms_pdu_count=")]
    if counts != [f"mms_pdu_count={count}"]:
        raise ValueError("mms-pdus.tsv disagrees with the Zeek PDU count")
    if pdu_log is not None and next(pdu_log, None) is not None:
        raise ValueError("mms_pdu.log contains extra PDU rows")
    if not sequence_mode and count and "mms::log_pdu=T" in (directory / "environment.txt").read_text():
        raise ValueError("mms_pdu.log is missing from a replay that enabled it")
    return groups, connections, pdu_metadata


def zeek_members(path, services, sequence_mode):
    groups = defaultdict(list)
    if not path.exists():
        return groups
    for line_no, row in zeek_log_rows(path):
        service, kind = OPERATIONS.get(row["operation"], (None, None))
        if row["operation"] in ATTRIBUTE_LOGS and row.get("pdu_type") in ("confirmed_request", "confirmed_response"):
            service, kind = row["operation"], row["pdu_type"]
        if service not in services:
            continue
        orig, resp = zeek_endpoints(row)
        invoke = None if row["invoke_id"] == "-" else int(row["invoke_id"])
        link = row["ts"]
        if sequence_mode:
            link = None if row["pdu_seq"] == "-" else int(row["pdu_seq"])
        groups[row["uid"], orig, resp, service, kind, invoke, link].append((line_no, row))
    return groups


def object_path(variable):
    scope = variable["scope"]
    if scope == "domain_specific":
        return f"domain:{variable['domain']}/{variable['item']}"
    prefix = {"vmd_specific": "vmd", "aa_specific": "aa"}[scope]
    return f"{prefix}:{variable['item']}"


def source_data(data):
    kind = data["type"]
    if kind in ("array", "structure"):
        return dict(type=kind, value=[source_data(child) for child in data["children"]],
                    truncated=data["truncated"])
    if kind == "binary-time":
        return dict(type=kind, value=(data["milliseconds"], data.get("days_since_epoch")))
    if kind == "utc-time":
        return dict(type=kind, value=(data["seconds"], data["fraction"], data["quality"]))
    if kind == "unknown":
        return dict(type=kind, tag=data["tag"], value=data["value_hex"])
    return dict(type=kind, value=data["value"] if "value" in data else data["value_hex"])


def oid_octets(oid):
    arcs = [int(arc) for arc in oid.split(".")]
    if len(arcs) < 2 or not 0 <= arcs[0] <= 2 or any(arc < 0 for arc in arcs):
        raise ValueError(f"invalid MMS OID {oid!r}")
    if arcs[0] < 2 and arcs[1] > 39:
        raise ValueError(f"invalid MMS OID {oid!r}")

    encoded = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        subidentifier = [arc & 0x7f]
        arc >>= 7
        while arc:
            subidentifier.append((arc & 0x7f) | 0x80)
            arc >>= 7
        encoded.extend(reversed(subidentifier))
    return encoded.hex()


def zeek_data(data):
    kind = data["type"].replace("_", "-")
    if kind in ("array", "structure"):
        key = "values" if kind == "array" else "fields"
        return dict(type=kind, value=[zeek_data(child) for child in data[key]],
                    truncated=data.get("truncated", False))
    if kind == "unknown":
        return dict(type=kind, tag=data["tag"], value=oid_octets(data["oid"]))

    value = data["value"]
    if kind in ("floating-point", "binary-time", "utc-time", "bit-string", "boolean-array", "octet-string"):
        if not value.startswith("0x"):
            raise ValueError(f"invalid MMS byte string {value!r}")
        raw = bytes.fromhex(value[2:])
        if kind == "floating-point":
            formats = {(8, 5): ">f", (11, 9): ">d"}
            if not raw or (raw[0], len(raw)) not in formats:
                raise ValueError(f"invalid MMS float {value!r}")
            value = struct.unpack(formats[raw[0], len(raw)], raw[1:])[0]
        elif kind == "binary-time":
            milliseconds = int.from_bytes(raw[:4], "big")
            if len(raw) not in (4, 6) or milliseconds >= 86_400_000:
                raise ValueError(f"invalid MMS BinaryTime {value!r}")
            value = (milliseconds, int.from_bytes(raw[4:], "big") if len(raw) == 6 else None)
        elif kind == "utc-time":
            if len(raw) != 8:
                raise ValueError(f"invalid MMS UtcTime {value!r}")
            value = (int.from_bytes(raw[:4], "big"), int.from_bytes(raw[4:7], "big"), raw[7])
        else:
            value = raw.hex()
    elif kind in ("integer", "unsigned"):
        value = int(value)
    elif kind == "boolean":
        value = {"T": True, "F": False}[value]
    return dict(type=kind, value=value)


def expected_members(pdu, variables):
    expected = [{"object": object_path(var), "object_kind": "variable"} for var in variables or []]
    if pdu["pdu_type"] == "confirmed_request":
        return expected if variables is not None else [{"object_kind": "variable_list", "list_index": 0}]
    results = pdu["results"]
    if variables is None:
        expected = [{"object_kind": "variable_list", "list_index": index} for index in range(len(results))]
    elif pdu.get("truncated"):
        expected = expected[:len(results)]
    if pdu["result_count"] != len(results) or len(results) != len(expected):
        raise ValueError("source result count differs from object count")
    for member, result in zip(expected, results):
        if not result["success"]:
            member.update(type="access-error", value=result["error"]["name"].replace("_", "-"))
            continue
        member.update(source_data(result["data"]))
    return expected


def actual_member(row, expected):
    actual = {"object": row["object_path"], "object_kind": "variable"}
    if "listindex" in row:
        actual.update(object_kind="variable_list", list_index=int(row["listindex"]))
    if "type" not in expected:
        return actual
    if row["success"] != "T":
        return dict(actual, type="access-error", value=row["error_code"].replace("_", "-"))
    data = json.loads(row["value"])
    kind = data["type"].replace("_", "-")
    # Preserve the declared type and literal for diagnostics when they differ.
    return dict(actual, **zeek_data(data)) if kind == expected["type"] else dict(actual, type=kind, value=data)


def compare_result_metadata(source, target):
    conversions = {"result_count": int, "truncated": {"T": True, "F": False}.__getitem__,
                   "original_count": int, "truncation_reason": str}
    expected = {}
    actual = {}
    for field, convert in conversions.items():
        if field not in target and not source.get("truncated"):
            continue
        expected[field] = source.get(field)
        value = target.get(field, "-")
        actual[field] = None if value == "-" else convert(value)
    return dict(expected=expected, actual=actual), {
        field for field in expected if expected[field] != actual[field]
    }


def comparable_canonical(value):
    if value.startswith("floating-point:"):
        return "floating-point", float(value.split(":", 1)[1])
    return value


def zeek_unescape(value):
    return re.sub(rb"\\x([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m[1].decode()), value.encode())


def zeek_json(value):
    # Undo the ASCII writer's byte escaping before decoding the embedded JSON.
    return json.loads(zeek_unescape(value))


def control_data(control, decode_data):
    return {key: decode_data(value) if key in ("ctlVal", "operTm", "T") else value
            for key, value in control.items()}


def compare_write(record, pdu, metadata):
    if pdu["pdu_type"] == "confirmed_response":
        field = "write_results"
        expected = pdu.get(field, [])
        actual = zeek_json(metadata[field]) if metadata.get(field, "-") != "-" else None
        differences = [] if expected == actual else [field]
        if metadata.get("call_status", "-") != "-":
            record["call_status"] = metadata["call_status"]
    else:
        field = "write_items"
        expected = []
        for item in pdu.get(field, []):
            result = {}
            if "variable" in item:
                result["object"] = object_path(item["variable"])
                if "canonical" in item["variable"]:
                    result["object_canonical"] = item["variable"]["canonical"]
            for key in ("alternate_access", "alternate_path", "alternate_access_truncated"):
                if key in item:
                    result[key] = item[key]
            if "control" in item:
                result["control"] = control_data(item["control"], source_data)
            elif "data" in item:
                data = item["data"]
                result["data"] = source_data(data)
                if "canonical" in data:
                    result["value_canonical"] = comparable_canonical(data["canonical"])
                if "parse_status" in data:
                    result["parse_status"] = data["parse_status"]
            expected.append(result)

        actual = zeek_json(metadata[field]) if metadata.get(field, "-") != "-" else None
        for item in actual or []:
            if "control" in item:
                item["control"] = control_data(item["control"], zeek_data)
                item.pop("data", None)
            elif "data" in item:
                item["data"] = zeek_data(item["data"])
            if "value_canonical" in item:
                item["value_canonical"] = comparable_canonical(item["value_canonical"])
        differences = [] if expected == actual else [field]
        if (metadata.get("write_item_count_mismatch", "-") == "T") != bool(pdu.get("write_item_count_mismatch")):
            differences.append("write_item_count_mismatch")

    status = "projection_missing" if actual is None else "member_mismatch" if differences else "match"
    return dict(record, status=status, projection=field, expected=expected, actual=actual,
                differences=differences)


def compare_name_list(record, pdu, metadata):
    request = pdu["pdu_type"] == "confirmed_request"
    field = "name_list_request" if request else "name_list_response"
    keys = NAME_LIST_REQUEST_FIELDS if request else NAME_LIST_RESPONSE_FIELDS
    expected = {key: pdu[key] for key in keys if key in pdu}
    actual = zeek_json(metadata[field]) if metadata.get(field, "-") != "-" else None
    actual_fields = actual
    if not request:
        if "identifiers" in pdu:
            expected["identifiers"] = pdu["identifiers"]
        elif pdu["identifier_count"] == 0 and "name_list_parse_error" not in pdu:
            expected["identifiers"] = []
        # EVE omits an empty identifiers array. With a parse error, it can only
        # identify an absent list explicitly when it reports missing_identifier_list.
        compare_identifiers = "identifiers" in expected or pdu.get("name_list_parse_error") == "missing_identifier_list"
        if actual is not None:
            compared_keys = (*keys, "identifiers") if compare_identifiers else keys
            actual_fields = {key: actual[key] for key in compared_keys if key in actual}
        if metadata.get("call_status", "-") != "-":
            record["call_status"] = metadata["call_status"]
    differences = [] if expected == actual_fields else [field]
    status = "projection_missing" if actual is None else "member_mismatch" if differences else "match"
    return dict(record, status=status, projection=field, expected=expected, actual=actual,
                differences=differences)


def compare_var_attributes(record, pdu, rows, metadata):
    request = pdu["pdu_type"] == "confirmed_request"
    fields = ("mms_deletable", "address", "type_description", "type_description_tree",
              "type_parse_error", "source_type_limit")
    expected = (pdu.get("variable", {}) if request else {key: pdu[key] for key in fields if key in pdu})
    if len(rows) != 1:
        status = "projection_missing" if not rows else "ambiguous_projection"
        return dict(record, status=status, expected=expected)
    _, row = rows[0]
    if request:
        actual = {}
        for key in ("scope", "domain", "item"):
            value = row[f"object_{key}"]
            if value != "-":
                actual[key] = "" if value == "(empty)" else zeek_unescape(value).decode(errors="replace")
        logged_path = zeek_unescape(row["object_path"]).decode(errors="replace")
        differences = ["object_path"] if expected and logged_path != object_path(expected) else []
        compared = actual
    else:
        actual = {}
        for key in fields:
            value = row.get(key, "-")
            if value == "-":
                continue
            if key == "mms_deletable":
                actual[key] = {"T": True, "F": False}[value]
            elif key in ("address", "type_description_tree"):
                actual[key] = zeek_json(value)
            else:
                actual[key] = zeek_unescape(value).decode(errors="replace")
        differences = []
        # Archived EVE predating address recovery did not carry this marker.
        compared = {key: actual[key] for key in fields
                    if key in actual and (key != "source_type_limit" or key in expected)}
        if metadata.get("call_status", "-") != "-":
            record["call_status"] = metadata["call_status"]
    if expected != compared:
        differences.append("var_attributes")
    return dict(record, status="member_mismatch" if differences else "match",
                projection="var_attributes", expected=expected, actual=actual, differences=differences)


def archived_varlist_fields(expected, actual):
    # Earlier EVE omitted the presence flag and both fields for an empty list.
    if "variable_list_present" in expected:
        return set()
    additional = {"variable_list_present"}
    if (actual.get("variable_list_present") is True and actual.get("variables") == []
            and actual.get("variable_count") == 0
            and "variables" not in expected and "variable_count" not in expected):
        additional.update(("variables", "variable_count"))
    return additional


def compare_varlist_attributes(record, pdu, rows, metadata):
    request = pdu["pdu_type"] == "confirmed_request"
    fields = ("mms_deletable", "variable_list_present", "variable_list_truncated",
              "variable_list_truncation_reason", "variable_count", "variables")
    expected = pdu.get("object_name") if request else {key: pdu[key] for key in fields if key in pdu}
    if len(rows) != 1:
        status = "projection_missing" if not rows else "ambiguous_projection"
        return dict(record, status=status, expected=expected)

    _, row = rows[0]
    differences = []
    if request:
        actual = zeek_json(row["object_name"]) if row["object_name"] != "-" else None
        compared = actual
        if expected and zeek_unescape(row["object_path"]).decode(errors="replace") != object_path(expected):
            differences.append("object_path")
    else:
        bools = {"T": True, "F": False}
        actual = {key: bools[row[key]] for key in ("mms_deletable", "variable_list_present",
                                                  "variable_list_truncated") if row[key] != "-"}
        for key, decode in (("variable_list_truncation_reason", str),
                            ("variable_count", int), ("variables", zeek_json)):
            if row[key] != "-":
                actual[key] = decode(row[key])
        additional = archived_varlist_fields(expected, actual)
        compared = {key: actual[key] for key in fields if key in actual and key not in additional}
        if ("variable_list_present" not in actual or
                actual["variable_list_present"] != ("variables" in actual and "variable_count" in actual)):
            differences.append("variable_list_present")
        if metadata.get("call_status", "-") != "-":
            record["call_status"] = metadata["call_status"]
        record["parse_status"] = row["parse_status"]
    if expected != compared:
        differences.append("varlist_attributes")
    return dict(record, status="member_mismatch" if differences else "match",
                projection="varlist_attributes", expected=expected, actual=actual, differences=differences)


def pair(eve, zeek, rows, metadata):
    eve_line, flow_id, pdu, variables = eve
    seq, row_key = zeek
    record = dict(eve_lines=[eve_line], flow_id=flow_id, zeek_pdus=[seq], uid=row_key[0],
                  zeek_lines=[line for line, _ in rows])
    if isinstance(row_key[-1], int):
        record["pdu_seq"] = row_key[-1]
    if pdu.get("service") == "write":
        return compare_write(record, pdu, metadata)
    if pdu.get("service") == "get_name_list":
        return compare_name_list(record, pdu, metadata)
    if pdu.get("service") == VAR_ATTRIBUTES:
        return compare_var_attributes(record, pdu, rows, metadata)
    if pdu.get("service") == VARLIST_ATTRIBUTES:
        return compare_varlist_attributes(record, pdu, rows, metadata)
    list_projection = (variables is None and pdu.get("service") == "read" and rows
                       and all("listindex" in row for _, row in rows))
    if variables is None and not list_projection:
        status = "request_context_missing" if pdu["pdu_type"] == "confirmed_response" else "unsupported_projection"
        return dict(record, status=status)
    try:
        expected = expected_members(pdu, variables)
    except (KeyError, ValueError) as error:
        return dict(record, status="unsupported_projection", detail=str(error))
    differences = set()
    if pdu.get("service") == "read" and pdu["pdu_type"] == "confirmed_response":
        details, differences = compare_result_metadata(pdu, metadata)
        if details["expected"]:
            record["result_metadata"] = details
    members = []
    for index, item in enumerate(expected):
        actual = None
        if index < len(rows):
            _, row = rows[index]
            try:
                actual = actual_member(row, item)
            except (TypeError, KeyError, ValueError) as error:
                actual = {"error": str(error), "literal": row["value"]}
            differences.update(field for field in item if item[field] != actual.get(field))
        members.append(dict(index=index + 1, expected=item, actual=actual))
    if len(expected) != len(rows):
        differences.add("member_count")
    status = "match"
    if differences:
        status = "business_log_missing" if not rows else "member_mismatch"
    elif list_projection:
        # The source currently omits the named-list reference in Read EVE.
        status = "source_list_name_not_logged"
    return dict(record, status=status, differences=sorted(differences), members=members)


def equal_json(expected, actual):
    if isinstance(expected, dict):
        return isinstance(actual, dict) and expected.keys() == actual.keys() and all(
            equal_json(value, actual[key]) for key, value in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(expected) == len(actual) and all(
            equal_json(left, right) for left, right in zip(expected, actual))
    if type(expected) in (int, float):
        return type(actual) in (int, float) and expected == actual
    return type(expected) is type(actual) and expected == actual


def pair_json(left, right, logged):
    eve_line, flow_id, pdu, _ = left
    zeek_line, row_key = right
    expected = {key: value for key, value in pdu.items() if key not in PDU_FIELDS}
    actual = {key: value for key, value in logged.items() if key not in ZEEK_METADATA}
    compared = actual
    if pdu.get("service") == "get_name_list" and pdu["pdu_type"] == "confirmed_response":
        # EVE omits these wire diagnostics and represents zero names without an array.
        additional = {"observed_identifier_count", "more_follows_present"} - expected.keys()
        if ("identifiers" not in expected and expected.get("identifier_count") == 0
                and expected.get("name_list_parse_error") != "missing_identifier_list"
                and actual.get("identifiers") == []):
            additional.add("identifiers")
        compared = {key: value for key, value in actual.items() if key not in additional}
    elif pdu.get("service") == VARLIST_ATTRIBUTES and pdu["pdu_type"] == "confirmed_response":
        additional = archived_varlist_fields(expected, actual)
        compared = {key: value for key, value in actual.items() if key not in additional}
    differences = [key for key in sorted(expected.keys() | compared.keys())
                   if key not in expected or key not in compared or not equal_json(expected[key], compared[key])]
    return dict(status="member_mismatch" if differences else "match", expected=expected, actual=actual,
                differences=differences, flow_id=flow_id, uid=row_key[0], pdu_seq=logged["pdu_seq"],
                eve_lines=[eve_line], zeek_pdus=[zeek_line])


def observed_services(eve_path, pdu_path):
    with eve_path.open() as stream:
        source = {pdu["service"] for line in stream
                  if (pdu := json.loads(line).get("iec61850_mms")) and pdu.get("service")}
    return source | {pdu["service"] for _, pdu in json_pdu_rows(pdu_path) if pdu.get("service")}


def compare(run, services):
    verify_run(run)
    zeek_dir = run / "zeek"
    pdu_path = zeek_dir / "mms_pdu.log"
    sequence_mode = pdu_path.exists()
    json_mode = False
    if sequence_mode:
        with pdu_path.open() as stream:
            marker = stream.read(1)
        json_requested = "mms::log_pdu_json=T" in (zeek_dir / "environment.txt").read_text()
        if json_requested and marker not in ("", "{"):
            raise ValueError("expected JSON in mms_pdu.log")
        json_mode = marker == "{" or json_requested
    if services is None:
        if not json_mode:
            raise ValueError("--all-services requires per-PDU JSON")
        services = observed_services(run / "suricata/eve.json", pdu_path)
    if services.intersection((*DOMAIN_SERVICES, *FILE_SERVICES)) and not json_mode:
        raise ValueError("domain and file comparison require per-PDU JSON")
    eve, flows = eve_pdus(run / "suricata/eve.json", services, json_mode)
    zeek, uids, pdu_metadata = zeek_pdus(zeek_dir, services, sequence_mode, json_mode)
    rows = defaultdict(list)
    if not json_mode:
        rows = zeek_members(zeek_dir / "mms_var_access.log", services, sequence_mode)
        for key, members in zeek_members(zeek_dir / "mms_varlist_access.log", {"read"} & services, sequence_mode).items():
            rows[key].extend(members)
        for service in services & ATTRIBUTE_LOGS.keys():
            for key, members in zeek_members(zeek_dir / ATTRIBUTE_LOGS[service], {service}, sequence_mode).items():
                rows[key].extend(members)
    summary_disabled = (json_mode and "information_report" in services and
                        "app-layer.protocols.iec61850-mms.log-information-report=no" in
                        (run / "suricata/environment.txt").read_text())
    row_counts = defaultdict(int)
    for pdus in zeek.values():
        for _, row_key in pdus:
            row_counts[row_key] += 1
    for key in dict.fromkeys((*eve, *zeek)):
        src, dst, service, kind, invoke = key
        connection = frozenset((src, dst))
        source, target = eve.get(key, []), zeek.get(key, [])
        base = dict(src=src, dst=dst, service=service, pdu_type=kind, invoke_id=invoke)
        status = None
        if not target:
            status = "zeek_pdu_missing"
        elif not source:
            if summary_disabled and service == "information_report":
                for right in target:
                    result = pair_json((None, None, {}, None), right, pdu_metadata[right[0]])
                    result["evidence"] = "configured_report_suppression"
                    yield dict(base, **result)
                continue
            status = "eve_pdu_not_logged"
        elif (len(source) != len(target) or len(flows[connection]) != 1 or len(uids[connection]) != 1
              or any(row_counts[row_key] > 1 for _, row_key in target)):
            status = "ambiguous_pdu"
        if status:
            yield dict(base, status=status, eve_lines=[p[0] for p in source], zeek_pdus=[p[0] for p in target])
            continue
        for ordinal, (left, right) in enumerate(zip(source, target), 1):
            logged = pdu_metadata.get(right[0], {})
            projection = pair_json(left, right, logged) if json_mode else pair(
                left, right, rows.get(right[1], []), logged)
            yield dict(base, occurrence=ordinal, **projection)
    for row_key in rows:
        if row_key in row_counts:
            continue
        uid, _, _, service, kind, invoke, link = row_key
        reference = {"pdu_seq" if sequence_mode else "ts": link}
        yield dict(status="orphan_business_rows", uid=uid, service=service, pdu_type=kind,
                   invoke_id=invoke, zeek_lines=[line for line, _ in rows[row_key]], **reference)
    if not eve and not zeek:
        yield dict(status="no_pdu_evidence", services=sorted(services))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="output directory of replay-mms")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--all-services", action="store_true",
                           help="compare every named service observed on either side of the JSON replay")
    selection.add_argument("--service", choices=("read", "write", "information_report", "get_name_list", *ATTRIBUTE_LOGS, *DOMAIN_SERVICES, *FILE_SERVICES),
                        action="append",
                        help="compare only this service (repeatable, defaults to Read and InformationReport)")
    args = parser.parse_args()
    services = None if args.all_services else set(args.service or ("read", "information_report"))
    failed = False
    try:
        for result in compare(args.run, services):
            print(json.dumps(result, ensure_ascii=False))
            failed |= result["status"] != "match"
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, f"Invalid replay {args.run}: {error}\n")
    raise SystemExit(int(failed))
