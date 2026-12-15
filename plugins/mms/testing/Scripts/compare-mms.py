#!/usr/bin/env python3
"""Compare MMS service projections in a replay-mms run.

Emit one JSON record per paired PDU or unresolved group, with 1-based log lines.
Repeated keys pair in observation order only when both sides have equal counts
and a single connection identity each. The two Zeek JSON Lines artifacts
must agree before their service projections are compared with Suricata EVE.
Exit 1 for differences, and 2 for invalid or incomplete replay artifacts.
"""

import argparse
import hashlib
import ipaddress
import json
import math
import re
from collections import defaultdict
from pathlib import Path

PDU_FIELDS = {"pdu_type", "service", "direction", "invoke_id"}
ZEEK_METADATA = PDU_FIELDS | {"ts", "id", "uid", "pdu_seq", "call_status",
                              "request_service", "request_pdu_seq"}
DOMAIN_SERVICES = ("initiate_download_sequence", "download_segment", "terminate_download_sequence")
FILE_SERVICES = ("file_open", "file_read", "file_close", "file_directory",
                 "obtain_file", "file_rename", "file_delete")
VAR_ATTRIBUTES = "get_variable_access_attributes"
VARLIST_ATTRIBUTES = "get_named_variable_list_attributes"
ATTRIBUTE_SERVICES = (VAR_ATTRIBUTES, VARLIST_ATTRIBUTES)
MIGRATION = "legacy per-PDU TSV; replay the original PCAP with replay-mms --log-pdu-json"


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


def selected(service, services):
    return service not in (None, "-") and (services is None or service in services)


def eve_pdus(path, services):
    groups = defaultdict(list)
    connections = defaultdict(set)
    for line_no, event in json_pdu_rows(path):
        try:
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
            if selected(service, services):
                groups[src, dst, service, kind, invoke].append((line_no, identity, pdu))
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path}:{line_no}: invalid EVE record: {error}") from error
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


def reject_constant(token):
    raise ValueError(f"invalid JSON constant {token}")


def unique_members(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate JSON key")
    return row


def json_pdu_rows(path, *, reject_tsv=False):
    with path.open("rb") as stream:
        for number, line in enumerate(stream, 1):
            location = f"{path}:{number}"
            if reject_tsv and (line.startswith(b"#separator") or line.startswith(b"seq\tts\tuid\t")):
                raise ValueError(f"{location}: {MIGRATION}")
            try:
                row = json.loads(line.decode("utf-8"), parse_constant=reject_constant, object_pairs_hook=unique_members)
            except ValueError as error:
                raise ValueError(f"{location}: invalid JSON: {error}") from error
            if not isinstance(row, dict):
                raise ValueError(f"{location}: expected a JSON object")
            yield number, row


def field(row, key, types, location):
    if key not in row:
        raise ValueError(f"{location}: missing {key}")
    value = row[key]
    if type(value) not in types or (type(value) is float and not math.isfinite(value)):
        raise ValueError(f"{location}: invalid {key} type or value")
    return value


def pdu_identity(row, location, observation):
    uid = field(row, "uid", (str,), location)
    kind = field(row, "pdu_type", (str,), location)
    field(row, "ts", (int, float), location)
    invoke = field(row, "invoke_id", (int,), location) if "invoke_id" in row else None
    if observation:
        service = field(row, "service", (str,), location)
        is_orig = field(row, "is_orig", (bool,), location)
        direction = "orig_to_resp" if is_orig else "resp_to_orig"
        connection = row
    else:
        service = field(row, "service", (str,), location) if "service" in row else "-"
        direction = field(row, "direction", (str,), location)
        connection = field(row, "id", (dict,), location)

    endpoints = []
    for side in ("orig", "resp"):
        address = field(connection, f"{side}_h", (str,), location)
        port_field = f"{side}_p"
        if observation:
            port = field(connection, port_field, (int,), location)
        else:
            port = field(field(connection, port_field, (dict,), location), "port", (int,), location)
        try:
            if not 0 <= port <= 65535:
                raise ValueError(f"invalid {port_field} value {port}")
            endpoints.append(endpoint(address, port))
        except ValueError as error:
            raise ValueError(f"{location}: {error}") from error
    return uid, *endpoints, direction, kind, service, invoke


def verify_call(logged, location, requests):
    status = logged.get("call_status")
    if "call_status" in logged and status not in ("matched", "unmatched", "ambiguous"):
        raise ValueError(f"{location}: invalid call_status")
    if status != "matched":
        if "request_pdu_seq" in logged or "request_service" in logged:
            raise ValueError(f"{location}: request association requires call_status=matched")
        return

    request_seq = field(logged, "request_pdu_seq", (int,), location)
    request = requests.get((logged["uid"], request_seq))
    if (request is None or request["direction"] == logged["direction"]
            or request.get("invoke_id") != logged.get("invoke_id")):
        raise ValueError(f"{location}: request_pdu_seq {request_seq} does not identify a matching request")
    service = request.get("service")
    if service == "unknown":
        service = None
    if logged.get("request_service") != service:
        raise ValueError(f"{location}: request_service disagrees with request_pdu_seq {request_seq}")


def zeek_pdus(directory, services, *, include_unnamed=False):
    groups = defaultdict(list)
    connections = defaultdict(set)
    sequences = defaultdict(int)
    requests = {}
    observation_path = directory / "mms-pdus.jsonl"
    legacy_path = directory / "mms-pdus.tsv"
    if not observation_path.exists() and legacy_path.exists():
        raise ValueError(f"{legacy_path}: {MIGRATION}")
    log_path = directory / "mms_pdu.log"
    pdu_log = json_pdu_rows(log_path, reject_tsv=True)
    count = 0
    for count, (number, row) in enumerate(json_pdu_rows(observation_path, reject_tsv=True), 1):
        location = f"{observation_path}:{number}"
        if field(row, "seq", (int,), location) != count:
            raise ValueError(f"{location}: expected seq {count}")
        identity = pdu_identity(row, location, observation=True)
        uid, orig, resp, direction, kind, service, invoke = identity
        connections[frozenset((orig, resp))].add(uid)
        sequences[uid] += 1
        log_number, logged = next(pdu_log, (count, None))
        log_location = f"{log_path}:{log_number}"
        if logged is None:
            raise ValueError(f"{log_location}: missing PDU for {location}")
        pdu_seq = field(logged, "pdu_seq", (int,), log_location)
        if pdu_seq != sequences[uid] or pdu_identity(logged, log_location, observation=False) != identity:
            raise ValueError(f"{log_location}: PDU identity or pdu_seq disagrees with observation {location}")
        verify_call(logged, log_location, requests)
        if kind == "confirmed_request":
            requests[uid, pdu_seq] = logged
        if include_unnamed or selected(service, services):
            src, dst = (orig, resp) if direction == "orig_to_resp" else (resp, orig)
            groups[src, dst, service, kind, invoke].append((log_number, logged))
    if extra := next(pdu_log, None):
        raise ValueError(f"{log_path}:{extra[0]}: extra PDU after {count} observations in {observation_path}")
    engine_log = directory / "engine.log"
    counts = [(number, line) for number, line in enumerate(engine_log.read_text().splitlines(), 1)
              if line.startswith("mms_pdu_count=")]
    if len(counts) != 1 or counts[0][1] != f"mms_pdu_count={count}":
        positions = ", ".join(str(number) for number, _ in counts)
        location = f"{engine_log}:{positions}" if positions else str(engine_log)
        raise ValueError(f"{location}: expected one mms_pdu_count={count} for {observation_path} and {log_path}")
    return groups, connections


def zeek_unescape(value):
    return re.sub(rb"\\x([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m[1].decode()), value.encode())


def zeek_json(value):
    # Undo the ASCII writer's byte escaping before decoding the embedded JSON.
    return json.loads(zeek_unescape(value))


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


def pair_json(left, right):
    eve_line, flow_id, pdu = left
    zeek_line, logged = right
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
    differences = [key for key in sorted(expected.keys() | compared.keys())
                   if key not in expected or key not in compared or not equal_json(expected[key], compared[key])]
    # MMS operations can be initiated by either TCP endpoint. Check flow direction
    # independently of the service role. A suppressed report has no EVE row.
    if eve_line is not None:
        direction = "request" if logged["direction"] == "orig_to_resp" else "response"
        if pdu.get("direction") != direction:
            differences.append("direction")
    return dict(status="member_mismatch" if differences else "match", expected=expected, actual=actual,
                differences=differences, flow_id=flow_id, uid=logged["uid"], pdu_seq=logged["pdu_seq"],
                **{field: logged[field] for field in ("call_status", "request_pdu_seq", "request_service")
                   if field in logged},
                eve_lines=[eve_line], zeek_pdus=[zeek_line])


def compare(run, services):
    verify_run(run)
    zeek, uids = zeek_pdus(run / "zeek", services)
    eve, flows = eve_pdus(run / "suricata/eve.json", services)
    summary_disabled = ("app-layer.protocols.iec61850-mms.log-information-report=no" in
                        (run / "suricata/environment.txt").read_text())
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
                    result = pair_json((None, None, {}), right)
                    result["evidence"] = "configured_report_suppression"
                    yield dict(base, **result)
                continue
            status = "eve_pdu_not_logged"
        elif len(source) != len(target) or len(flows[connection]) != 1 or len(uids[connection]) != 1:
            status = "ambiguous_pdu"
        if status:
            yield dict(base, status=status, eve_lines=[p[0] for p in source], zeek_pdus=[p[0] for p in target])
            continue
        for ordinal, (left, right) in enumerate(zip(source, target), 1):
            yield dict(base, occurrence=ordinal, **pair_json(left, right))
    if not eve and not zeek:
        yield dict(status="no_pdu_evidence", services=sorted(services or ()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="output directory of replay-mms")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--all-services", action="store_true",
                           help="compare every named service observed on either side of the JSON replay")
    selection.add_argument("--service", choices=("read", "write", "read_journal", "information_report",
                                                  "get_name_list", *ATTRIBUTE_SERVICES, *DOMAIN_SERVICES, *FILE_SERVICES),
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
