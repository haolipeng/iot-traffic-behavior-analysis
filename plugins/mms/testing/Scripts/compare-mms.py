#!/usr/bin/env python3
"""Compare explicit-variable MMS Read and InformationReport in a replay-mms run.

Emit one JSON record per paired PDU or unresolved group, with 1-based log lines.
Repeated keys pair in observation order only when both sides have equal counts
and a single connection identity each. A Zeek log timestamp collision is
ambiguous because the variable log has no PDU sequence column.
Exit 1 for differences or incomplete evidence, and 2 for invalid replay input.
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import struct
from collections import defaultdict
from pathlib import Path

OPERATIONS = {
    "read_request": ("read", "confirmed_request"),
    "read": ("read", "confirmed_response"),
    "report": ("information_report", "unconfirmed"),
}
PDU_COLUMNS = "seq ts uid orig_h orig_p resp_h resp_p is_orig pdu_type service invoke_id".split()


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


def eve_pdus(path, services):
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
            if service not in services or (service, kind) not in OPERATIONS.values():
                continue
            variables = pdu.get("variables")
            if kind == "confirmed_request":
                call = identity, src, dst, invoke
                pending[call] = variables if call not in pending else None
            elif kind == "confirmed_response":
                variables = pending.pop((identity, dst, src, invoke), None)
            groups[src, dst, service, kind, invoke].append((line_no, identity, pdu, variables))
    return groups, connections


def zeek_pdus(directory, services):
    groups = defaultdict(list)
    connections = defaultdict(set)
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
            connections[frozenset((orig, resp))].add(row["uid"])
            if service not in services:
                continue
            src, dst = (orig, resp) if row["is_orig"] == "T" else (resp, orig)
            invoke = None if row["invoke_id"] == "-" else int(row["invoke_id"])
            row_key = row["uid"], orig, resp, service, kind, invoke, row["ts"]
            groups[src, dst, service, kind, invoke].append((count, row_key))
    counts = [line for line in (directory / "engine.log").read_text().splitlines()
              if line.startswith("mms_pdu_count=")]
    if counts != [f"mms_pdu_count={count}"]:
        raise ValueError("mms-pdus.tsv disagrees with the Zeek PDU count")
    return groups, connections


def zeek_members(path, services):
    groups = defaultdict(list)
    if not path.exists():
        return groups
    fields = []
    with path.open() as stream:
        for line_no, line in enumerate(stream, 1):
            line = line.rstrip("\n")
            if line.startswith("#fields\t"):
                fields = line.split("\t")[1:]
            elif line and not line.startswith("#"):
                row = dict(zip(fields, line.split("\t"), strict=True))
                service, kind = OPERATIONS.get(row["operation"], (None, None))
                if service not in services:
                    continue
                orig = endpoint(row["id.orig_h"], row["id.orig_p"])
                resp = endpoint(row["id.resp_h"], row["id.resp_p"])
                invoke = None if row["invoke_id"] == "-" else int(row["invoke_id"])
                groups[row["uid"], orig, resp, service, kind, invoke, row["ts"]].append((line_no, row))
    return groups


def object_path(variable):
    scope = variable["scope"]
    if scope == "domain_specific":
        return f"domain:{variable['domain']}/{variable['item']}"
    prefix = {"vmd_specific": "vmd", "aa_specific": "aa"}[scope]
    return f"{prefix}:{variable['item']}"


def expected_members(pdu, variables):
    expected = [{"object": object_path(var)} for var in variables]
    if pdu["pdu_type"] == "confirmed_request":
        return expected
    results = pdu["results"]
    if pdu.get("truncated") or pdu["result_count"] != len(results) or len(results) != len(expected):
        raise ValueError("truncated results or source result count differs from object count")
    for member, result in zip(expected, results):
        if not result["success"]:
            raise ValueError("AccessResult error comparison is outside this projection")
        data = result["data"]
        if data["type"] not in ("floating-point", "integer", "boolean"):
            raise ValueError(f"unsupported AccessResult type {data['type']}")
        member.update(type=data["type"], value=data["value"])
    return expected


def actual_member(row, expected):
    actual = {"object": row["object_path"]}
    if "type" not in expected:
        return actual
    if row["success"] != "T":
        return dict(actual, type="access-error", value=row["error_code"])
    data = json.loads(row["value"])
    kind = data["type"].replace("_", "-")
    value = data["value"]
    # Preserve the declared type and literal for diagnostics when they differ.
    if kind == expected["type"]:
        if kind == "floating-point":
            raw = bytes.fromhex(value[2:]) if value.startswith("0x") else b""
            formats = {(8, 5): ">f", (11, 9): ">d"}
            if not raw or (raw[0], len(raw)) not in formats:
                raise ValueError(f"invalid MMS float {value!r}")
            value = struct.unpack(formats[raw[0], len(raw)], raw[1:])[0]
        elif kind == "integer":
            value = int(value)
        elif kind == "boolean":
            value = {"T": True, "F": False}[value]
    return dict(actual, type=kind, value=value)


def pair(eve, zeek, rows):
    eve_line, flow_id, pdu, variables = eve
    seq, row_key = zeek
    record = dict(eve_lines=[eve_line], flow_id=flow_id, zeek_pdus=[seq], uid=row_key[0],
                  zeek_lines=[line for line, _ in rows])
    if variables is None:
        status = "request_context_missing" if pdu["pdu_type"] == "confirmed_response" else "unsupported_projection"
        return dict(record, status=status)
    try:
        expected = expected_members(pdu, variables)
    except (KeyError, ValueError) as error:
        return dict(record, status="unsupported_projection", detail=str(error))
    differences = set()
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
    return dict(record, status=status, differences=sorted(differences), members=members)


def compare(run, services):
    verify_run(run)
    eve, flows = eve_pdus(run / "suricata/eve.json", services)
    zeek, uids = zeek_pdus(run / "zeek", services)
    rows = zeek_members(run / "zeek/mms_var_access.log", services)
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
            status = "eve_pdu_not_logged"
        elif (len(source) != len(target) or len(flows[connection]) != 1 or len(uids[connection]) != 1
              or any(row_counts[row_key] > 1 for _, row_key in target)):
            status = "ambiguous_pdu"
        if status:
            yield dict(base, status=status, eve_lines=[p[0] for p in source], zeek_pdus=[p[0] for p in target])
            continue
        for ordinal, (left, right) in enumerate(zip(source, target), 1):
            yield dict(base, occurrence=ordinal, **pair(left, right, rows.get(right[1], [])))
    for row_key in rows:
        if row_key in row_counts:
            continue
        uid, _, _, service, kind, invoke, ts = row_key
        yield dict(status="orphan_business_rows", uid=uid, service=service, pdu_type=kind,
                   invoke_id=invoke, ts=ts, zeek_lines=[line for line, _ in rows[row_key]])
    if not eve and not zeek:
        yield dict(status="no_pdu_evidence", services=sorted(services))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="output directory of replay-mms")
    parser.add_argument("--service", choices=("read", "information_report"), action="append",
                        help="compare only this service (repeatable, defaults to both)")
    args = parser.parse_args()
    failed = False
    try:
        for result in compare(args.run, set(args.service or ("read", "information_report"))):
            print(json.dumps(result, ensure_ascii=False))
            failed |= result["status"] != "match"
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, f"Invalid replay {args.run}: {error}\n")
    raise SystemExit(int(failed))
