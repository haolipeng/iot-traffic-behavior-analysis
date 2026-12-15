"""Strict dual-engine acceptance for the reviewed MMS replay batch."""
import csv
import hashlib
import importlib.util
import json
import os
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from verify import MMS, require, sha

# Reuse the project comparator's identity, call association and typed JSON checks.
_spec = importlib.util.spec_from_file_location("compare_mms", MMS / "testing/Scripts/compare-mms.py")
compare = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(compare)

BASELINE = Path(__file__).with_name("replays.tsv")
SURICATA = "f962817936c0eefd871b2b1df34014d0e58c4cbd"
SURICATA_VERIFY = "434af7c8b15813371c40fca675954b7ce27b33e4"
GROUPS = {"cases": ("schedule.txt", 140), "extra": ("more.txt", 25)}
EXPECTED = dict(eve=1042, zeek=1044, paired=1042, equal=986, extended=56, extensions=115,
                suppressed=1, gap=1, unnamed=360, directions=87, fields=74)


def fingerprint(records):
    """Ignore cross-flow interleaving. Retain packet positions or connection PDU sequences."""
    rows = sorted(json.dumps(r, sort_keys=True, separators=(",", ":"), allow_nan=False) for r in records)
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()


def legacy_fingerprint(zeek, uids):
    """Keep legacy log names, headers and row order, normalizing only run-specific values."""
    bindings = {}
    for uid in uids:
        bindings.setdefault(uid, len(bindings))
    logs = {}
    for log in sorted(zeek.glob("mms*.log")):
        if log.name == "mms_pdu.log":
            continue
        lines = []
        for line in log.read_text().splitlines():
            if line.startswith(("#open\t", "#close\t")):
                continue
            fields = line.split("\t")
            if not line.startswith("#"):
                require(len(fields) > 1, f"Invalid legacy row in {log}")
                fields[1] = bindings.setdefault(fields[1], len(bindings))
            lines.append(fields)
        logs[log.name] = lines
    return fingerprint([logs])


@dataclass(frozen=True)
class Case:
    group: str
    name: str
    digest: str
    mode: str
    port: str
    eve_count: str
    eve_sha256: str
    zeek_sha256: str
    legacy_sha256: str

    def eve(self, directory):
        source = directory / "suricata"
        require(sha(directory / "input.pcap") == self.digest, f"Input mismatch: {directory}")
        require((source / "input.sha256").read_text().split() == [self.digest, "-"],
                f"Suricata input mismatch: {source}")
        require((source / "engine.exit").read_text().strip() == "0", f"Suricata failed: {source}")
        environment = (source / "environment.txt").read_text().splitlines()
        require(len(environment) >= 4 and environment[0] == SURICATA and environment[3] == SURICATA_VERIFY,
                f"Unexpected Suricata or suricata-verify revision in {source}")
        if self.group == "extra" and self.name == "mms-report-mode-off":
            require("app-layer.protocols.iec61850-mms.log-information-report=no" in
                    " ".join(environment).split(), f"Missing report suppression evidence in {source}")
        rows = []
        for line, event in compare.json_pdu_rows(source / "eve.json"):
            try:
                if event["event_type"] != "iec61850_mms":
                    continue
                src = compare.endpoint(event["src_ip"], event["src_port"])
                dst = compare.endpoint(event["dest_ip"], event["dest_port"])
                flow = compare.field(event, "flow_id", (int,), f"{source}/eve.json:{line}")
                rows.append((line, flow, event["iec61850_mms"], src, dst,
                             event.get("pcap_cnt"), event["timestamp"]))
            except (KeyError, TypeError, ValueError) as error:
                raise ValueError(f"{source}/eve.json:{line}: invalid EVE record: {error}") from error
        require(len(rows) == int(self.eve_count) and fingerprint(row[2:] for row in rows) == self.eve_sha256,
                f"Missing or changed MMS evidence: {source}/eve.json")
        return rows

    def exception(self, directory, line, row):
        # The per-case input hash and full Zeek fingerprint also bind these two records.
        if self.group != "extra":
            return None
        if self.name == "mms-report-mode-off" and line == 3:
            require(self.mode == "off" and row["pdu_seq"] == 3 and row["pdu_type"] == "unconfirmed"
                    and row.get("service") == "information_report"
                    and set(row) == {"ts", "uid", "id", "pdu_seq", "direction", "pdu_type", "service"},
                    f"Unexpected suppressed report in {directory}")
            return "suppressed"
        if self.name == "mms-btest-missing-segment" and line == 4:
            missed = [r["missed_bytes"] for _, r in compare.zeek_log_rows(directory / "zeek/conn.log")
                      if r["uid"] == row["uid"]]
            require(row["pdu_seq"] == 4 and row["pdu_type"] == "confirmed_response"
                    and row.get("service") == "get_named_variable_list_attributes"
                    and row.get("invoke_id") == 5 and row.get("request_pdu_seq") == 3 and missed == ["944"],
                    f"Unexpected gap response in {directory}")
            return "gap"
        return None

    def check(self, directory):
        compare.verify_run(directory)
        eve = self.eve(directory)
        zeek = directory / "zeek"
        grouped, uids = compare.zeek_pdus(zeek, None, include_unnamed=True)
        # Pair in connection order, including management PDUs and standalone errors.
        flows = defaultdict(set)
        pending = defaultdict(list)
        for line, flow, pdu, src, dst, *_ in reversed(eve):
            key = frozenset((src, dst))
            flows[key].add(flow)
            pending[key].append((line, flow, pdu, src, dst))
        require(flows.keys() == uids.keys() and all(len(v) == 1 for v in (*flows.values(), *uids.values())),
                f"Missing or ambiguous connection in {directory}")
        ordered = sorted((line, row, src, dst) for (src, dst, *_), records in grouped.items()
                         for line, row in records)
        counts = Counter(eve=len(eve), zeek=len(ordered))
        directions, fields = set(), set()
        with (zeek / "comparison.jsonl").open("x") as report:
            for line, row, src, dst in ordered:
                exception = self.exception(directory, line, row)
                if exception:
                    counts[exception] += 1
                    print(json.dumps(dict(zeek_pdus=[line], status=exception)), file=report)
                    continue
                queue = pending[frozenset((src, dst))]
                require(queue, f"Extra Zeek PDU in {directory} line {line}")
                number, flow, pdu, left, right = queue.pop()
                location = f"{directory}: EVE line {number}, Zeek line {line}"
                identity = ("service", "pdu_type", "invoke_id")
                require((left, right) == (src, dst) and compare.equal_json(
                    {k: pdu[k] for k in identity if k in pdu},
                    {k: row[k] for k in identity if k in row}), f"Identity mismatch at {location}")
                pair = compare.pair_json((number, flow, pdu), (line, row))
                print(json.dumps(pair), file=report)
                require(pair["status"] == "match", f"Field mismatch at {location}: {pair['differences']}")
                extra = pair["actual"].keys() - pair["expected"].keys()
                counts["paired"] += 1
                counts["extended" if extra else "equal"] += 1
                counts["extensions"] += len(extra)
                if "service" not in pdu:
                    counts["unnamed"] += 1
                elif pdu["service"] != "unknown":
                    direction = (pdu["service"], pdu["pdu_type"])
                    directions.add(direction)
                    fields.update((*direction, key) for key in pair["expected"])
        require(not any(pending.values()), f"Unpaired EVE rows in {directory}")
        # Also check all extension values, exceptions and call metadata. Only uid
        # changes between invocations and its connection binding was checked above.
        actual = fingerprint({k: v for k, v in row.items() if k != "uid"} for _, row, *_ in ordered)
        require(actual == self.zeek_sha256, f"Zeek projection differs from baseline in {directory}")
        legacy = legacy_fingerprint(zeek, (row["uid"] for _, row, *_ in ordered))
        require(legacy == self.legacy_sha256, f"Legacy MMS logs differ from baseline in {directory}")
        return counts, directions, fields


class Batch:
    def __init__(self, root):
        self.root = root
        with BASELINE.open() as stream:
            self.cases = [Case(**row) for row in csv.DictReader(stream, delimiter="\t")]
        for group, (name, size) in GROUPS.items():
            expected = [(c.name, c.digest, c.mode, c.port) for c in self.cases if c.group == group]
            actual = [tuple(line.split()) for line in (root / name).read_text().splitlines()]
            require(len(expected) == size and sorted(actual) == sorted(expected),
                    f"Invalid schedule {name}: expected exactly {size} pinned cases, modes and ports")
        for case in self.cases:
            directory = root / case.group / case.name
            require(not os.path.lexists(directory / "zeek"), f"Existing replay output: {directory}/zeek")
            case.eve(directory)

    def run(self, zeek, jobs, work):
        revision = zeek.revision(zeek.system)

        def one(case):
            directory = self.root / case.group / case.name
            zeek.run(zeek.system, directory / "zeek", directory / "input.pcap", case.mode,
                     observe=True, port=case.port, revision=revision)
            return case.check(directory)

        total, directions, fields = Counter(), set(), set()
        with ThreadPoolExecutor(jobs) as pool:
            for counts, labels, keys in pool.map(one, self.cases):
                total.update(counts)
                directions.update(labels)
                fields.update(keys)
        total.update(directions=len(directions), fields=len(fields))
        (work / "acceptance.json").write_text(json.dumps(total, indent=2, sort_keys=True) + "\n")
        require(dict(total) == EXPECTED, f"Unexpected MMS acceptance totals: {total}")
        print(f"Passed {len(self.cases)} dual-engine cases: {total['paired']} paired PDUs, "
              f"{total['directions']} directions, {total['fields']} fields. See {work}/acceptance.json")
