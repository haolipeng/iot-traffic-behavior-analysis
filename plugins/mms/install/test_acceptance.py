"""Exercise the dual-engine gate with temporary inputs, without starting Zeek."""
import csv
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from acceptance import BASELINE, GROUPS, SURICATA, SURICATA_VERIFY, Batch, Case, fingerprint
from verify import sha


class ReplayGate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        with BASELINE.open() as stream:
            self.cases = [Case(**r) for r in csv.DictReader(stream, delimiter="\t")]
        for group, (schedule, size) in GROUPS.items():
            lines = [f"{r.name} {r.digest} {r.mode} {r.port}\n" for r in self.cases if r.group == group]
            self.assertEqual(len(lines), size)
            (self.root / schedule).write_text("".join(lines))

    def test_one_capture_cannot_pass_as_a_full_batch(self):
        (self.root / "schedule.txt").write_text("mms-sample 123 off -\n")
        (self.root / "more.txt").touch()
        with self.assertRaisesRegex(RuntimeError, "schedule"):
            Batch(self.root)

    def test_duplicate_or_mode_substitution_cannot_keep_counts(self):
        schedule = self.root / "schedule.txt"
        original = schedule.read_text().splitlines()
        for substitute in (original[1], original[0].replace(" off ", " detail ")):
            schedule.write_text("\n".join([substitute, *original[1:]]))
            with self.assertRaisesRegex(RuntimeError, "schedule"):
                Batch(self.root)

    def test_missing_suricata_rejected_before_zeek(self):
        first = self.cases[0]
        case = self.root / first.group / first.name
        case.mkdir(parents=True)
        (case / "input.pcap").touch()
        with self.assertRaisesRegex(RuntimeError, "Input mismatch"):
            Batch(self.root)
        with self.assertRaisesRegex(FileNotFoundError, "suricata"):
            replace(first, digest=sha(case / "input.pcap")).eve(case)
        self.assertFalse((case / "zeek").exists())


class Comparison(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.eve = self.root / "suricata/eve.json"
        self.log = self.root / "zeek/mms_pdu.log"
        packet = self.root / "input.pcap"
        packet.write_bytes(b"fixture")
        digest = sha(packet)
        for folder in (self.eve.parent, self.log.parent):
            folder.mkdir()
            (folder / "engine.exit").write_text("0\n")
            (folder / "input.sha256").write_text(digest + "  -\n")
        src, dst = ("192.0.2.1", 102), ("192.0.2.2", 34567)
        value = {"pdu_type": "confirmed_error", "invoke_id": 0, "results": [True, 2]}
        pdu = dict(value, direction="response")
        event = dict(event_type="iec61850_mms", timestamp="test", flow_id=42, pcap_cnt=1,
                     src_ip=src[0], src_port=src[1], dest_ip=dst[0], dest_port=dst[1], iec61850_mms=pdu)
        self.eve.write_text(json.dumps(event))
        (self.eve.parent / "environment.txt").write_text(f"{SURICATA}\nversion\nbinary\n{SURICATA_VERIFY}\n")
        observed = dict(seq=1, ts=1, uid="C", orig_h=dst[0], orig_p=dst[1], resp_h=src[0], resp_p=src[1],
                        is_orig=False, pdu_type=value["pdu_type"], service="-", invoke_id=0)
        (self.log.parent / "mms-pdus.jsonl").write_text(json.dumps(observed))
        (self.log.parent / "engine.log").write_text("mms_pdu_count=1\n")
        endpoints = dict(orig_h=dst[0], orig_p=dict(port=dst[1]), resp_h=src[0], resp_p=dict(port=src[1]))
        self.row = dict(value, ts=1, id=endpoints, direction="resp_to_orig", pdu_seq=1, call_status="unmatched")
        self.log.write_text(json.dumps(dict(self.row, uid="C")))
        self.case = Case("cases", "mms-sample", digest, "off", "-", "1",
                         fingerprint([(pdu, src, dst, 1, "test")]), fingerprint([self.row]), fingerprint([{}]))

    def test_unnamed_error_with_zero_invoke_id(self):
        counts, directions, _ = self.case.check(self.root)
        self.assertEqual(counts["paired"], 1)
        self.assertEqual(counts["unnamed"], 1)
        self.assertFalse(directions)

    def test_broken_or_mismatched_source(self):
        for file, data in [("engine.exit", "1"), ("input.sha256", "invalid  -"), ("eve.json", ""),
                           ("environment.txt", "wrong revision"),
                           ("eve.json", self.eve.read_text().replace("true", "1"))]:
            with self.subTest(file=file):
                path = self.eve.parent / file
                original = path.read_text()
                path.write_text(data)
                with self.assertRaises(RuntimeError):
                    self.case.eve(self.root)
                path.write_text(original)

    def test_wrong_field_type_order_and_presence(self):
        for results in ([1, 2], [2, True], [True], None):
            with self.subTest(results=results):
                self.log.write_text(json.dumps(dict(self.row, results=results, uid="C")))
                with self.assertRaisesRegex(RuntimeError, "Field mismatch.*results"):
                    self.case.check(self.root)
                (self.log.parent / "comparison.jsonl").unlink()

    def test_incorrect_association_cannot_hide_behind_equal_fields(self):
        self.log.write_text(json.dumps(dict(self.row, call_status="ambiguous", uid="C")))
        with self.assertRaisesRegex(RuntimeError, "projection differs"):
            self.case.check(self.root)

    def test_legacy_log_change_fails_even_when_pdus_match(self):
        (self.log.parent / "mms.log").write_text("1\tC\tunexpected\n")
        with self.assertRaisesRegex(RuntimeError, "Legacy MMS logs differ"):
            self.case.check(self.root)

    def test_report_exception_requires_original_case_and_exact_metadata(self):
        case = replace(self.case, group="extra", name="mms-report-mode-off")
        row = dict(ts=1, uid="C", id={}, pdu_seq=3, direction="resp_to_orig",
                   pdu_type="unconfirmed", service="information_report")
        self.assertEqual(case.exception(self.root, 3, row), "suppressed")
        self.assertIsNone(case.exception(self.root, 2, row))
        self.assertIsNone(self.case.exception(self.root, 3, row))
        with self.assertRaisesRegex(RuntimeError, "Unexpected suppressed report"):
            case.exception(self.root, 3, dict(row, result_count=1))
        with self.assertRaisesRegex(RuntimeError, "Missing report suppression"):
            case.eve(self.root)

    def test_gap_exception_checks_connection_and_missing_bytes(self):
        case = replace(self.case, group="extra", name="mms-btest-missing-segment")
        row = dict(uid="C", pdu_seq=4, pdu_type="confirmed_response", request_pdu_seq=3,
                   service="get_named_variable_list_attributes", invoke_id=5)
        conn = self.log.parent / "conn.log"
        for value in ("D\t944", "C\t943"):
            conn.write_text("#fields\tuid\tmissed_bytes\n" + value + "\n")
            with self.assertRaisesRegex(RuntimeError, "Unexpected gap response"):
                case.exception(self.root, 4, row)
        conn.write_text("#fields\tuid\tmissed_bytes\nC\t944\n")
        self.assertEqual(case.exception(self.root, 4, row), "gap")

    def test_duplicate_key(self):
        self.eve.write_text(self.eve.read_text().replace('"invoke_id": 0', '"invoke_id": 9, "invoke_id": 0'))
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            self.case.check(self.root)


if __name__ == "__main__":
    unittest.main()
