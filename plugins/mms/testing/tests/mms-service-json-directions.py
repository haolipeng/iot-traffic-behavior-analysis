"""Check the MMS service directions in the Suricata and Zeek JSON replays."""
# @TEST-REQUIRES: test -n "$MMS_JSON_SERVICE_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$PACKAGE/../testing/Scripts/compare-mms.py" "$PACKAGE/../testing/Files/mms-service-json-directions.tsv" "$MMS_JSON_SERVICE_REPLAYS"

import csv
from collections import Counter, defaultdict
from pathlib import Path
import runpy
import sys


def main(comparator, manifest, directory):
    compare = runpy.run_path(str(comparator))["compare"]
    cases = defaultdict(set)
    with manifest.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            cases[Path(row["pcap"])].add((row["service"], row["pdu_type"]))

    expected = set().union(*cases.values())
    count = Counter(pdu_type for _, pdu_type in expected)
    if count != {"confirmed_request": 41, "confirmed_response": 41, "unconfirmed": 3}:
        raise SystemExit(f"{manifest}: incorrect number of service directions: {count}")

    matrix = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    matrix.writerow(("pcap", "sha256", "service", "pdu_type", "status", "eve_line", "zeek_line", "pdu_seq"))
    unknown = 0
    for pcap, required in cases.items():
        run = directory / pcap.parent.name
        try:
            rows = list(compare(run, None))
        except (OSError, ValueError, TypeError, KeyError) as error:
            raise SystemExit(f"{pcap}: {error}") from error
        matched = set()
        sha256 = (run / "suricata/input.sha256").read_text().split()[0]
        for row in rows:
            service, pdu_type = row.get("service"), row.get("pdu_type")
            if service == "unknown":
                if row["status"] != "match":
                    unknown += len(row.get("eve_lines", [])) + len(row.get("zeek_pdus", []))
                continue
            if row["status"] != "match":
                raise SystemExit(f"{pcap}: {row}")
            if (service, pdu_type) in required:
                matched.add((service, pdu_type))
                matrix.writerow((pcap, sha256, service, pdu_type, row["status"],
                                 row["eve_lines"][0], row["zeek_pdus"][0], row["pdu_seq"]))
        if matched != required:
            raise SystemExit(f"{pcap}: missing expected service directions: {sorted(required - matched)}")

    print(f"{len(cases)} replays: 41 requests, 41 responses, 3 unconfirmed service directions matched"
          f" ({unknown} unmatched references to unknown services)", file=sys.stderr)


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
