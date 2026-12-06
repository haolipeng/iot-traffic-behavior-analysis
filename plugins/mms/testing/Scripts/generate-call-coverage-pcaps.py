#!/usr/bin/env python3
"""Generate offline MMS call and management fixtures from the verification template."""
import argparse
from decimal import Decimal
from pathlib import Path
import runpy

from scapy.all import TCP, wrpcap


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service_generator", type=Path)
    parser.add_argument("output_directory", type=Path)
    args = parser.parse_args()
    helpers = runpy.run_path(str(args.service_generator))
    context = helpers["context"]
    confirmed = helpers["confirmed_pdu"]
    capture = helpers["capture"]
    template = helpers["negotiation_template"]()
    args.output_directory.mkdir(parents=True, exist_ok=True)

    def confirmed_error(invoke, error_class, code):
        service_error = context(0, context(error_class, bytes((code,))), constructed=True)
        body = context(0, bytes((invoke,))) + context(2, service_error, constructed=True)
        return context(2, body, constructed=True)

    for name, pdus in {
        "reject": (
            (1, context(4, context(0, b"\0") + context(1, b"\x01"), constructed=True)),
            (1, context(4, context(5, b"\x01"), constructed=True)),
        ),
        "orphan-error": (
            (1, confirmed_error(7, 7, 2)),
            (1, confirmed_error(8, 12, 42)),
        ),
    }.items():
        wrpcap(str(args.output_directory / f"{name}.pcap"), capture(template, 2, pdus))

    request = confirmed(False, context(2))
    identity = context(0, b"Fixture") + context(1, b"Relay") + context(2, b"1")
    response = confirmed(True, context(2, identity, constructed=True))
    first = capture(template, 2, ((0, request), (1, request), (1, response), (0, response),
                                  (0, request), (1, response)))
    second = capture(template, 2, ((0, request), (1, response)))
    for packet in second:
        if packet[TCP].sport == 41000:
            packet[TCP].sport = 41001
        if packet[TCP].dport == 41000:
            packet[TCP].dport = 41001
        packet.time += Decimal("0.0005")
    packets = sorted(first + second, key=lambda packet: packet.time)
    wrpcap(str(args.output_directory / "same-id.pcap"), packets)


if __name__ == "__main__":
    main()
