#!/usr/bin/env python3
"""Generate valid offline MMS fixtures using suricata-verify's session template."""
import argparse
from pathlib import Path
import runpy

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("service_generator", type=Path, help="suricata-verify/util/generate_mms_service_pcaps.py")
parser.add_argument("output_directory", type=Path)
args = parser.parse_args()
helpers = runpy.run_path(str(args.service_generator))
ber = helpers["ber"]
context = helpers["context"]
confirmed = helpers["confirmed_pdu"]
template = helpers["negotiation_template"]()


def emit(name, support_bit, pdus):
    packets = helpers["capture"](template, support_bit, pdus)
    helpers["write_capture"](args.output_directory, name, packets)


domain = b"FixtureDomain"
filename = ber(0x19, b"fixture.bin")
load = context(0, domain) + context(2, b"\0") + context(4, filename, constructed=True)
store = context(0, domain) + context(1, filename, constructed=True)
domain_services = (
    ("initiate_upload_sequence", 29, domain, False, context(0, b"\x07") + context(1, constructed=True), True),
    ("upload_segment", 30, b"\x07", False, context(0, b"fixture") + context(1, b"\0"), True),
    ("terminate_upload_sequence", 31, b"\x07", False, b"", False),
    ("request_domain_download", 32, load, True, b"", False),
    ("request_domain_upload", 33, store, True, b"", False),
    ("load_domain_content", 34, load, True, b"", False),
    ("store_domain_content", 35, store, True, b"", False),
)
for name, tag, req, req_constructed, resp, resp_constructed in domain_services:
    request = confirmed(False, context(tag, req, constructed=req_constructed))
    response = confirmed(True, context(tag, resp, constructed=resp_constructed))
    emit(name, tag, ((0, request), (1, response)))

value = context(3, b"\xff")
read_results = context(1, value * 257, constructed=True)
read_response = confirmed(True, context(4, read_results, constructed=True))
emit("read_result_limit", 4, ((1, read_response),))

generalized_time = context(11, b"20240101120000Z")
read_results = context(1, generalized_time + value, constructed=True)
read_response = confirmed(True, context(4, read_results, constructed=True))
emit("read_generalized_time", 4, ((1, read_response),))

real = context(8, b"\x80\x01\x01")
nested_empty_real = context(2, context(8), constructed=True)
read_results = context(1, real + value + nested_empty_real, constructed=True)
read_response = confirmed(True, context(4, read_results, constructed=True))
emit("read_real", 4, ((1, read_response),))

member = ber(0x30, context(0, context(0, b"member"), constructed=True))
members = context(1, member * 257, constructed=True)
attributes = confirmed(True, context(12, context(0, b"\xff") + members, constructed=True))
emit("named_list_member_limit", 12, ((1, attributes),))

# The same call ID is reused after each completed exchange.
# Both arrays are valid TypeSpecifications. The second exceeds the log projection depth by one.
gva_exchanges = []
for array_depth in (16, 17):
    name = context(0, f"FixtureArray{array_depth}".encode("ascii"))
    request = confirmed(False, context(6, context(0, name, constructed=True), constructed=True))
    element_type = context(3)
    for _ in range(array_depth):
        element_type = context(1, context(1, b"\x01") + context(2, element_type, constructed=True),
                               constructed=True)
    response_body = context(0, b"\x00") + context(2, element_type, constructed=True)
    response = confirmed(True, context(6, response_body, constructed=True))
    gva_exchanges.extend(((0, request), (1, response)))
emit("gva_type_depth_limit", 6, gva_exchanges)

vas = context(1, context(0, b"RPT"), constructed=True)
report_body = vas + context(0, value * 2050, constructed=True)
report = context(3, context(0, report_body, constructed=True), constructed=True)
emit("report_result_limit", 79, ((1, report),))

# ApplicationReference with an AP title. Its content is opaque to EVE.
server = context(0, context(0, ber(0x06, b"\x28\xca\x22\x02\x01"), constructed=True), constructed=True)
source = context(1, ber(0x19, b"source.bin"), constructed=True)
destination = context(2, ber(0x19, b"destination.bin"), constructed=True)
obtain_request = confirmed(False, context(46, server + source + destination, constructed=True))
obtain_response = confirmed(True, context(46))
emit("obtain_source_server", 46, ((0, obtain_request), (1, obtain_response)))

# A structurally valid but unsupported variable-access selector.
unsupported = context(2)
unsupported_report = context(3, context(0, unsupported + context(0, value, constructed=True),
                                        constructed=True), constructed=True)
emit("report_unsupported_vas", 79, ((1, unsupported_report),))
