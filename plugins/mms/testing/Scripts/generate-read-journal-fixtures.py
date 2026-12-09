#!/usr/bin/env python3
"""Generate local BER and PCAP fixtures for the ReadJournal contract test."""

import sys
from pathlib import Path
from struct import pack, pack_into, unpack_from


def ber(tag, content=b""):
    size = len(content)
    if size < 128:
        return tag + bytes([size]) + content
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return tag + bytes([0x80 | len(length)]) + length + content


def tlv(tag, content=b""):
    return ber(bytes([tag]), content)


TIME4 = bytes.fromhex("000003e8")
TIME6 = bytes.fromhex("000007d00002")
NAME = tlv(0xA0, tlv(0x80, b"FixtureJournal"))
EMPTY_REFERENCE = tlv(0x30)
REFERENCE = tlv(0x30, tlv(0xA0, tlv(0x06, b"\x2a")))


def confirmed(invoke, response, content):
    service = ber(b"\xbf\x41", content)
    return tlv(0xA1 if response else 0xA0, tlv(0x02, bytes([invoke])) + service)


def query_variables(count):
    return tlv(0xA4, b"".join(tlv(0x1A, f"q{i:02}".encode()) for i in range(count)))


def variable(tag, data):
    return tlv(0x30, tlv(0x80, tag) + tlv(0xA1, data))


def entry_variables(count):
    return tlv(0xA1, b"".join(
        variable(f"v{i:02}".encode(), tlv(0x85, bytes([i]))) for i in range(count)
    ))


def entry(identifier, form, *, time=TIME4, application=EMPTY_REFERENCE):
    content = tlv(0xA2, tlv(0x80, time) + form)
    return tlv(0x30, tlv(0x80, bytes([identifier])) + tlv(0xA1, application) + content)


def response(invoke, entries, *, more=False):
    return confirmed(invoke, True, tlv(0xA0, entries) + (tlv(0x81, b"\xff") if more else b""))


def data_entry(tag, data):
    return entry(0, tlv(0xA2, tlv(0xA1, variable(tag, data))))


def cases():
    annotation = tlv(0x83, b"maintenance")
    yield "valid-request-empty", 0, confirmed(1, False, NAME + query_variables(0))
    yield "valid-response-empty", 1, response(1, b"", more=True)

    start_time = tlv(0xA1, tlv(0x80, TIME4))
    stop_time = tlv(0xA2, tlv(0x80, TIME6))
    limits = NAME + start_time + stop_time + query_variables(64)
    yield "valid-request-limit", 0, confirmed(2, False, limits)
    first_entry = entry(0, tlv(0xA2, entry_variables(64)), time=TIME6)
    remaining = b"".join(entry(i, annotation) for i in range(1, 64))
    yield "valid-response-limit", 1, response(2, first_entry + remaining)

    start_entry = tlv(0xA1, tlv(0x81, bytes.fromhex("0abc")))
    stop_count = tlv(0xA2, tlv(0x81, b"\xfe"))
    resume = tlv(0xA5, tlv(0x80, TIME6) + tlv(0x81, bytes.fromhex("1234")))
    continued = NAME + start_entry + stop_count + query_variables(65) + resume
    yield "valid-request-overflow", 0, confirmed(3, False, continued)
    entries = b"".join(entry(i, annotation) for i in range(65))
    yield "valid-response-entry-overflow", 1, response(3, entries)

    yield "valid-request-unfiltered", 0, confirmed(4, False, NAME)
    yield "valid-response-variable-overflow", 1, response(4, entry(0, tlv(0xA2, entry_variables(65))))

    deep_data = tlv(0x83, b"\xff")
    for _ in range(20):
        deep_data = tlv(0xA1, deep_data)
    yield "valid-response-nested-data", 1, response(5, data_entry(b"depth", deep_data))

    event = tlv(0xA0, tlv(0xA0, tlv(0x80, b"FixtureEvent")) + tlv(0x81, b"\x02"))
    with_event = entry(0xAB, tlv(0xA2, event + entry_variables(0)), application=REFERENCE)
    first_list = variable(b"first", tlv(0x83, b"\x00"))
    second_list = variable(b"second", tlv(0x85, b"\x04"))
    first_data = entry(0xA1, tlv(0xA2, tlv(0xA1, first_list)))
    second_data = entry(0xA2, tlv(0xA2, tlv(0xA1, second_list)))
    mixed_entries = first_data + second_data + with_event + entry(0xCD, annotation)
    yield "valid-response-event-annotation", 1, response(6, mixed_entries)

    yield "valid-request-for-error", 0, confirmed(7, False, NAME)
    service_error = tlv(0xA2, tlv(0xA0, tlv(0x87, b"\x02")))  # access/object-non-existent.
    yield "valid-confirmed-error", 1, tlv(0xA2, tlv(0x80, b"\x07") + service_error)

    yield "invalid-reference-type", 1, response(8, entry(0, annotation, application=tlv(0x31)))
    two_sequences = entry(0, annotation, application=EMPTY_REFERENCE * 2)
    yield "invalid-reference-trailing", 1, response(9, two_sequences)
    wide_data = tlv(0xA1, tlv(0x83, b"\x00") * 4096)
    yield "valid-response-data-budget", 1, response(10, data_entry(b"width", wide_data))


def data_transfer(pdu):
    # COTP DT, Session Data, and Presentation data with MMS context ID 3.
    presentation = tlv(0x61, tlv(0x30, tlv(0x02, b"\x03") + tlv(0xA0, pdu)))
    cotp = bytes.fromhex("02f08001000100") + presentation
    return pack("!BBH", 3, 0, len(cotp) + 4) + cotp


def replay(template, pdus):
    # Reuse the TCP handshake and four MMS negotiation packets from the
    # checked-in synthetic session capture. Zeek -C ignores test checksums.
    assert template[:4] == bytes.fromhex("d4c3b2a1")
    ip = 14
    tcp = ip + 20
    payload_offset = tcp + 20
    offset = 24
    headers = []
    sequences = []
    for index in range(7):
        _, _, size, _ = unpack_from("<IIII", template, offset)
        packet = bytearray(template[offset + 16:offset + 16 + size])
        offset += 16 + size
        if index in (5, 6):
            assert packet[ip] == 0x45 and packet[tcp + 12] == 0x50
            assert packet[-14:-11] == b"\x82\x0c\x03"
            packet[-11:] = bytes.fromhex("0000000000000000400000")  # ReadJournal bit 65.
            headers.append(packet[:payload_offset])
            seq, = unpack_from("!I", packet, tcp + 4)
            sequences.append(seq + size - payload_offset)
        yield packet

    def segment(sender, flags, data=b""):
        header = headers[sender].copy()
        pack_into("!H", header, ip + 2, 40 + len(data))
        pack_into("!II", header, tcp + 4, sequences[sender], sequences[1 - sender])
        header[tcp + 13] = flags
        sequences[sender] += len(data) + (flags & 1)
        return header + data

    for sender, pdu in pdus:
        payload = data_transfer(pdu)
        for start in range(0, len(payload), 1200):
            yield segment(sender, 0x18, payload[start:start + 1200])
            yield segment(1 - sender, 0x10)

    # Close and acknowledge both halves so offline reassembly consumes the
    # last segmented response before EOF.
    for sender, flags in [(0, 0x11), (1, 0x11), (0, 0x10)]:
        yield segment(sender, flags)


def main():
    template = Path(sys.argv[1]).read_bytes()
    output = Path(sys.argv[2])
    fixtures = list(cases())
    for name, _, pdu in fixtures:
        (output / (name + ".ber")).write_bytes(pdu)
    pdus = [(sender, pdu) for _, sender, pdu in fixtures]
    capture = bytearray(template[:24])
    for i, packet in enumerate(replay(template, pdus)):
        capture.extend(pack("<IIII", 1_700_000_000, i * 1000, len(packet), len(packet)))
        capture.extend(packet)
    (output / "read-journal.pcap").write_bytes(capture)


if __name__ == "__main__":
    main()
