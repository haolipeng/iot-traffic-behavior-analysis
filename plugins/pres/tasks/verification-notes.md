# Verification Notes

## 2026-07-17 Task 1 Baseline

Working directory:

```sh
/home/work/openSource/ics-security/icsnpp-pres
```

Build and test commands run:

```sh
./configure --with-bifcl=/usr/local/zeek/bin/bifcl
cmake --build build -j"$(nproc)"
cd testing && btest -d
```

Results:

- `./configure` completed successfully and generated `build/`.
- `cmake --build build -j"$(nproc)"` completed successfully.
- `cd testing && btest -d` passed: `tests.parser`, `tests.show-plugin`, and `tests.trace`.

Installed analyzer visibility:

```sh
zeek -NN | rg -i 'PRES|ACSE|MMS|SESS|COTP|TPKT'
```

Observed analyzers include `TPKT`, `COTP`, `SESS`, `PRES`, `ACSE`, and `MMS`.

Available normal-trace replay baseline, using the freshly built PRES plugin and installed MMS plugin:

```sh
ZEEK_PLUGIN_PATH=/home/work/openSource/ics-security/icsnpp-pres/build:/usr/local/zeek/lib/zeek/plugins \
  zeek -Cr testing/Traces/trace.pcap scripts/__load__.zeek \
  /usr/local/zeek/lib/zeek/plugins/OSS_MMS/scripts/__load__.zeek \
  -e 'event zeek_init() &priority=5 { Analyzer::register_for_port(Analyzer::ANALYZER_TPKT, 102/tcp); }
      global n=0;
      event mms::mms_pdu(c: connection, is_orig: bool, pdu: mms::MMSpdu) { ++n; }
      event zeek_done() { print fmt("mms_pdu_count=%d", n); }'
```

Result:

- `testing/Traces/trace.pcap`: `mms_pdu_count=6`

Additional local trace:

- `testing/Traces/open_read_write_close.pcap`: `mms_pdu_count=1941`

PRES event baseline for `testing/Traces/trace.pcap`:

- `pres_connect=1`
- `pres_accept=1`
- `pres_data=4`

## Failure Samples Found

The plan references these MMS failure pcaps:

- `/home/work/pcaps_dataset/iec61850_get_name_list.pcap`
- `/home/work/pcaps_dataset/iec61850_read.pcap`
- `/home/work/pcaps_dataset/mms-readRequest.pcap`
- `/home/work/pcaps_dataset/iec61850_write.pcap`

They are stored under `/home/work/pcaps_dataset`.

Baseline command pattern:

```sh
ZEEK_PLUGIN_PATH=/home/work/openSource/ics-security/icsnpp-pres/build:/usr/local/zeek/lib/zeek/plugins \
  zeek -Cr "$pcap" \
  /home/work/openSource/ics-security/icsnpp-pres/scripts/__load__.zeek \
  /usr/local/zeek/lib/zeek/plugins/OSS_MMS/scripts/__load__.zeek \
  -e 'event zeek_init() &priority=5 { Analyzer::register_for_port(Analyzer::ANALYZER_TPKT, 102/tcp); }
      global pc=0; global pa=0; global pd=0; global mp=0; global perr=0;
      event pres::pres_connect(c: connection, is_orig: bool, pdu: pres::CP_type) { ++pc; }
      event pres::pres_accept(c: connection, is_orig: bool, pdu: pres::CPA_PPDU) { ++pa; }
      event pres::pres_data(c: connection, is_orig: bool, pdu: pres::CPC_type) { ++pd; }
      event mms::mms_pdu(c: connection, is_orig: bool, pdu: mms::MMSpdu) { ++mp; }
      event Weird::log_weird(rec: Weird::Info) { if ( rec$name == "pres_parse_error" ) ++perr; }
      event zeek_done() { print fmt("pres_connect=%d pres_accept=%d pres_data=%d mms_pdu=%d pres_parse_error=%d",
                                    pc, pa, pd, mp, perr); }'
```

Baseline results:

| PCAP | PRES connect | PRES accept | PRES data | MMS PDU | PRES parse error |
| --- | ---: | ---: | ---: | ---: | ---: |
| `iec61850_get_name_list.pcap` | 1 | 0 | 0 | 1 | 0 |
| `iec61850_read.pcap` | 1 | 0 | 0 | 1 | 0 |
| `mms-readRequest.pcap` | 1 | 0 | 0 | 1 | 0 |
| `iec61850_write.pcap` | 1 | 0 | 0 | 1 | 0 |
| `client-server-mms.pcap` | 1 | 1 | 14 | 16 | 1 |
| `write_02_domain_boolean_success_response.pcap` | 1 | 0 | 4 | 5 | 0 |

TShark confirms the four failure samples contain post-Accept DATA TRANSFER SPDUs with Presentation `single-ASN1-type` and MMS payloads. The malformed point is frame 10 in each failure sample:

- `SES ACCEPT (AC) SPDU [Malformed Packet]`
- `Session user data`
- `[Malformed Packet: PRES]`

Representative post-Accept frames:

- `iec61850_get_name_list.pcap`: frame 12 contains DATA TRANSFER, presentation context id 3, MMS `getNameList`.
- `iec61850_read.pcap`: frame 12 contains DATA TRANSFER, presentation context id 3, MMS `read`.
- `mms-readRequest.pcap`: frame 12 contains DATA TRANSFER, presentation context id 3, MMS `read`.
- `iec61850_write.pcap`: frame 12 contains DATA TRANSFER, presentation context id 3, MMS `write`.

Because Zeek emits no `pres_accept`, no `pres_data`, and no `pres_parse_error` after the malformed Accept in the four failure samples, the post-Accept DATA TRANSFER payload does not appear to reach `PRES_Analyzer::DeliverPacket()`. Per the implementation plan checkpoint, the next implementation target should switch from `icsnpp-pres` to `icsnpp-sess`.

Local note: only the installed SESS package was found at `/usr/local/zeek/lib/zeek/plugins/packages/icsnpp-sess`; there is no sibling `/home/work/openSource/ics-security/icsnpp-sess` source checkout in this workspace.

## SESS Follow-Up

The zkg source checkout for SESS is:

```sh
/usr/local/zeek/var/lib/zkg/clones/package/icsnpp-sess
```

Root cause confirmed in SESS:

- The malformed ACCEPT SPDU contains `c1 00` (`UserDataCode` with zero declared length), followed by Presentation bytes beginning with `31 78 ...`.
- The ACCEPT SPDU length also declares one byte more than is present in the frame body.
- The old SESS parser tried to parse the bytes after `c1 00` as additional Session parameters, failed, and stopped the connection analyzer before later DATA TRANSFER SPDUs reached PRES.

SESS compatibility fix implemented locally:

- Read the SPDU body as raw bytes with `&size=LI &eod`, allowing short malformed bodies.
- Parse that body in a nested `SpduBody`.
- If `UserDataCode` or `ExtendedUserDataCode` has zero declared length, stop parameter parsing and treat the remaining body bytes as trailing user data.

Post-fix replay results after rebuilding SESS and replacing the local installed `sess.hlto`:

| PCAP | SESS SPDU | PRES connect | PRES accept | PRES data | MMS PDU | PRES parse error |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `iec61850_get_name_list.pcap` | 10 | 1 | 1 | 4 | 4 | 0 |
| `iec61850_read.pcap` | 10 | 1 | 1 | 4 | 5 | 0 |
| `mms-readRequest.pcap` | 6 | 1 | 1 | 2 | 4 | 0 |
| `iec61850_write.pcap` | 10 | 1 | 1 | 4 | 4 | 0 |
| `client-server-mms.pcap` | 32 | 1 | 1 | 14 | 16 | 1 |
| `write_02_domain_boolean_success_response.pcap` | 10 | 1 | 0 | 4 | 5 | 0 |

Normal-sample MMS PDU counts remained unchanged for `client-server-mms.pcap` and `write_02_domain_boolean_success_response.pcap`.

SESS verification:

```sh
cd /usr/local/zeek/var/lib/zkg/clones/package/icsnpp-sess
spicyc analyzer/sess.spicy -j -d -o /tmp/sess-test.hlto
cmake --build build -j"$(nproc)"
cd testing && btest -d
```

Result: all 4 SESS btests passed.
