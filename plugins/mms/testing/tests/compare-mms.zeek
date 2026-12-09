# @TEST-DOC: Check the comparator against an unmodified replay and altered copies.
# @TEST-REQUIRES: test -n "$MMS_COMPARE_READ" && test -n "$MMS_COMPARE_REPORT"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"
# @TEST-EXEC: mkdir wrong-status empty-results
# @TEST-EXEC: cp wrong-status.jsonl wrong-status/evidence.jsonl
# @TEST-EXEC-FAIL: cd wrong-status && zeek -b "%DIR/../Scripts/mms-replay-check.zeek" ../check-success.zeek 2> error
# @TEST-EXEC: grep -F 'success-case: comparator row 2 status expected "match", got "member_mismatch"' wrong-status/error
# @TEST-EXEC: cp empty-results.jsonl empty-results/evidence.jsonl
# @TEST-EXEC-FAIL: cd empty-results && zeek -b "%DIR/../Scripts/mms-replay-check.zeek" ../check-success.zeek 2> error
# @TEST-EXEC: grep -F 'success-case: comparator exit 0 expected at least one result, got 0' empty-results/error

module MMSReplay;

function check_difference(name: string, status: string, field: string)
    {
    local altered = compared(name, 1);
    local mismatch = one(select_rows(altered, "status", to_json(status)), "comparator mismatch");
    local difference = select_rows(array(get(mismatch, "differences")), "", to_json(field));
    expect_count(difference, 1, fmt("%s differences in %s", field, json(get(mismatch, "differences"))));
    }

function check_invalid(name: string, message: pattern)
    {
    context = name;
    local result = document(name);
    expect(result, "exit_code", "2");
    expect_count(array(get(result, "rows")), 0, "invalid replay output");
    local diagnostic = string_field(result, "stderr");
    require(/^Invalid replay / in diagnostic && message in diagnostic,
            fmt("unexpected comparator diagnostic: %s", diagnostic));
    }

event ready()
    {
    local read_rows = compared("read");
    expect_count(read_rows, 2, "Read PDUs");
    expect_count(array(get(read_rows[1], "actual/results")), 2, "Read results");
    expect(read_rows[1], "actual/results/0/data/value", "1234.5");
    expect(read_rows[1], "actual/results/1/data/value", "-567.8900146484375");

    local reports = compared("report");
    expect_count(reports, 4, "InformationReport PDUs");
    for ( _, row in reports )
        expect(row, "invoke_id", "null");

    for ( _, name in vector("reorder", "drop", "string") )
        check_difference(name, "member_mismatch", "results");
    local duplicate = one(select_rows(compared("duplicate", 1), "status", to_json("ambiguous_pdu")), "duplicated response");
    expect_count(array(get(duplicate, "eve_lines")), 1, "duplicated response EVE lines");
    expect_count(array(get(duplicate, "zeek_pdus")), 2, "duplicated response Zeek lines");
    check_invalid("missing-pdu", /mms_pdu[.]log:[0-9]+: missing PDU for .*mms-pdus[.]jsonl:[0-9]+/);
    check_invalid("missing-log", /No such file or directory.*mms_pdu[.]log/);
    check_invalid("missing-observation", /No such file or directory.*mms-pdus[.]jsonl/);
    check_invalid("extra-pdu", /mms_pdu[.]log:[0-9]+: extra PDU/);
    check_invalid("wrong-count", /engine[.]log:[0-9]+: expected one mms_pdu_count=/);
    check_invalid("wrong-direction-type", /mms-pdus[.]jsonl:1: invalid is_orig type/);
    check_invalid("wrong-invoke", /mms_pdu[.]log:[0-9]+: PDU identity or pdu_seq disagrees with observation .*mms-pdus[.]jsonl:[0-9]+/);
    check_invalid("wrong-invoke-type", /mms_pdu[.]log:[0-9]+: invalid invoke_id type/);
    check_invalid("missing-uid", /mms_pdu[.]log:1: missing uid/);
    check_invalid("malformed", /mms-pdus[.]jsonl:1: invalid JSON/);
    check_invalid("nonobject", /mms-pdus[.]jsonl:1: expected a JSON object/);
    check_invalid("wrong-sequence", /mms_pdu[.]log:[0-9]+: request_pdu_seq 999 does not identify a matching request/);
    check_invalid("legacy", /mms-pdus[.]tsv: legacy per-PDU TSV; replay the original PCAP/);
    check_invalid("legacy-log", /mms_pdu[.]log:1: legacy per-PDU TSV; replay the original PCAP/);
    print "JSON differences, invalid replay diagnostics and ambiguous duplicate PDU verified";

    if ( "linked" in evidence )
        {
        local linked = compared("linked");
        expect_count(linked, 2, "linked PDUs");
        same_field(linked[1], "uid", linked[0], "uid");
        expect(linked[0], "pdu_seq", "3");
        expect(linked[1], "pdu_seq", "4");
        same_field(linked[1], "request_pdu_seq", linked[0], "pdu_seq");
        expect_count(compared("timestamps"), 2, "PDUs after timestamp changes");
        }
    finish();
    }

# @TEST-START-FILE collect.sh
mms-replay-data compare read "$MMS_COMPARE_READ" read
mms-replay-data compare report "$MMS_COMPARE_REPORT" information_report
scratch=$(mktemp -d ./compare-replay.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
for variant in reorder drop string missing-pdu missing-log missing-observation extra-pdu duplicate \
    wrong-count wrong-direction-type wrong-invoke wrong-invoke-type missing-uid malformed nonobject \
    wrong-sequence legacy legacy-log; do
    mutate-mms-replay "$variant" "$MMS_COMPARE_READ" "$scratch/$variant"
    mms-replay-data compare "$variant" "$scratch/$variant" read
done
if test -n "${MMS_COMPARE_LINKED:-}"; then
    mms-replay-data compare linked "$MMS_COMPARE_LINKED" read
    mutate-mms-replay timestamps "$MMS_COMPARE_LINKED" "$scratch/timestamps"
    mms-replay-data compare timestamps "$scratch/timestamps" read
fi
# @TEST-END-FILE

# @TEST-START-FILE check-success.zeek
module MMSReplay;

event ready()
    {
    compared("success-case");
    finish();
    }
# @TEST-END-FILE

# @TEST-START-FILE wrong-status.jsonl
{"name":"success-case","value":{"object":{"exit_code":{"scalar":"0"},"stderr":{"scalar":"\"\"","text":""},"rows":{"items":[{"object":{"status":{"scalar":"\"match\""}}},{"object":{"status":{"scalar":"\"member_mismatch\""}}}]}}}}
# @TEST-END-FILE

# @TEST-START-FILE empty-results.jsonl
{"name":"success-case","value":{"object":{"exit_code":{"scalar":"0"},"stderr":{"scalar":"\"\"","text":""},"rows":{"items":[]}}}}
# @TEST-END-FILE
