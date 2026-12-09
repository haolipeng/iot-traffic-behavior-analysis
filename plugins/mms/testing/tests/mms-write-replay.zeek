# @TEST-DOC: Verify the ordered write projection against the issue's replay fixtures.
# @TEST-REQUIRES: test -n "$MMS_WRITE_FIELDS" && test -n "$MMS_WRITE_TREE"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    context = "Zeek JSON escape";
    expect(document("escape"), "value", to_json("a\"b"));

    local fields = compared("fields");
    expect_count(fields, 2, "Write field PDUs");
    expect_count(array(get(fields[0], "actual/write_items")), 2, "ordered Write items");
    expect(fields[0], "actual/write_items/0/variable", "{\"domain\":\"LD1\",\"item\":\"XCBR1$CO$Pos\",\"scope\":\"domain_specific\"}");
    expect(fields[0], "actual/write_items/1/variable", "{\"item\":\"GlobalWrite\",\"scope\":\"vmd_specific\"}");
    expect(fields[1], "actual/write_results", "[{\"success\":true},{\"error\":\"object-access-denied\",\"success\":false}]");

    local requests = select_rows(compared("tree"), "pdu_type", to_json("confirmed_request"));
    expect_count(requests, 2, "array requests");
    for ( index, request in requests )
        {
        expect_count(array(get(request, "actual/write_items/0/data/children")), 4095, "Write array members");
        expect(request, "actual/write_items/0/data/truncated", index == 0 ? "false" : "true");
        }
    print "Ordinary Write, ordered outcomes and nested value budgets match";

    if ( "orphan" in evidence )
        {
        local response = one(compared("orphan"), "orphan response");
        expect(response, "call_status", to_json("unmatched"));
        expect(response, "actual/write_results", "[{\"success\":true}]");
        print "Orphan Write response matches its on-wire result";
        }
    finish();
    }

# @TEST-START-FILE collect.sh
mms-replay-data zeek-json escape '{"value":"a\x5c"b"}'
mms-replay-data compare fields "$MMS_WRITE_FIELDS" write
mms-replay-data compare tree "$MMS_WRITE_TREE" write
if test -n "${MMS_WRITE_ORPHAN:-}"; then
    mms-replay-data compare orphan "$MMS_WRITE_ORPHAN" write
fi
# @TEST-END-FILE
