# @TEST-DOC: Check that Read comparison uses only native per-PDU JSON data.
# @TEST-REQUIRES: test -n "$MMS_JSON_READ_REPLAY"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    local response = one(select_rows(compared("json-read"), "pdu_type", to_json("confirmed_response")), "Read response");
    local results = array(get(response, "actual/results"));
    expect_count(results, 2, "Read results");
    expect(response, "actual/results/0/data/value", "1234.5");
    expect(response, "actual/results/1/data/value", "-567.8900146484375");

    for ( _, name in vector("reorder", "drop", "string") )
        {
        response = one(select_rows(compared(name, 1), "pdu_type", to_json("confirmed_response")), "Read response");
        expect(response, "status", to_json("member_mismatch"));
        expect(response, "differences", "[\"results\"]");
        }
    response = find_pdu(compared("wrong-eve-direction", 1), "confirmed_response", "1");
    expect(response, "status", to_json("member_mismatch"));
    expect(response, "differences", "[\"direction\"]");
    finish();
    }

# @TEST-START-FILE collect.sh
scratch=$(mktemp -d ./read-replay.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
for variant in json-read reorder drop string wrong-eve-direction; do
    mutate-mms-replay "$variant" "$MMS_JSON_READ_REPLAY" "$scratch/$variant"
    mms-replay-data compare "$variant" "$scratch/$variant" read
done
# @TEST-END-FILE
