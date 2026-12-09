# @TEST-DOC: Check ordered named variable list attributes in offline replays.
# @TEST-REQUIRES: test -n "$MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

function check_segment_loss()
    {
    local records = compared("missing-segment", 1);
    expect_count(records, 4, "compared PDUs");
    local requests = select_rows(records, "pdu_type", to_json("confirmed_request"));
    expect_count(requests, 3, "requests before missing response");
    for ( index, request in requests )
        {
        expect(request, "invoke_id", fmt("%d", index + 3));
        expect(request, "status", to_json("match"));
        }
    local response = one(select_rows(records, "pdu_type", to_json("confirmed_response")), "remaining response");
    expect(response, "invoke_id", "5");
    expect(response, "status", to_json("eve_pdu_not_logged"));
    expect_count(array(get(response, "eve_lines")), 0, "EVE references for remaining response");
    local zeek_refs = array(get(response, "zeek_pdus"));
    require(|zeek_refs| > 0, "expected Zeek references for remaining response, got 0");
    local conn = rows("missing-segment/conn");
    require(|conn| > 0, "expected connection rows, got 0");
    expect(conn[0], "missed_bytes", to_json("944"));
    local errors = rows("missing-segment/parse");
    require(|errors| > 0, "expected parse diagnostics, got 0");
    expect(errors[0], "parse_error", to_json("pres_parse_error"));
    print "Removed fragment: TCP missed 944 bytes, followed by a PRES parse error";
    }

event ready()
    {
    local named = compared("mms-expect-named-list");
    expect_count(named, 2, "named-list request and response");
    expect(named[0], "actual/object_name/item", to_json("LLN0$dsMmtr1"));
    expect(named[1], "actual/variable_count", "20");
    expect_count(array(get(named[1], "actual/variables")), 20, "variables");
    expect(named[1], "actual/variables/0/item", to_json("MMTR1$MX$SupWh"));
    expect(named[1], "actual/mms_deletable", "false");

    local sample = "mms-expect-named-list-segmented";
    local segmented = compared(sample);
    local responses = select_rows(segmented, "pdu_type", to_json("confirmed_response"));
    expect_count(responses, 3, "segmented responses");
    local counts = vector("36", "11", "9");
    for ( index, response in responses )
        {
        expect(response, "invoke_id", fmt("%d", index + 3));
        expect(response, "actual/variable_count", counts[index]);
        expect(call_status(sample + "/pdus", response), "", to_json("matched"));
        }
    one(compared("mms-service-anomaly-get-named-variable-list-attributes"), "orphan PDU");

    local empty = compared("empty");
    expect_count(empty, 2, "empty-list PDUs");
    expect(empty[1], "actual", "{\"mms_deletable\":true,\"variable_count\":0,\"variable_list_present\":true,\"variable_list_truncated\":false,\"variables\":[]}");
    same_field(empty[1], "expected", empty[1], "actual");
    local absent = compared("absent");
    expect_count(absent, 2, "absent-list PDUs");
    expect(absent[1], "actual", "{\"mms_deletable\":false,\"variable_list_present\":false,\"variable_list_truncated\":false}");
    same_field(absent[1], "expected", absent[1], "actual");
    expect(call_status("absent/pdus", absent[1]), "", to_json("matched"));
    local details = select_rows(rows("absent/business"), "uid", json(get(absent[1], "uid")));
    local detail = one(select_rows(details, "pdu_seq", to_json(json(get(absent[1], "pdu_seq")))), "absent response detail");
    expect(detail, "parse_status", to_json("partial"));

    local exact = compared("exact");
    expect_count(exact, 2, "exact-limit PDUs");
    expect(exact[1], "actual/variable_count", "256");
    expect(exact[1], "actual/variable_list_truncated", "false");
    local overflow = compared("overflow");
    expect_count(overflow, 2, "overflow PDUs");
    expect(overflow[1], "actual/variable_count", "256");
    expect(overflow[1], "actual/variable_list_truncated", "true");
    expect(overflow[1], "actual/variable_list_truncation_reason", to_json("variable_limit"));
    same_field(overflow[1], "actual/variables", exact[1], "actual/variables");
    same_field(overflow[1], "actual/variables/0", overflow[1], "actual/variables/1");
    expect(overflow[1], "actual/variables/2", "{\"item\":\"AssociationMember\",\"scope\":\"aa_specific\"}");
    expect(overflow[1], "actual/variables/255/item", to_json("Member255"));

    local dropped = find_pdu(compared("missing-list", 1), "confirmed_response", json(get(empty[1], "invoke_id")));
    expect(dropped, "status", to_json("member_mismatch"));
    expect(dropped, "differences", "[\"variables\"]");
    local added = find_pdu(compared("empty-list", 1), "confirmed_response", json(get(absent[1], "invoke_id")));
    expect(added, "status", to_json("member_mismatch"));
    expect(added, "differences", "[\"variable_count\",\"variables\"]");

    check_segment_loss();
    local total = |named| + |segmented| + 1 + |empty| + |absent| + |exact| + |overflow|;
    print fmt("%d named variable list attribute PDUs match", total);
    finish();
    }

# @TEST-START-FILE collect.sh
root=$MMS_VARLIST_ATTRIBUTES_JSON_REPLAYS
for name in mms-expect-named-list mms-expect-named-list-segmented \
    mms-service-anomaly-get-named-variable-list-attributes empty absent exact overflow missing-segment; do
    mms-replay-data compare "$name" "$root/$name" get_named_variable_list_attributes
done
for name in mms-expect-named-list-segmented absent; do
    mms-replay-data json "$name/pdus" "$root/$name/zeek/mms_pdu.log"
done
mms-replay-data tsv "absent/business" "$root/absent/zeek/mms_varlist_attributes.log"
mms-replay-data tsv "missing-segment/conn" "$root/missing-segment/zeek/conn.log"
mms-replay-data tsv "missing-segment/parse" "$root/missing-segment/zeek/mms_parse_status.log"
scratch=$(mktemp -d ./varlist-replay.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
mutate-mms-replay missing-list "$root/empty" "$scratch/missing-list"
mms-replay-data compare missing-list "$scratch/missing-list" get_named_variable_list_attributes
mutate-mms-replay empty-list "$root/absent" "$scratch/empty-list"
mms-replay-data compare empty-list "$scratch/empty-list" get_named_variable_list_attributes
# @TEST-END-FILE
