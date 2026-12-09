# @TEST-DOC: Check call association against the two issue #139 offline replays.
# @TEST-REQUIRES: test -n "$MMS_CALL_READ" && test -n "$MMS_CALL_ORPHAN"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

function business_row(records: Values, target: Value): Value
    {
    local candidates = select_rows(records, "uid", json(get(target, "uid")));
    return one(select_rows(candidates, "pdu_seq", to_json(json(get(target, "pdu_seq")))), "business row for PDU");
    }

event ready()
    {
    local source = rows("read-error/eve");
    local target = rows("read-error/pdus");
    local error_pdu = find_pdu(target, "confirmed_error", "303731");
    local request = find_pdu(target, "confirmed_request", "303731");
    expect(find_pdu(source, "confirmed_error", "303731"), "error_code", to_json("object-non-existent"));
    expect(error_pdu, "service", "<missing>");
    same_field(error_pdu, "uid", request, "uid");
    expect(error_pdu, "call_status", to_json("matched"));
    same_field(error_pdu, "request_pdu_seq", request, "pdu_seq");
    expect(request, "service", to_json("get_variable_access_attributes"));
    same_field(error_pdu, "request_service", request, "service");
    expect(business_row(rows("read-error/attributes"), error_pdu), "error_code", to_json("object_non_existent"));

    local response = find_pdu(target, "confirmed_response", "303732");
    local result = get(find_pdu(source, "confirmed_response", "303732"), "results/0");
    expect(result, "success", "false");
    expect(result, "error/name", to_json("object-non-existent"));
    expect(response, "service", to_json("read"));
    expect(response, "result_count", "1");
    local read_request = find_pdu(target, "confirmed_request", "303732");
    same_field(response, "uid", read_request, "uid");
    same_field(response, "request_pdu_seq", read_request, "pdu_seq");
    expect(response, "results/0", "{\"error\":{\"code\":10,\"name\":\"object-non-existent\"},\"success\":false}");
    expect(business_row(rows("read-error/access"), response), "error_code", to_json("object_non_existent"));

    source = rows("orphan/eve");
    expect(one(select_rows(source, "service", to_json("write")), "EVE Write"), "write_results", "[{\"success\":true}]");
    response = one(select_rows(rows("orphan/pdus"), "service", to_json("write")), "Zeek Write");
    expect(response, "pdu_type", to_json("confirmed_response"));
    expect(response, "invoke_id", "1");
    expect(response, "call_status", to_json("unmatched"));
    expect(response, "request_pdu_seq", "<missing>");
    expect(response, "request_service", "<missing>");
    expect(response, "write_results", "[{\"success\":true}]");
    print "303731 confirmed error, 303732 Read result and orphan Write verified";
    finish();
    }

# @TEST-START-FILE collect.sh
for name in read-error orphan; do
    case "$name" in
        read-error) run=$MMS_CALL_READ ;;
        orphan) run=$MMS_CALL_ORPHAN ;;
    esac
    mms-replay-data verify "$name/verified" "$run"
    mms-replay-data eve "$name/eve" "$run/suricata/eve.json"
    mms-replay-data json "$name/pdus" "$run/zeek/mms_pdu.log"
done
mms-replay-data tsv read-error/attributes "$MMS_CALL_READ/zeek/mms_var_attributes.log"
mms-replay-data tsv read-error/access "$MMS_CALL_READ/zeek/mms_var_access.log"
# @TEST-END-FILE
