# @TEST-DOC: Check call association and error projection in same-capture JSON replays.
# @TEST-REQUIRES: test -n "$MMS_CALL_JSON_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

function check_direction(source: Value, target: Value, direction: string)
    {
    expect(target, "direction", to_json(direction));
    local src = direction == "orig_to_resp" ? "orig" : "resp";
    local dst = direction == "orig_to_resp" ? "resp" : "orig";
    same_field(target, fmt("id/%s_h", src), source, "src_ip");
    same_field(target, fmt("id/%s_p/port", src), source, "src_port");
    same_field(target, fmt("id/%s_h", dst), source, "dest_ip");
    same_field(target, fmt("id/%s_p/port", dst), source, "dest_port");
    }

function check_call(source: Values, target: Values, kind: string, invoke: string, direction: string): Value
    {
    local kind_rows = select_rows(source, "iec61850_mms/pdu_type", to_json(kind));
    local eve = one(select_rows(kind_rows, "iec61850_mms/invoke_id", invoke), "EVE PDU");
    local actual = find_pdu(target, kind, invoke);
    check_direction(eve, actual, direction);
    return get(eve, "iec61850_mms");
    }

function expect_link(response: Value, request: Value)
    {
    expect(response, "call_status", to_json("matched"));
    same_field(response, "uid", request, "uid");
    same_field(response, "request_pdu_seq", request, "pdu_seq");
    }

function check_errors()
    {
    local source = rows("read-error/eve");
    local target = rows("read-error/pdus");
    local eve = check_call(source, target, "confirmed_error", "303731", "resp_to_orig");
    check_call(source, target, "confirmed_request", "303731", "orig_to_resp");
    local response = find_pdu(target, "confirmed_error", "303731");
    local request = find_pdu(target, "confirmed_request", "303731");
    expect(eve, "service", "<missing>");
    expect(response, "service", "<missing>");
    expect_link(response, request);
    expect(request, "service", to_json("get_variable_access_attributes"));
    same_field(response, "request_service", request, "service");
    expect(eve, "error_class", to_json("access"));
    expect(eve, "error_code", to_json("object-non-existent"));
    same_field(response, "error_class", eve, "error_class");
    same_field(response, "error_code", eve, "error_code");

    eve = check_call(source, target, "confirmed_response", "303732", "resp_to_orig");
    check_call(source, target, "confirmed_request", "303732", "orig_to_resp");
    response = find_pdu(target, "confirmed_response", "303732");
    expect_link(response, find_pdu(target, "confirmed_request", "303732"));
    expect(response, "service", to_json("read"));
    expect(response, "error_class", "<missing>");
    expect(response, "error_code", "<missing>");
    expect(eve, "results", "[{\"error\":{\"code\":10,\"name\":\"object-non-existent\"},\"success\":false}]");
    same_field(response, "results", eve, "results");
    }

function check_orphan_requests()
    {
    local source = rows("orphan-error/eve");
    local target = rows("orphan-error/pdus");
    for ( _, invoke in vector("7", "8") )
        {
        local eve = check_call(source, target, "confirmed_error", invoke, "resp_to_orig");
        local response = find_pdu(target, "confirmed_error", invoke);
        expect(response, "call_status", to_json("unmatched"));
        for ( _, field in vector("service", "request_pdu_seq", "request_service") )
            expect(response, field, "<missing>");
        expect(eve, "error_class", invoke == "7" ? to_json("access") : to_json("others"));
        expect(eve, "error_code", invoke == "7" ? to_json("object-non-existent") : to_json("42"));
        same_field(response, "error_class", eve, "error_class");
        same_field(response, "error_code", eve, "error_code");
        }

    source = rows("orphan/eve");
    target = rows("orphan/pdus");
    local write_eve = check_call(source, target, "confirmed_response", "1", "resp_to_orig");
    local write_response = find_pdu(target, "confirmed_response", "1");
    expect(write_response, "service", to_json("write"));
    expect(write_response, "call_status", to_json("unmatched"));
    expect(write_response, "request_pdu_seq", "<missing>");
    expect(write_response, "request_service", "<missing>");
    expect(write_eve, "write_results", "[{\"success\":true}]");
    same_field(write_response, "write_results", write_eve, "write_results");
    }

function check_management(name: string, kinds: set[string], invokes: string_vec)
    {
    local source: Values = vector();
    local target: Values = vector();
    local seen: set[string] = set();
    for ( _, row in rows(name + "/eve") )
        {
        local kind = string_field(row, "iec61850_mms/pdu_type");
        if ( kind in kinds )
            {
            source += row;
            add seen[kind];
            }
        }
    require(seen == kinds, fmt("PDU types expected %s, got %s", kinds, seen));
    for ( _, row in rows(name + "/pdus") )
        if ( string_field(row, "pdu_type") in kinds )
            target += row;
    expect_count(target, |source|, "management PDUs");
    if ( |invokes| > 0 )
        expect_count(source, |invokes|, "management invoke IDs");
    for ( index, row in source )
        {
        local eve = get(row, "iec61850_mms");
        if ( |invokes| > 0 )
            expect(eve, "invoke_id", invokes[index]);
        local direction = string_field(eve, "direction");
        require(direction in set("request", "response"), fmt("unexpected EVE direction %s", direction));
        check_direction(row, target[index], direction == "request" ? "orig_to_resp" : "resp_to_orig");
        local expected: Value = [$object=copy(eve$object)];
        local actual: Value = [$object=copy(target[index]$object)];
        delete expected$object["direction"];
        for ( _, field in vector("ts", "uid", "id", "pdu_seq", "direction") )
            delete actual$object[field];
        same(actual, expected, fmt("management PDU %d", index));
        }
    }

function check_reused_invoke()
    {
    expect_count(compared("same-id"), 8, "compared PDUs");
    local target = rows("same-id/pdus");
    local requests = select_rows(target, "pdu_type", to_json("confirmed_request"));
    local links: set[count, count, count] = set();
    for ( _, response in select_rows(target, "pdu_type", to_json("confirmed_response")) )
        {
        local same_connection = select_rows(requests, "uid", json(get(response, "uid")));
        local request = one(select_rows(same_connection, "pdu_seq", json(get(response, "request_pdu_seq"))),
                            "request referenced by response");
        expect(request, "invoke_id", "7");
        expect(response, "invoke_id", "7");
        local direction = string_field(request, "direction");
        require(direction in set("orig_to_resp", "resp_to_orig"), fmt("unexpected request direction %s", direction));
        expect(response, "direction", to_json(direction == "orig_to_resp" ? "resp_to_orig" : "orig_to_resp"));
        expect(response, "call_status", to_json("matched"));
        expect(response, "request_service", to_json("identify"));
        add links[to_count(json(get(response, "id/orig_p/port"))),
                  to_count(json(get(response, "pdu_seq"))),
                  to_count(json(get(response, "request_pdu_seq")))];
        }
    local expected: set[count, count, count] = set([41000, 5, 3], [41000, 6, 4], [41000, 8, 7], [41001, 4, 3]);
    require(links == expected, fmt("port and sequence links expected %s, got %s", expected, links));
    }

event ready()
    {
    check_errors();
    check_orphan_requests();
    check_management("read-error", set("initiate_request", "initiate_response", "conclude_request", "conclude_response"), vector());
    check_management("cancel", set("cancel_request", "cancel_response"), vector("42", "42"));
    check_management("reject", set("reject"), vector("0", "<missing>"));
    check_reused_invoke();
    print "ConfirmedError, Read, Write, management PDUs and legal invoke-ID reuse matched";
    finish();
    }

# @TEST-START-FILE collect.sh
for name in read-error orphan cancel reject orphan-error; do
    run="$MMS_CALL_JSON_REPLAYS/$name"
    mms-replay-data verify "$name/verified" "$run"
    mms-replay-data eve-events "$name/eve" "$run/suricata/eve.json"
    mms-replay-data json "$name/pdus" "$run/zeek/mms_pdu.log"
done
run="$MMS_CALL_JSON_REPLAYS/same-id"
mms-replay-data compare same-id "$run" --all-services
mms-replay-data json same-id/pdus "$run/zeek/mms_pdu.log"
# @TEST-END-FILE
