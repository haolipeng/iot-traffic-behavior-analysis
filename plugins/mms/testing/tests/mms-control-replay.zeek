# @TEST-DOC: Compare control Write requests and their responses against archived captures.
# @TEST-REQUIRES: test -n "$MMS_CONTROL_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

function check(name: string, actions: string_vec)
    {
    local requests: Values = vector();
    local controls: Values = vector();
    local records = compared(name);
    for ( _, row in select_rows(records, "pdu_type", to_json("confirmed_request")) )
        {
        requests += get(row, "actual/write_items");
        for ( _, item in array(get(row, "actual/write_items")) )
            if ( present(get(item, "control")) )
                controls += get(item, "control");
        }
    expect_count(controls, |actions|, "control actions");
    for ( index, control in controls )
        expect(control, "action", to_json(actions[index]));
    local responses = select_rows(records, "pdu_type", to_json("confirmed_response"));
    require(|responses| > 0, "expected Write responses, got 0");
    for ( _, response in responses )
        expect(response, "call_status", to_json("matched"));

    local target = select_rows(rows(name + "/pdus"), "service", to_json("write"));
    for ( _, row in target )
        {
        if ( json(get(row, "pdu_type")) == to_json("confirmed_request") )
            {
            for ( _, item in array(get(row, "write_items")) )
                require(present(get(item, "data")) || present(get(item, "control")), fmt("expected data or control in Write item, got %s", json(item)));
            }
        else
            {
            local request = find_pdu(target, "confirmed_request", json(get(row, "invoke_id")));
            same_field(row, "uid", request, "uid");
            same_field(row, "request_pdu_seq", request, "pdu_seq");
            }
        }

    switch ( name )
        {
        case "direct":
            expect(controls[0], "T", "{\"fraction\":0,\"index\":4,\"quality\":24,\"seconds\":1705320000,\"type\":\"utc-time\"}");
            expect(controls[0], "ctlVal", "{\"index\":0,\"type\":\"boolean\",\"value\":true}");
            expect(controls[0], "operTm", "{\"fraction\":0,\"index\":1,\"quality\":0,\"seconds\":0,\"type\":\"utc-time\"}");
            expect(controls[0], "origin", "{\"orCat\":\"station-control\",\"orIdent\":\"ST1\"}");
            expect(controls[0], "ctlNum", "1");
            expect(controls[0], "test", "false");
            expect(controls[0], "check", "{\"interlockcheck\":true,\"synchrocheck\":false}");
            require(|controls[0]$object| == 8, fmt("expected 8 control fields, got %s", json(controls[0])));
            break;
        case "sbo":
            for ( _, control in controls )
                expect(control, "check", "{\"interlockcheck\":true,\"synchrocheck\":true}");
            break;
        case "cancel":
            expect(controls[1], "ctlNum", "5");
            expect(controls[1], "test", "false");
            expect(controls[1], "check", "<missing>");
            expect(controls[1], "operTm", "<missing>");
            break;
        case "non-control":
            expect(requests[0], "0/data", "{\"canonical\":\"boolean:true\",\"type\":\"boolean\",\"value\":true}");
            break;
        case "malformed":
            local malformed = one(array(requests[0]), "malformed control item");
            local object_name = string_field(malformed, "variable/item");
            require(/\$SBOw$/ in object_name, fmt("expected object ending in $SBOw, got %s", object_name));
            expect(malformed, "data/type", to_json("structure"));
            break;
        case "failure":
            expect(responses[0], "actual/write_results/0/success", "false");
            break;
        }
    print fmt("%s: Write fields and results match", name);
    }

event ready()
    {
    check("direct", vector("operate"));
    check("sbo", vector("select_with_value", "operate"));
    check("cancel", vector("select_with_value", "cancel"));
    check("non-control", vector());
    check("malformed", vector());
    check("failure", vector("operate"));
    finish();
    }

# @TEST-START-FILE collect.sh
for name in direct sbo cancel non-control malformed failure; do
    run="$MMS_CONTROL_REPLAYS/$name"
    mms-replay-data compare "$name" "$run" write
    mms-replay-data json "$name/pdus" "$run/zeek/mms_pdu.log"
done
# @TEST-END-FILE
