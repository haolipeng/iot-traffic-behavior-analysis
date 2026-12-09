# @TEST-DOC: Compare native JSON for GetNameList and the two attribute services.
# @TEST-REQUIRES: test -n "$MMS_JSON_DIRECTORY_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    for ( _, fixture in vector("page", "limit", "structure", "segmented") )
        {
        local pdus = compared(fixture);
        local responses = select_rows(pdus, "pdu_type", "\"confirmed_response\"");
        local requests = select_rows(pdus, "pdu_type", "\"confirmed_request\"");
        require(|requests| > 0 && |responses| > 0 && |requests| + |responses| == |pdus|,
                "expected confirmed requests and responses");
        if ( fixture == "limit" )
            {
            require(|array(get(responses[0], "actual/identifiers"))| == 128, "expected 128 retained identifiers");
            expect(responses[0], "actual/name_list_truncated", "true");
            }
        if ( fixture == "structure" )
            expect(responses[0], "actual/type_description_tree/kind", "\"structure\"");
        if ( fixture == "segmented" )
            {
            local counts = vector(36, 11, 9);
            require(|responses| == |counts|, "expected three segmented responses");
            for ( i, count_expected in counts )
                require(|array(get(responses[i], "actual/variables"))| == count_expected,
                        fmt("response %d expected %d variables", i, count_expected));
            }
        }
    finish();
    }

# @TEST-START-FILE collect.sh
root=$MMS_JSON_DIRECTORY_REPLAYS
mms-replay-data compare page "$root/mms-expect-get-name-list-continue-after" get_name_list
mms-replay-data compare limit "$root/mms-name-list-identifier-limit" get_name_list
mms-replay-data compare structure "$root/mms-expect-gva-structure" get_variable_access_attributes
mms-replay-data compare segmented "$root/mms-expect-named-list-segmented" get_named_variable_list_attributes
# @TEST-END-FILE
