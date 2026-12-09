# @TEST-DOC: Check GetNameList projections in same-capture offline replays.
# @TEST-REQUIRES: test -n "$MMS_NAME_LIST_JSON_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    local records: table[string] of Values = table();
    local total: count = 0;
    for ( _, name in rows("cases") )
        {
        local fixture = name$text;
        local pdus = compared(fixture);
        require(|pdus| > 0, "expected GetNameList PDUs, got 0");
        records[fixture] = pdus;
        total += |pdus|;
        }

    context = "mms-expect-get-name-list-continue-after";
    require("mms-expect-get-name-list-continue-after" in records, "required replay directory missing");
    local page = records["mms-expect-get-name-list-continue-after"];
    expect_count(page, 2, "page PDUs");
    expect(page[0], "actual", "{\"continue_after\":\"generic\",\"object_class\":\"domain\",\"object_scope\":\"vmd_specific\"}");
    expect(call_status(context + "/pdus", page[1]), "", to_json("matched"));
    expect(page[1], "actual/more_follows", "false");

    context = "mms-expect-get-name-list";
    require("mms-expect-get-name-list" in records, "required replay directory missing");
    expect(one(records["mms-expect-get-name-list"], "request only"), "pdu_type", to_json("confirmed_request"));
    context = "derived-response-only";
    require("derived-response-only" in records, "required replay directory missing");
    local orphan = one(records["derived-response-only"], "orphan response");
    expect(orphan, "pdu_type", to_json("confirmed_response"));
    expect(call_status(context + "/pdus", orphan), "", to_json("unmatched"));
    same_field(orphan, "actual/identifiers", page[1], "actual/identifiers");

    context = "mms-name-list-duplicates";
    require("mms-name-list-duplicates" in records, "required replay directory missing");
    local duplicates = records["mms-name-list-duplicates"];
    expect_count(duplicates, 2, "duplicate-name PDUs");
    expect(duplicates[1], "actual/identifiers", "[\"Same\",\"Same\",\"Same\"]");

    context = "mms-name-list-identifier-limit";
    require("mms-name-list-identifier-limit" in records, "required replay directory missing");
    local limit = find_pdu(records["mms-name-list-identifier-limit"], "confirmed_response", "100");
    expect(limit, "actual/identifier_count", "128");
    expect_count(array(get(limit, "actual/identifiers")), 128, "identifiers");
    expect(limit, "actual/observed_identifier_count", "129");
    expect(limit, "actual/name_list_truncated", "true");
    expect(limit, "actual/name_list_truncation_reason", to_json("identifier_limit"));

    context = "mms-name-list-boundaries";
    require("mms-name-list-boundaries" in records, "required replay directory missing");
    for ( _, invoke in vector("100", "101", "102") )
        {
        local response = find_pdu(records["mms-name-list-boundaries"], "confirmed_response", invoke);
        expect(response, "actual/identifiers", "[]");
        expect(response, "actual/observed_identifier_count", "0");
        expect(response, "actual/more_follows", invoke == "102" ? "false" : "true");
        expect(response, "actual/more_follows_present", invoke == "100" ? "false" : "true");
        }

    context = "mms-name-list-response-errors";
    require("mms-name-list-response-errors" in records, "required replay directory missing");
    local bad = records["mms-name-list-response-errors"];
    local error_response = find_pdu(bad, "confirmed_response", "100");
    expect(error_response, "actual/identifiers", "<missing>");
    expect(error_response, "actual/name_list_parse_error", to_json("missing_identifier_list"));
    error_response = find_pdu(bad, "confirmed_response", "102");
    expect(error_response, "actual/identifiers", "[\"LLN0$ST$Name000\"]");
    expect(error_response, "actual/name_list_parse_error", to_json("invalid_response_tlv"));
    error_response = find_pdu(bad, "confirmed_response", "103");
    expect(error_response, "actual/identifiers", "<missing>");
    expect(error_response, "actual/name_list_parse_error", to_json("invalid_response_tlv"));
    error_response = find_pdu(bad, "confirmed_response", "104");
    expect(error_response, "actual/name_list_parse_error", to_json("invalid_more_follows"));
    expect(error_response, "actual/more_follows_present", "true");
    print fmt("%d GetNameList PDUs match across %d replays", total, |records|);
    finish();
    }

# @TEST-START-FILE collect.sh
root=$MMS_NAME_LIST_JSON_REPLAYS
mms-replay-data directories "cases" "$root"
for run in "$root"/* "$root"/.[!.]* "$root"/..?*; do
    test -d "$run" || continue
    name="${run##*/}"
    mms-replay-data compare "$name" "$run" get_name_list
    case "$name" in
        mms-expect-get-name-list-continue-after|derived-response-only)
            mms-replay-data json "$name/pdus" "$run/zeek/mms_pdu.log" ;;
    esac
done
# @TEST-END-FILE
