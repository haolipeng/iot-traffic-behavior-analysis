# @TEST-DOC: Check ReadJournal range, resume and error association on TCP/1102.
# @TEST-REQUIRES: test -n "$MMS_JSON_SERVICE_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    local exchanges = compared("journal");
    expect_count(exchanges, 5, "ReadJournal requests and responses");
    local query = find_pdu(exchanges, "confirmed_request", "85");
    expect(query, "actual/read_journal_request/journal_name/item", to_json("log1"));
    expect(query, "actual/read_journal_request/range_start/starting_time/milliseconds", "1000");
    expect(query, "actual/read_journal_request/range_stop/ending_time/milliseconds", "4000");
    local first = find_pdu(exchanges, "confirmed_response", "85");
    expect_link(first, query);
    same_field(first, "request_service", query, "service");

    local cursor = find_pdu(exchanges, "confirmed_request", "86");
    local resumed = find_pdu(exchanges, "confirmed_response", "86");
    expect_link(resumed, cursor);
    same_field(resumed, "request_service", cursor, "service");
    local page = "actual/read_journal_response";
    expect(first, page + "/entry_count", "4");
    expect(resumed, page + "/entry_count", "2");
    same_field(cursor, "actual/read_journal_request/entry_to_start_after/entry_identifier_hex",
               first, page + "/entries/1/entry_identifier_hex");
    same_field(resumed, page + "/entries/0", first, page + "/entries/2");
    same_field(resumed, page + "/entries/1", first, page + "/entries/3");

    # A ConfirmedError has no service and is outside the service comparator.
    local request = find_pdu(exchanges, "confirmed_request", "87");
    expect(request, "actual/read_journal_request/journal_name/item", to_json("nolog"));
    local events = select_rows(rows("eve"), "event_type", to_json("iec61850_mms"));
    local errors = select_rows(events, "iec61850_mms/pdu_type", to_json("confirmed_error"));
    local event_row = one(select_rows(errors, "iec61850_mms/invoke_id", "87"), "ReadJournal error");
    same_field(event_row, "flow_id", request, "flow_id");
    expect(event_row, "src_port", "1102");
    expect(event_row, "dest_port", "60710");
    local response = find_pdu(rows("pdus"), "confirmed_error", "87");
    check_direction(event_row, response, "resp_to_orig");
    local error = get(event_row, "iec61850_mms");
    expect(error, "service", "<missing>");
    expect(error, "error_class", to_json("access"));
    expect(error, "error_code", to_json("object-non-existent"));
    same_field(response, "error_class", error, "error_class");
    same_field(response, "error_code", error, "error_code");
    expect(response, "service", "<missing>");
    expect_link(response, request);
    same_field(response, "request_service", request, "service");
    finish();
    }

# @TEST-START-FILE collect.sh
run="$MMS_JSON_SERVICE_REPLAYS/mms-expect-information-report-variables"
mms-replay-data compare journal "$run" read_journal
mms-replay-data eve-events eve "$run/suricata/eve.json"
mms-replay-data json pdus "$run/zeek/mms_pdu.log"
# @TEST-END-FILE
