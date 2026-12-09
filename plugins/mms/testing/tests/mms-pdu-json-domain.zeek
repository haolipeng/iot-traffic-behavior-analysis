# @TEST-DOC: Verify all download request and response projections on the archived capture.
# @TEST-REQUIRES: test -n "$MMS_JSON_DOMAIN_REPLAY"
# @TEST-EXEC: mms-replay-data compare mms-expect-download-sequence-two-segments "$MMS_JSON_DOMAIN_REPLAY" initiate_download_sequence download_segment terminate_download_sequence > evidence.jsonl
# @TEST-EXEC: mms-replay-data json mms-expect-download-sequence-two-segments/pdu "$MMS_JSON_DOMAIN_REPLAY/zeek/mms_pdu.log" >> evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    expect_count(compared("mms-expect-download-sequence-two-segments"), 8, "paired domain PDUs");
    local pdus: Values = vector();
    for ( _, pdu in rows("mms-expect-download-sequence-two-segments/pdu") )
        {
        local service = get(pdu, "service");
        if ( service?$text && service$text in set("initiate_download_sequence",
             "download_segment", "terminate_download_sequence") )
            pdus += pdu;
        }
    expect_count(pdus, 8, "domain download calls");
    expect(pdus[0], "domain_capabilities", "[\"firmware\"]");
    expect(pdus[0], "domain_sharable", "false");
    local segments = 0;
    for ( index in pdus )
        {
        if ( index % 2 != 0 )
            next;
        local response = pdus[index + 1];
        expect(pdus[index], "domain_name", "\"IED1LD0\"");
        expect(response, "domain_name", "<missing>");
        expect(response, "call_status", "\"matched\"");
        same_field(response, "request_pdu_seq", pdus[index], "pdu_seq");
        if ( json(get(response, "service")) == "\"download_segment\"" )
            {
            expect(response, "domain_data_length", "16");
            expect(response, "domain_more_follows", segments == 0 ? "true" : "false");
            ++segments;
            }
        }
    require(segments == 2, "expected two download segments");
    finish();
    }
