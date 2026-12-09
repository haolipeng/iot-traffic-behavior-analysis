# @TEST-DOC: Check that decoded file handles, responses and associations survive PRES.
# @TEST-REQUIRES: test -n "$MMS_JSON_FILE_TRANSFER"
# @TEST-EXEC: mms-replay-data compare mms-file-transfer-download "$MMS_JSON_FILE_TRANSFER/mms-file-transfer-download" file_open file_read file_close > evidence.jsonl
# @TEST-EXEC: mms-replay-data json mms-file-transfer-download/pdu "$MMS_JSON_FILE_TRANSFER/mms-file-transfer-download/zeek/mms_pdu.log" >> evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    expect_count(compared("mms-file-transfer-download"), 8, "paired file PDUs");
    local calls: Values = vector();
    for ( _, pdu in rows("mms-file-transfer-download/pdu") )
        {
        if ( json(get(pdu, "invoke_id")) in set("101", "102", "103", "104") )
            calls += pdu;
        }
    expect_count(calls, 8, "file calls");
    for ( index in calls )
        {
        if ( index % 2 == 0 )
            {
            local response = calls[index + 1];
            same(get(response, "invoke_id"), get(calls[index], "invoke_id"), "invoke ID");
            expect(response, "call_status", "\"matched\"");
            same_field(response, "request_pdu_seq", calls[index], "pdu_seq");
            }
        }
    finish();
    }
