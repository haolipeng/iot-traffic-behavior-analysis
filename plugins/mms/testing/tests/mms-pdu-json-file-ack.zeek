# @TEST-DOC: Check the archived ObtainFile request and its constructed empty ACK.
# @TEST-REQUIRES: test -n "$MMS_JSON_FILE_TRANSFER"
# @TEST-EXEC: mms-replay-data compare mms-file-transfer-upload "$MMS_JSON_FILE_TRANSFER/mms-file-transfer-upload" obtain_file > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    local pdus = compared("mms-file-transfer-upload");
    expect_count(pdus, 2, "ObtainFile request and response");
    expect(pdus[0], "pdu_type", "\"confirmed_request\"");
    expect(pdus[0], "actual/file_destination_name", "\"IED1LD0/report.bin\"");
    expect(pdus[1], "pdu_type", "\"confirmed_response\"");
    expect(pdus[1], "actual", "{}");
    finish();
    }
