# @TEST-DOC: Check file metadata and directory membership without legacy file rows.
# @TEST-REQUIRES: test -n "$MMS_JSON_FILE_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    for ( _, service in vector("file_rename", "file_delete", "file_directory") )
        {
        local pdus = compared(service);
        require(|pdus| == 2, "expected one file request and response");
        expect(pdus[0], "pdu_type", "\"confirmed_request\"");
        expect(pdus[1], "pdu_type", "\"confirmed_response\"");
        if ( service == "file_directory" )
            {
            expect(pdus[0], "actual/file_continue_after", "\"IEDSERVER1.BIN\"");
            expect(pdus[1], "actual/files/0/file_size", "2087744");
            }
        else
            expect(pdus[1], "actual", "{}");
        }
    finish();
    }

# @TEST-START-FILE collect.sh
root=$MMS_JSON_FILE_REPLAYS
mms-replay-data compare file_rename "$root/mms-expect-file-rename" file_rename
mms-replay-data compare file_delete "$root/mms-expect-file-delete" file_delete
mms-replay-data compare file_directory "$root/mms-expect-file-directory-continue-after" file_directory
# @TEST-END-FILE
