# @TEST-DOC: Check default summary, explicit detail and explicit disabled projections.
# @TEST-REQUIRES: test -n "$MMS_JSON_REPORT_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    for ( _, mode in vector("default", "detail", "off") )
        {
        expect_count(compared(mode + "-comparison"), 1, "compared report");
        local report = one(select_rows(rows(mode), "service", "\"information_report\""), mode);
        expect(report, "invoke_id", "<missing>");
        if ( mode == "off" )
            {
            expect(report, "iec61850_report", "<missing>");
            expect(report, "result_count", "<missing>");
            }
        else
            {
            expect(report, "iec61850_report/rpt_id", "\"FixtureReport\"");
            expect(report, "iec61850_report/inclusion_count", "1");
            expect(report, "result_count", "4");
            }
        if ( mode == "detail" )
            {
            require(|array(get(report, "results"))| == 4, "expected four detailed results");
            expect(report, "results/3/data", "{\"type\":\"unsigned\",\"value\":7}");
            }
        else
            expect(report, "results", "<missing>");
        }
    finish();
    }

# @TEST-START-FILE collect.sh
for mode in default detail off; do
    run="$MMS_JSON_REPORT_REPLAYS/$mode"
    mms-replay-data json "$mode" "$run/zeek/mms_pdu.log"
    mms-replay-data compare "$mode-comparison" "$run" information_report
done
# @TEST-END-FILE
