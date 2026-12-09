# @TEST-DOC: Verify report JSON against EVE on the configured nonstandard TPKT port.
# @TEST-REQUIRES: test -n "$MMS_JSON_REPORT_PORT_REPLAY"
# @TEST-EXEC: mms-replay-data compare mms-expect-information-report-variables "$MMS_JSON_REPORT_PORT_REPLAY" information_report > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    local reports = compared("mms-expect-information-report-variables");
    require(|reports| == 4, "expected four InformationReports");
    local found = F;
    for ( _, report in reports )
        {
        expect(report, "status", "\"match\"");
        expect(report, "invoke_id", "null");
        local results = array(get(report, "actual/results"));
        if ( |results| == 2 && json(get(results[0], "data/value")) == "-123" &&
             json(get(results[1], "data/value")) == "true" )
            found = T;
        }
    require(found, "no report contains the ordered values -123 and true");
    finish();
    }
