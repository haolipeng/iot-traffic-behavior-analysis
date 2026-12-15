# @TEST-DOC: Replay evidence for synthesized success responses and retention boundaries.
# @TEST-REQUIRES: test -n "$MMS_JSON_SYNTHETIC_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    for ( _, name in vector("initiate-upload-sequence", "upload-segment", "terminate-upload-sequence",
                          "request-domain-download", "request-domain-upload", "load-domain-content",
                          "store-domain-content") )
        {
        local pdus = compared(name);
        require(|pdus| == 2, "expected matched request and response");
        expect(pdus[0], "pdu_type", "\"confirmed_request\"");
        expect(pdus[1], "pdu_type", "\"confirmed_response\"");
        }
    expect(one(compared("read-result-limit"), "Read limit"), "actual/original_count", "256");
    expect(one(compared("named-list-member-limit"), "named list limit"),
           "actual/variable_list_truncation_reason", "\"variable_limit\"");
    expect(one(compared("report-result-limit"), "report limit"), "actual/original_count", "2048");

    local attributes = compared("gva-type-depth-limit");
    expect_count(attributes, 4, "GetVariableAccessAttributes exchanges");
    local responses = select_rows(attributes, "pdu_type", "\"confirmed_response\"");
    expect_count(responses, 2, "GetVariableAccessAttributes responses");
    expect(responses[0], "actual/type_description_tree/kind", "\"array\"");
    expect(responses[0], "actual/type_parse_error", "<missing>");
    local depth_error = "\"type_description depth exceeded\"";
    expect(responses[1], "expected/type_parse_error", depth_error);
    expect(responses[1], "actual/type_parse_error", depth_error);
    expect(responses[1], "actual/mms_deletable", "false");
    expect(responses[1], "actual/type_description", "<missing>");
    expect(responses[1], "actual/type_description_tree", "<missing>");

    local generalized = one(compared("read-generalized-time"), "GeneralizedTime");
    expect(generalized, "actual/results",
           "[{\"data\":{\"tag\":11,\"type\":\"unknown\",\"value_hex\":\"32303234303130313132303030305a\"},\"success\":true},{\"data\":{\"type\":\"boolean\",\"value\":true},\"success\":true}]");

    local real = one(compared("read-real"), "REAL response");
    expect(real, "pdu_type", "\"confirmed_response\"");
    expect(real, "actual/result_count", "3");
    local results = array(get(real, "actual/results"));
    require(|results| == 3, "expected three REAL response results");
    expect(results[0], "", "{\"data\":{\"tag\":8,\"type\":\"unknown\",\"value_hex\":\"800101\"},\"success\":true}");
    expect(results[1], "", "{\"data\":{\"type\":\"boolean\",\"value\":true},\"success\":true}");
    expect(results[2], "", "{\"data\":{\"children\":[{\"index\":0,\"tag\":8,\"type\":\"unknown\",\"value_hex\":\"\"}],\"truncated\":false,\"type\":\"structure\"},\"success\":true}");

    local obtain = compared("obtain-source-server");
    require(|obtain| == 2, "expected ObtainFile request and response");
    expect(obtain[0], "actual/file_source_server_present", "true");
    expect(obtain[0], "actual/file_source_server_raw", "\"a007060528ca220201\"");

    local report = one(compared("report-unsupported-vas"), "unsupported report access");
    local engine = document("report-unsupported-vas/engine")$text;
    require(! (/expression error/ in engine), fmt("report dispatch failed: %s", engine));
    expect(report, "actual/variable_access_unsupported_tag", "2");
    expect(report, "actual/results/0/data/value", "true");
    expect(report, "actual/variables", "<missing>");
    expect(report, "actual/variable_list_name", "<missing>");

    local upload = compared("upload-cli");
    require(|upload| > 0, "--all-services yielded no upload PDUs");
    for ( _, pdu in upload )
        expect(pdu, "service", "\"upload_segment\"");
    finish();
    }

# @TEST-START-FILE collect.sh
root=$MMS_JSON_SYNTHETIC_REPLAYS
for name in initiate-upload-sequence upload-segment terminate-upload-sequence request-domain-download request-domain-upload load-domain-content store-domain-content; do
    service=$(printf '%s' "$name" | tr '-' '_')
    mms-replay-data compare-services "$name" "$root/mms-expect-service-$name" "$service"
done
mms-replay-data compare read-result-limit "$root/mms-expect-service-read-result-limit" read
mms-replay-data compare named-list-member-limit "$root/mms-expect-service-named-list-member-limit" get_named_variable_list_attributes
mms-replay-data compare gva-type-depth-limit "$root/mms-expect-service-gva-type-depth-limit" get_variable_access_attributes
mms-replay-data compare report-result-limit "$root/mms-expect-service-report-result-limit" information_report
mms-replay-data compare read-generalized-time "$root/mms-expect-service-read-generalized-time" read
mms-replay-data compare read-real "$root/mms-expect-service-read-real" read
mms-replay-data compare obtain-source-server "$root/mms-expect-service-obtain-source-server" obtain_file
mms-replay-data text report-unsupported-vas/engine "$root/mms-expect-service-report-unsupported-vas/zeek/engine.log"
mms-replay-data compare report-unsupported-vas "$root/mms-expect-service-report-unsupported-vas" information_report
mms-replay-data compare upload-cli "$root/mms-expect-service-upload-segment" --all-services
# @TEST-END-FILE
