# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" "$PACKAGE/var_access.zeek" %INPUT mms::log_pdu=T
# @TEST-EXEC: jq -se 'map(select(.pdu_type == "confirmed_response") | {invoke_id, result_count, truncated, original_count, truncation_reason}) == [{"invoke_id":1,"result_count":256,"truncated":false,"original_count":null,"truncation_reason":null},{"invoke_id":2,"result_count":256,"truncated":true,"original_count":256,"truncation_reason":"access_result_limit"}]' mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.pdu_type == "confirmed_response" and .invoke_id == 1) | [.results[0].data, (.results[1].data | {type,milliseconds,days_since_epoch})]) == [[{"type":"utc-time","seconds":2,"fraction":66051,"quality":128},{"type":"binary-time","milliseconds":1000,"days_since_epoch":2}]]' mms_pdu.log
# @TEST-EXEC: zeek-cut operation invoke_id object_path listindex < mms_varlist_access.log | awk '$1=="read" {key=$2; if ($3!="vmd:wire" || $4!=seen[key]++) exit 1} END {if (seen[1]!=256 || seen[2]!=256) exit 1}'
# @TEST-EXEC: grep -F '{"type": "utc_time", "value": "0x0000000201020380"}' mms_varlist_access.log >/dev/null
# @TEST-EXEC: grep -F '{"type": "binary_time", "value": "0x000003e80002"}' mms_varlist_access.log >/dev/null
# @TEST-EXEC: zeek-cut operation invoke_id listindex value < mms_varlist_access.log | awk -F '\t' '$1=="read" && $2==1 && $3==2 {print $4}' > deep-value.json
# @TEST-EXEC: python3 -c 'from functools import reduce; import json; root = json.load(open("deep-value.json")); assert root["truncated"]; leaf = reduce(lambda node, _: node["values"][0], range(13), root); assert leaf == {"type": "array", "truncated": True, "values": []}'

module mms;

function read_call(c: connection, id: int, count_results: count) {
    local cached: ObjectName = [$vmd_specific="cached"];
    local request_body: Read_Request = [
        $specificationWithResult=F,
        $variableAccessSpecificatn=[$variableListName=cached]
    ];
    local request_choice: ConfirmedServiceRequest = [$read=request_body];
    local request: Confirmed_RequestPDU = [$invokeID=id, $confirmedServiceRequest=request_choice];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request]);

    local wire: ObjectName = [$vmd_specific="wire"];
    local data: Data = [$boolean=T];
    local result: AccessResult = [$success=data];
    local results: vector of AccessResult;
    local i: count = 0;
    while (i < count_results) {
        results[i] = result;
        ++i;
    }
    local utc: Data = [$utc_time="\x00\x00\x00\x02\x01\x02\x03\x80"];
    local binary: Data = [$binary_time="\x00\x00\x03\xe8\x00\x02"];
    results[0] = [$success=utc];
    results[1] = [$success=binary];
    local children: vector of Data;
    local nested: Data = [$array=children];
    local depth: count = 0;
    while (depth < 13) {
        local parent: Data = [$array=vector(nested)];
        nested = parent;
        ++depth;
    }
    results[2] = [$success=nested];
    local body: Read_Response = [
        $variableAccessSpecificatn=[$variableListName=wire],
        $listOfAccessResult=results
    ];
    local choice: ConfirmedServiceResponse = [$read=body];
    local response: Confirmed_ResponsePDU = [$invokeID=id, $confirmedServiceResponse=choice];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response]);
}

event zeek_init() {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    local c: connection = [$id=id, $orig=ep, $resp=ep, $start_time=network_time(),
                           $duration=0sec, $service=set("mms"), $history="", $uid="Climit"];
    read_call(c, 1, 256);
    read_call(c, 2, 257);
}
