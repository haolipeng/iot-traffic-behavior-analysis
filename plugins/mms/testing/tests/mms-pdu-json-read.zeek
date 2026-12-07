# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" "$PACKAGE/var_access.zeek" %INPUT mms::log_pdu=T mms::log_pdu_json=T
# @TEST-EXEC: jq -se 'map(select(.service == "read" and .pdu_type == "confirmed_response")) | length == 1 and .[0].invoke_id == 1 and .[0].result_count == 2 and (.[0].results | map(.success) == [true, true] and map(.data.type) == ["floating-point", "floating-point"] and map(.data.value) == [1234.5, -567.8900146484375])' mms_pdu.log
# @TEST-EXEC: grep -q '^#fields' mms_var_access.log

module mms;

event zeek_init() {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    local c: connection = [$id=id, $orig=ep, $resp=ep, $start_time=network_time(),
                            $duration=0sec, $service=set("mms"), $history="", $uid="C1"];

    local first: AccessResult = [$success=[$floating_point="\x08\x44\x9a\x50\x00"]];
    local second: AccessResult = [$success=[$floating_point="\x08\xc4\x0d\xf8\xf6"]];
    local body: Read_Response = [$listOfAccessResult=vector(first, second)];
    local response: Confirmed_ResponsePDU = [$invokeID=1, $confirmedServiceResponse=[$read=body]];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response]);

    # Send a variable event too so the old TSV stream is exercised in the same run.
    local object: ObjectName = [$vmd_specific="sample"];
    event VariableReadResponse(c, "resp_to_orig", 1, object, first$success, 1);
}
