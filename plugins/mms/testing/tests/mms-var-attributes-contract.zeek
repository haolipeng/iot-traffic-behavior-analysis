# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/var_attributes.zeek" %INPUT
# @TEST-EXEC: check-mms-log-contract fields mms_var_attributes.log ts uid id.orig_h id.orig_p id.resp_h id.resp_p src_ip dst_ip src_port dst_port direction invoke_id operation object_path result error_code diag parse_status parse_error variable attributes success
# @TEST-EXEC: check-mms-log-contract enum mms_var_attributes.log result success failure unknown not_applicable
# @TEST-EXEC: check-mms-log-contract enum mms_var_attributes.log parse_status ok partial failed not_applicable
# @TEST-EXEC: check-mms-log-contract enum mms_var_attributes.log direction orig_to_resp resp_to_orig unknown not_applicable
# @TEST-EXEC: zeek-cut src_ip dst_ip src_port dst_port direction invoke_id operation object_path result error_code diag parse_status parse_error variable attributes success < mms_var_attributes.log > var-attributes.out
# @TEST-EXEC: btest-diff var-attributes.out
# @TEST-EXEC: mkdir projection
# @TEST-EXEC: cd projection && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/var_attributes.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=T
# @TEST-EXEC: zeek-cut invoke_id pdu_type object_path < projection/mms_var_attributes.log | awk '$1==801 && $2=="confirmed_response"' > responses.out
# @TEST-EXEC: printf '801\tconfirmed_response\tdomain:LD0/LLN0$Mod$stVal\n' | diff -u - responses.out
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 801)) as $call | ($call | length) == 2 and $call[1].call_status == "matched" and $call[1].request_pdu_seq == $call[0].pdu_seq and $call[1].type_description == "boolean"' projection/mms_pdu.log

# 验证 GetVariableAccessAttributes 日志统一字段契约。
module mms;

function test_connection(): connection {
    local id: conn_id = [
        $orig_h=192.168.1.10,
        $orig_p=12000/tcp,
        $resp_h=192.168.1.20,
        $resp_p=102/tcp
    ];

    local ep: endpoint = [
        $size=0,
        $state=0,
        $flow_label=0
    ];

    return [
        $id=id,
        $orig=ep,
        $resp=ep,
        $start_time=network_time(),
        $duration=0sec,
        $service=set("mms"),
        $history="",
        $uid="Cvarattr"
    ];
}

event zeek_init() {
    local c = test_connection();
    local success_name: ObjectName = [$domain_specific=[$domainId="LD0", $itemId="LLN0$Mod$stVal"]];
    local error_name: ObjectName = [$vmd_specific="GlobalVar"];

    local success_request: GetVariableAccessAttributes_Request = [
        $name=success_name
    ];
    local success_response: GetVariableAccessAttributes_Response = [
        $mmsDeletable=F,
        $typeSpecification=[$boolean=T]
    ];

    local request_801_service: ConfirmedServiceRequest = [$getVariableAccessAttributes=success_request];
    local request_801: Confirmed_RequestPDU =
        [$invokeID=801, $confirmedServiceRequest=request_801_service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request_801]);
    local response_801_service: ConfirmedServiceResponse = [$getVariableAccessAttributes=success_response];
    local response_801: Confirmed_ResponsePDU =
        [$invokeID=801, $confirmedServiceResponse=response_801_service];
    # Both the decoded response and its projection are available.
    local type_tree: VariableTypeDescription = [$kind="boolean"];
    local projection: VariableAttributesProjection =
        [$mms_deletable=F, $type_description="boolean", $type_description_tree=type_tree];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response_801, $var_attributes_response=projection]);

    local error_request: GetVariableAccessAttributes_Request = [
        $name=error_name
    ];
    local error_response: Confirmed_ErrorPDU = [
        $invokeID=802,
        $serviceError=[$errorClass=[$definition=ServiceError_object_undefined]]
    ];

    local request_802_service: ConfirmedServiceRequest = [$getVariableAccessAttributes=error_request];
    local request_802: Confirmed_RequestPDU =
        [$invokeID=802, $confirmedServiceRequest=request_802_service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request_802]);
    event mms_pdu(c, F, [$confirmed_ErrorPDU=error_response]);
}
