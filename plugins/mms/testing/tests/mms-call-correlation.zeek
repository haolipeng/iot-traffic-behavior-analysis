# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/var_access.zeek" "$PACKAGE/error.zeek" %INPUT
# @TEST-EXEC: zeek-cut uid variable invoke_id operation < mms_var_access.log | awk '$4=="read" {print $1,$2,$3}' > matches
# @TEST-EXEC: printf 'C1 forward 7\nC1 reverse 7\nC2 other 7\nC1 reused 7\nC1 after_overlap 9\nC1 completed 10\n' > expected
# @TEST-EXEC: diff -u expected matches
# @TEST-EXEC: zeek-cut uid direction invoke_id < mms_error.log > errors
# @TEST-EXEC: printf 'C1\tresp_to_orig\t7\nC1\tresp_to_orig\t9\nC1\tresp_to_orig\t9\nC1\tresp_to_orig\t10\nC3\tresp_to_orig\t7\n' > expected
# @TEST-EXEC: diff -u expected errors

# @TEST-EXEC: mkdir generic
# @TEST-EXEC: cd generic && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/var_access.zeek" "$PACKAGE/error.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::test_pdu_dispatch=T mms::log_pdu=T
# @TEST-EXEC: zeek-cut uid variable invoke_id operation < generic/mms_var_access.log | awk '$4=="read" {print $1,$2,$3}' > generic-matches
# @TEST-EXEC: diff -u matches generic-matches
# @TEST-EXEC: zeek-cut pdu_type invoke_id call_status request_service < generic/mms_pdu.log | awk '$1=="confirmed_error" && $2==9 {print $3}' > overlap
# @TEST-EXEC: printf 'ambiguous\nambiguous\nmatched\n' > expected
# @TEST-EXEC: diff -u expected overlap
# @TEST-EXEC: zeek-cut pdu_type invoke_id call_status request_service < generic/mms_pdu.log | awk '$1=="confirmed_error" && $2==10 {print $3,$4}' > named-error
# @TEST-EXEC: printf 'unmatched -\nmatched identify\n' > expected
# @TEST-EXEC: diff -u expected named-error
# @TEST-EXEC: zeek-cut invoke_id parse_status parse_error < generic/mms_error.log | awk '$1==10 {print $2,$3}' > named-log
# @TEST-EXEC: printf 'partial request_response_unmatched\nok none\n' > expected
# @TEST-EXEC: diff -u expected named-log
# @TEST-EXEC: mkdir json
# @TEST-EXEC: cd json && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/var_access.zeek" "$PACKAGE/error.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::test_pdu_dispatch=T mms::log_pdu=T mms::log_pdu_json=T
# @TEST-EXEC: jq -se 'map(select(.pdu_type == "confirmed_error" and .invoke_id == 9) | .call_status) == ["ambiguous","ambiguous","matched"]' json/mms_pdu.log
# @TEST-EXEC: jq -se 'any(.[]; .uid == "C3" and .pdu_type == "confirmed_error" and .invoke_id == 7 and .call_status == "unmatched")' json/mms_pdu.log
# @TEST-EXEC: jq -se 'all(.[] | select(.call_status == "unmatched" or .call_status == "ambiguous"); ((has("request_service") or has("request_pdu_seq")) | not))' json/mms_pdu.log

module mms;

export { const test_pdu_dispatch = F &redef; }
global closed_connection: connection;

function test_connection(uid: string): connection {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    return [$id=id, $orig=ep, $resp=ep, $start_time=network_time(), $duration=0sec,
            $service=set("mms"), $history="", $uid=uid];
}

function read_named(name: string): Read_Request {
    local item: ObjectName = [$vmd_specific=name];
    local spec: VariableSpecification = [$name=item];
    local members: vector of record {
        variableSpecification: VariableSpecification;
        alternateAccess: AlternateAccess &optional;
    };
    members[0] = [$variableSpecification=spec];
    return [$specificationWithResult=F, $variableAccessSpecificatn=[$listOfVariable=members]];
}

function call_error(id: int): Confirmed_ErrorPDU {
    return [$invokeID=id, $serviceError=[$errorClass=[$access=ServiceError_object_non_existent]]];
}

function send_request(c: connection, direction: string, id: int, read: Read_Request) {
    if (test_pdu_dispatch) {
        local choice: ConfirmedServiceRequest = [$read=read];
        local request: Confirmed_RequestPDU = [$invokeID=id, $confirmedServiceRequest=choice];
        event mms_pdu(c, direction == "orig_to_resp", [$confirmed_RequestPDU=request]);
    } else
        event readRequest(c, direction, id, read);
}

function send_error(c: connection, direction: string, id: int, error: Confirmed_ErrorPDU) {
    if (test_pdu_dispatch)
        event mms_pdu(c, direction == "orig_to_resp", [$confirmed_ErrorPDU=error]);
    else
        event confirmedErrorPDU_evt(c, direction, id, error);
}

function send_read_result(c: connection, id: int) {
    local data: Data = [$boolean=T];
    local item: AccessResult = [$success=data];
    local response: Read_Response = [$listOfAccessResult=vector(item)];
    if (test_pdu_dispatch) {
        local choice: ConfirmedServiceResponse = [$read=response];
        local pdu: Confirmed_ResponsePDU = [$invokeID=id, $confirmedServiceResponse=choice];
        event mms_pdu(c, F, [$confirmed_ResponsePDU=pdu]);
    } else
        event readResponse(c, "resp_to_orig", id, response);
}

event zeek_init() {
    local c = test_connection("C1");
    local other = test_connection("C2");
    send_request(c, "orig_to_resp", 7, read_named("forward"));
    send_request(c, "resp_to_orig", 7, read_named("reverse"));
    send_request(other, "orig_to_resp", 7, read_named("other"));
    send_error(c, "resp_to_orig", 7, call_error(7));
    send_error(c, "orig_to_resp", 7, call_error(7));
    send_error(other, "resp_to_orig", 7, call_error(7));
    send_error(c, "resp_to_orig", 7, call_error(7));
    send_request(c, "orig_to_resp", 7, read_named("reused"));
    send_error(c, "resp_to_orig", 7, call_error(7));

    send_request(c, "orig_to_resp", 9, read_named("a"));
    send_request(c, "orig_to_resp", 9, read_named("b"));
    send_error(c, "resp_to_orig", 9, call_error(9));
    send_error(c, "resp_to_orig", 9, call_error(9));
    send_request(c, "orig_to_resp", 9, read_named("after_overlap"));
    send_error(c, "resp_to_orig", 9, call_error(9));

    send_request(c, "orig_to_resp", 10, read_named("completed"));
    send_read_result(c, 10);
    send_error(c, "resp_to_orig", 10, call_error(10));
    if (test_pdu_dispatch) {
        local named: ConfirmedServiceRequest = [$identify=T];
        local named_request: Confirmed_RequestPDU = [$invokeID=10, $confirmedServiceRequest=named];
        event mms_pdu(c, T, [$confirmed_RequestPDU=named_request]);
        send_error(c, "resp_to_orig", 10, call_error(10));
    }

    closed_connection = c;
    send_request(c, "orig_to_resp", 7, read_named("closed"));
    event connection_state_remove(c);
    send_error(test_connection("C3"), "resp_to_orig", 7, call_error(7));
}

event zeek_done() {
    if (closed_connection?$mms_pending_calls)
        Reporter::fatal("pending calls remained after connection removal");
}
