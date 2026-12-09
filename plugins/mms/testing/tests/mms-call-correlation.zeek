# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/var_access.zeek" "$PACKAGE/error.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=F
# @TEST-EXEC: zeek-cut uid variable invoke_id operation < mms_var_access.log | awk '$4=="read" {print $1,$2,$3}' > matches
# @TEST-EXEC: printf 'C1 forward 7\nC1 reverse 7\nC2 other 7\nC1 reused 7\nC1 after_overlap 9\nC1 completed 10\nC1 first 11\nC1 second 11\nC1 correct_service 14\nC4 real_request 13\n' > expected
# @TEST-EXEC: diff -u expected matches
# @TEST-EXEC: zeek-cut invoke_id operation value < mms_var_access.log | awk -F '\t' '$1==13 && $2=="read" {print $3}' | jq -se 'map(.value) == ["T"]'
# @TEST-EXEC: zeek-cut uid direction invoke_id < mms_error.log > errors
# @TEST-EXEC: printf 'C1\tresp_to_orig\t7\nC1\tresp_to_orig\t9\nC1\tresp_to_orig\t9\nC1\tresp_to_orig\t10\nC1\tresp_to_orig\t10\nC3\tresp_to_orig\t7\n' > expected
# @TEST-EXEC: diff -u expected errors

# @TEST-EXEC: test ! -e mms_pdu.log

# @TEST-EXEC: mkdir generic
# @TEST-EXEC: cd generic && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/var_access.zeek" "$PACKAGE/error.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=T
# @TEST-EXEC: zeek-cut uid variable invoke_id operation < generic/mms_var_access.log | awk '$4=="read" {print $1,$2,$3}' > generic-matches
# @TEST-EXEC: diff -u matches generic-matches
# @TEST-EXEC: zeek-cut invoke_id operation value < generic/mms_var_access.log | awk -F '\t' '$1==13 && $2=="read" {print $3}' | jq -se 'map(.value) == ["T"]'
# @TEST-EXEC: zeek-cut uid direction invoke_id < generic/mms_error.log > generic-errors
# @TEST-EXEC: diff -u errors generic-errors
# @TEST-EXEC: zeek-cut invoke_id parse_status parse_error < generic/mms_error.log | awk '$1==10 {print $2,$3}' > named-log
# @TEST-EXEC: printf 'partial request_response_unmatched\nok none\n' > expected
# @TEST-EXEC: diff -u expected named-log
# @TEST-EXEC: zeek-cut invoke_id parse_status parse_error < mms_error.log | awk '$1==10 {print $2,$3}' > named-log-disabled
# @TEST-EXEC: diff -u named-log named-log-disabled
# @TEST-EXEC: jq -se 'map(select(.pdu_type == "confirmed_error" and .invoke_id == 10) | [.call_status, .request_service]) == [["unmatched",null],["matched","identify"]]' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.pdu_type == "confirmed_error" and .invoke_id == 9) | .call_status) == ["ambiguous","ambiguous","matched"]' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'any(.[]; .uid == "C3" and .pdu_type == "confirmed_error" and .invoke_id == 7 and .call_status == "unmatched")' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'all(.[] | select(.call_status == "unmatched" or .call_status == "ambiguous"); ((has("request_service") or has("request_pdu_seq")) | not))' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 11)) as $calls | ($calls | map(.pdu_type)) == ["confirmed_request","confirmed_response","confirmed_request","confirmed_response"] and $calls[1].request_pdu_seq == $calls[0].pdu_seq and $calls[3].request_pdu_seq == $calls[2].pdu_seq' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 12) | [.pdu_type,.call_status]) == [["confirmed_response","unmatched"]]' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 13)) as $call | ($call | map(.pdu_type)) == ["confirmed_request","confirmed_response"] and $call[1].call_status == "matched" and $call[1].request_pdu_seq == $call[0].pdu_seq' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 14)) as $call | ($call | map([.service,.call_status])) == [["read",null],["write","unmatched"],["read","matched"]] and $call[2].request_pdu_seq == $call[0].pdu_seq' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 15 and .pdu_type == "confirmed_response") | [.service,.call_status]) == [["write","ambiguous"],["write","unmatched"],["read","ambiguous"]]' generic/mms_pdu.log

module mms;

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

function send_request(c: connection, is_orig: bool, id: int, read: Read_Request) {
    local choice: ConfirmedServiceRequest = [$read=read];
    local request: Confirmed_RequestPDU = [$invokeID=id, $confirmedServiceRequest=choice];
    event mms_pdu(c, is_orig, [$confirmed_RequestPDU=request]);
}

function send_error(c: connection, is_orig: bool, id: int) {
    event mms_pdu(c, is_orig, [$confirmed_ErrorPDU=call_error(id)]);
}

function read_result(value: bool): Read_Response {
    local data: Data = [$boolean=value];
    local item: AccessResult = [$success=data];
    return [$listOfAccessResult=vector(item)];
}

function send_read_result(c: connection, id: int) {
    local choice: ConfirmedServiceResponse = [$read=read_result(T)];
    local pdu: Confirmed_ResponsePDU = [$invokeID=id, $confirmedServiceResponse=choice];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=pdu]);
}

function send_write_result(c: connection, id: int) {
    local result: Write_Response = vector();
    local choice: ConfirmedServiceResponse = [$write=result];
    local response: Confirmed_ResponsePDU = [$invokeID=id, $confirmedServiceResponse=choice];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response]);
}

event zeek_init() {
    local c = test_connection("C1");
    local other = test_connection("C2");
    send_request(c, T, 7, read_named("forward"));
    send_request(c, F, 7, read_named("reverse"));
    send_request(other, T, 7, read_named("other"));
    send_error(c, F, 7);
    send_error(c, T, 7);
    send_error(other, F, 7);
    send_error(c, F, 7);
    send_request(c, T, 7, read_named("reused"));
    send_error(c, F, 7);

    send_request(c, T, 9, read_named("a"));
    send_request(c, T, 9, read_named("b"));
    send_error(c, F, 9);
    send_error(c, F, 9);
    send_request(c, T, 9, read_named("after_overlap"));
    send_error(c, F, 9);

    send_request(c, T, 10, read_named("completed"));
    send_read_result(c, 10);
    send_error(c, F, 10);
    local named: ConfirmedServiceRequest = [$identify=T];
    local named_request: Confirmed_RequestPDU = [$invokeID=10, $confirmedServiceRequest=named];
    event mms_pdu(c, T, [$confirmed_RequestPDU=named_request]);
    send_error(c, F, 10);

    # Queue both calls at once to exercise same-ID reuse before projections run.
    send_request(c, T, 11, read_named("first"));
    send_read_result(c, 11);
    send_request(c, T, 11, read_named("second"));
    send_read_result(c, 11);

    event readRequest(c, "orig_to_resp", 12, read_named("direct_request"));
    send_read_result(c, 12);
    send_request(test_connection("C4"), T, 13, read_named("real_request"));

    send_request(c, T, 14, read_named("correct_service"));
    send_write_result(c, 14);
    send_read_result(c, 14);

    # A duplicate Write response does not retire the overlapping Read.
    send_request(c, T, 15, read_named("overlapping_read"));
    local write_payload: Write_Request = [$variableAccessSpecificatn=[$variableListName=[$vmd_specific="list"]],
                                  $listOfData=vector()];
    local write_choice: ConfirmedServiceRequest = [$write=write_payload];
    local write_request: Confirmed_RequestPDU = [$invokeID=15, $confirmedServiceRequest=write_choice];
    event mms_pdu(c, T, [$confirmed_RequestPDU=write_request]);
    send_write_result(c, 15);
    send_write_result(c, 15);
    send_read_result(c, 15);

    closed_connection = c;
    send_request(c, T, 7, read_named("closed"));
    event connection_state_remove(c);
    send_error(test_connection("C3"), F, 7);
}

event readRequest(c: connection, direction: string, invokeID: int, pdu: Read_Request) {
    if (invokeID == 13) {
        # The real request is pending. Deliver the direct response first.
        event readResponse(c, "resp_to_orig", invokeID, read_result(F));
        send_read_result(c, invokeID);
    }
}

event zeek_done() {
    if (closed_connection?$mms_pending_calls)
        Reporter::fatal("pending calls remained after connection removal");
}
