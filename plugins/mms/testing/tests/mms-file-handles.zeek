# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/file_service.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=F 2>zeek.stderr
# @TEST-EXEC: test ! -e mms_pdu.log
# @TEST-EXEC: mkdir generic
# @TEST-EXEC: cd generic && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/file_service.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=T 2>zeek.stderr
# @TEST-EXEC: ! grep -Ei 'expression error|field value missing' zeek.stderr generic/zeek.stderr
# @TEST-EXEC: jq -se 'map(select(.service == "file_open" and .pdu_type == "confirmed_response" and .invoke_id <= 2) | [.direction,.call_status,.request_pdu_seq]) == [["resp_to_orig","matched",1],["orig_to_resp","matched",3]]' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 8 and .pdu_type == "confirmed_response") | [.service,.call_status]) == [["file_close","matched"]]' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id >= 10 and .invoke_id <= 15 and .pdu_type == "confirmed_response") | [.invoke_id,.call_status]) == [[10,"unmatched"],[11,"ambiguous"],[11,"ambiguous"],[13,"unmatched"],[14,"ambiguous"],[14,"ambiguous"]]' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.pdu_type == "confirmed_error") | [.invoke_id,.call_status,.request_service]) == [[16,"matched","file_close"]]' generic/mms_pdu.log
# @TEST-EXEC: zeek-cut uid direction invoke_id operation file_path file_handle result parse_status parse_error success < mms_file_service.log > handles.out
# @TEST-EXEC: zeek-cut uid direction invoke_id operation file_path file_handle result parse_status parse_error success < generic/mms_file_service.log > generic/handles.out
# @TEST-EXEC: diff -u handles.out generic/handles.out
# @TEST-EXEC: btest-diff handles.out

module mms;

global closed_connection: connection;

function test_connection(uid: string): connection {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    return [$id=id, $orig=ep, $resp=ep, $start_time=network_time(), $duration=0sec,
            $service=set("mms"), $history="", $uid=uid];
}

function send_request(c: connection, is_orig: bool, id: int, service: ConfirmedServiceRequest) {
    local request: Confirmed_RequestPDU = [$invokeID=id, $confirmedServiceRequest=service];
    event mms_pdu(c, is_orig, [$confirmed_RequestPDU=request]);
}

function send_response(c: connection, is_orig: bool, id: int, service: ConfirmedServiceResponse) {
    local response: Confirmed_ResponsePDU = [$invokeID=id, $confirmedServiceResponse=service];
    event mms_pdu(c, is_orig, [$confirmed_ResponsePDU=response]);
}

function open_request(path: string): ConfirmedServiceRequest {
    local request: FileOpen_Request = [$fileName=vector(path), $initialPosition=+0];
    return [$fileOpen=request];
}

function open_response(handle: int): ConfirmedServiceResponse {
    local response: FileOpen_Response = [$frsmID=handle, $fileAttributes=[$sizeOfFile=+1024]];
    return [$fileOpen=response];
}

function open_handle(c: connection, is_orig: bool, id: int, handle: int, path: string) {
    send_request(c, is_orig, id, open_request(path));
    send_response(c, !is_orig, id, open_response(handle));
}

event zeek_init() {
    local c = test_connection("Cboth");
    open_handle(c, T, 1, 42, "A.bin");
    open_handle(c, F, 2, 42, "B.bin");
    send_request(c, T, 3, [$fileRead=42]);
    send_request(c, F, 4, [$fileRead=42]);

    # A 关闭同号句柄后，只有 B 的文件仍可关联。
    send_request(c, T, 5, [$fileClose=42]);
    send_response(c, F, 5, [$fileClose=T]);
    send_request(c, F, 6, [$fileRead=42]);
    send_request(c, T, 7, [$fileRead=42]);

    # A 再次关闭时请求与响应能配对，但句柄只在 B 端存在。
    send_request(c, T, 8, [$fileClose=42]);
    send_response(c, F, 8, [$fileClose=T]);
    send_request(c, F, 9, [$fileRead=42]);

    # 孤立和歧义响应既不能替 A 建立映射，也不能释放 B 的映射。
    send_response(c, F, 10, open_response(42));
    send_request(c, T, 11, open_request("first.bin"));
    send_request(c, T, 11, open_request("second.bin"));
    send_response(c, F, 11, open_response(42));
    send_response(c, F, 11, open_response(42));
    send_request(c, T, 12, [$fileRead=42]);
    send_response(c, T, 13, [$fileClose=T]);
    send_request(c, F, 14, [$fileClose=42]);
    send_request(c, F, 14, [$fileClose=42]);
    send_response(c, T, 14, [$fileClose=T]);
    send_response(c, T, 14, [$fileClose=T]);
    send_request(c, F, 15, [$fileRead=42]);

    # B 的关闭失败，A 则可以复用已成功关闭的编号。
    send_request(c, F, 16, [$fileClose=42]);
    local err: Confirmed_ErrorPDU =
        [$invokeID=16, $serviceError=[$errorClass=[$access=ServiceError_object_access_denied]]];
    event mms_pdu(c, T, [$confirmed_ErrorPDU=err]);
    send_request(c, F, 17, [$fileRead=42]);
    open_handle(c, T, 18, 42, "new.bin");

    # 空路径仍然命中。B 关闭 43 不影响任一端的 42。
    open_handle(c, F, 19, 43, "");
    send_request(c, F, 20, [$fileRead=43]);
    send_request(c, F, 21, [$fileClose=43]);
    send_response(c, T, 21, [$fileClose=T]);
    send_request(c, F, 22, [$fileRead=43]);
    send_request(c, T, 23, [$fileRead=42]);
    send_request(c, F, 24, [$fileRead=42]);

    closed_connection = c;
    event connection_state_remove(c);
}

event zeek_done() {
    if (closed_connection?$mms_file_handles)
        Reporter::fatal("file handles remained after connection removal");
}
