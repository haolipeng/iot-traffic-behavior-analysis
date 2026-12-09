# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/file_service.zeek" %INPUT
# @TEST-EXEC: check-mms-log-contract fields mms_file_service.log ts uid id.orig_h id.orig_p id.resp_h id.resp_p src_ip dst_ip src_port dst_port direction invoke_id operation file_path file_handle result error_code diag parse_status parse_error is_high_risk_operation success
# @TEST-EXEC: check-mms-log-contract enum mms_file_service.log result success failure unknown not_applicable
# @TEST-EXEC: check-mms-log-contract enum mms_file_service.log parse_status ok partial failed not_applicable
# @TEST-EXEC: check-mms-log-contract enum mms_file_service.log direction orig_to_resp resp_to_orig unknown not_applicable
# @TEST-EXEC: zeek-cut uid direction invoke_id operation file_path file_handle result error_code parse_status parse_error success < mms_file_service.log > file-handle.out
# @TEST-EXEC: btest-diff file-handle.out

# 验证句柄在连接间隔离，并在关闭后复用时采用新路径。
module mms;

function test_connection(uid: string, origin_port: port): connection {
    local id: conn_id = [
        $orig_h=192.168.1.10,
        $orig_p=origin_port,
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
        $uid=uid
    ];
}

function open_handle(c: connection, invoke_id: int, path: FileName) {
    local open_request: FileOpen_Request = [$fileName=path, $initialPosition=+0];
    local open_response: FileOpen_Response = [
        $frsmID=42,
        $fileAttributes=[$sizeOfFile=+1024]
    ];

    local request_service: ConfirmedServiceRequest = [$fileOpen=open_request];
    local response_service: ConfirmedServiceResponse = [$fileOpen=open_response];
    local request: Confirmed_RequestPDU =
        [$invokeID=invoke_id, $confirmedServiceRequest=request_service];
    local response: Confirmed_ResponsePDU =
        [$invokeID=invoke_id, $confirmedServiceResponse=response_service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request]);
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response]);
}

function read_handle(c: connection, invoke_id: int) {
    local service: ConfirmedServiceRequest = [$fileRead=42];
    local request: Confirmed_RequestPDU =
        [$invokeID=invoke_id, $confirmedServiceRequest=service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request]);
}

event zeek_init() {
    local first = test_connection("Cfilehandle", 12000/tcp);
    local second = test_connection("Cotherhandle", 12001/tcp);

    open_handle(first, 2001, vector("cfg", "settings.bin"));
    read_handle(second, 2101);
    open_handle(second, 2102, vector("other", "settings.bin"));
    read_handle(first, 2002);
    read_handle(second, 2103);

    local close_request_service: ConfirmedServiceRequest = [$fileClose=42];
    local close_response_service: ConfirmedServiceResponse = [$fileClose=T];
    local close_request: Confirmed_RequestPDU =
        [$invokeID=2003, $confirmedServiceRequest=close_request_service];
    local close_response: Confirmed_ResponsePDU =
        [$invokeID=2003, $confirmedServiceResponse=close_response_service];
    event mms_pdu(first, T, [$confirmed_RequestPDU=close_request]);
    event mms_pdu(first, F, [$confirmed_ResponsePDU=close_response]);
    read_handle(first, 2004);
    read_handle(second, 2104);

    open_handle(first, 2005, vector("cfg", "reopened.bin"));
    read_handle(first, 2006);
    read_handle(second, 2105);
}
