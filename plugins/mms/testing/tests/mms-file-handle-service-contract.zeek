# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/file_service.zeek" %INPUT
# @TEST-EXEC: check-mms-log-contract fields mms_file_service.log ts uid id.orig_h id.orig_p id.resp_h id.resp_p src_ip dst_ip src_port dst_port direction invoke_id operation file_path file_handle result error_code diag parse_status parse_error is_high_risk_operation success
# @TEST-EXEC: check-mms-log-contract enum mms_file_service.log result success failure unknown not_applicable
# @TEST-EXEC: check-mms-log-contract enum mms_file_service.log parse_status ok partial failed not_applicable
# @TEST-EXEC: check-mms-log-contract enum mms_file_service.log direction orig_to_resp resp_to_orig unknown not_applicable
# @TEST-EXEC: zeek-cut direction invoke_id operation file_path file_handle result error_code parse_status parse_error success < mms_file_service.log > file-handle.out
# @TEST-EXEC: btest-diff file-handle.out

# 验证 FileRead/FileClose 通过 FileOpen 建立的句柄回填文件路径，并在 FileClose 成功后释放句柄。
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
        $uid="Cfilehandle"
    ];
}

event zeek_init() {
    local c = test_connection();
    local open_request: FileOpen_Request = [
        $fileName=vector("cfg", "settings.bin"),
        $initialPosition=+0
    ];
    local open_response: FileOpen_Response = [
        $frsmID=42,
        $fileAttributes=[$sizeOfFile=+1024]
    ];

    local request_2001_service: ConfirmedServiceRequest = [$fileOpen=open_request];
    local request_2001: Confirmed_RequestPDU =
        [$invokeID=2001, $confirmedServiceRequest=request_2001_service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request_2001]);
    local response_2001_service: ConfirmedServiceResponse = [$fileOpen=open_response];
    local response_2001: Confirmed_ResponsePDU =
        [$invokeID=2001, $confirmedServiceResponse=response_2001_service];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response_2001]);

    local request_2002_service: ConfirmedServiceRequest = [$fileRead=42];
    local request_2002: Confirmed_RequestPDU =
        [$invokeID=2002, $confirmedServiceRequest=request_2002_service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request_2002]);

    local request_2003_service: ConfirmedServiceRequest = [$fileClose=42];
    local request_2003: Confirmed_RequestPDU =
        [$invokeID=2003, $confirmedServiceRequest=request_2003_service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request_2003]);
    local response_2003_service: ConfirmedServiceResponse = [$fileClose=T];
    local response_2003: Confirmed_ResponsePDU =
        [$invokeID=2003, $confirmedServiceResponse=response_2003_service];
    event mms_pdu(c, F, [$confirmed_ResponsePDU=response_2003]);

    local request_2004_service: ConfirmedServiceRequest = [$fileRead=42];
    local request_2004: Confirmed_RequestPDU =
        [$invokeID=2004, $confirmedServiceRequest=request_2004_service];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request_2004]);
}
