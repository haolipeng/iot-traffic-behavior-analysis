# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/file_service.zeek" "$PACKAGE/error.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=F 2>zeek.stderr
# @TEST-EXEC: test ! -e mms_pdu.log
# @TEST-EXEC: mkdir generic
# @TEST-EXEC: cd generic && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/file_service.zeek" "$PACKAGE/error.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=T 2>zeek.stderr
# @TEST-EXEC: mkdir disabled
# @TEST-EXEC: cd disabled && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/file_service.zeek" "$PACKAGE/error.zeek" %INPUT mms::log_file_service=F 2>zeek.stderr
# @TEST-EXEC: test ! -s disabled/mms_file_service.log
# @TEST-EXEC: ! grep -Ei 'expression error|field value missing' zeek.stderr generic/zeek.stderr disabled/zeek.stderr
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 1 and .call_status) | [.call_status,.request_pdu_seq]) == [["unmatched",null],["matched",2],["matched",1],["unmatched",null],["matched",9]]' generic/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 4 and .call_status) | .call_status) == ["ambiguous","ambiguous","ambiguous","matched"]' generic/mms_pdu.log
# @TEST-EXEC: zeek-cut invoke_id error_code diag parse_status < generic/mms_error.log | awk '$1==3 || $1==9' > errors
# @TEST-EXEC: printf '3\tunknown_error\tfile_non_existent\tok\n3\tunknown_error\tfile_non_existent\tok\n9\tunknown_error\tfile_busy\tpartial\n' | diff -u - errors
# @TEST-EXEC: zeek-cut -n pdu_seq < generic/mms_file_service.log | sort > generic/files
# @TEST-EXEC: zeek-cut < mms_file_service.log | sort > files
# @TEST-EXEC: diff -u files generic/files
# @TEST-EXEC: zeek-cut pdu_seq direction invoke_id operation file_path source_file_path destination_file_path result error_code diag parse_status parse_error is_high_risk_operation success < generic/mms_file_service.log | sort -n > results.out
# @TEST-EXEC: btest-diff results.out
# @TEST-EXEC: zeek-cut ts pdu_seq < generic/mms_file_service.log | awk '$1 != 1000 + $2 {print; exit 1}'

module mms;

redef allow_network_time_forward = F;
global closed_connection: connection;

# 每个 PDU 有独立的时间，避免误用排队事件执行时或连接移除时的时间。
event mms_pdu(c: connection, is_orig: bool, pdu: MMSpdu) &priority=10 {
    set_network_time(double_to_time(1001.0 + c$mms_pdu_seq));
}

function send_request(c: connection, is_orig: bool, id: int, service: ConfirmedServiceRequest) {
    local request: Confirmed_RequestPDU = [$invokeID=id, $confirmedServiceRequest=service];
    event mms_pdu(c, is_orig, [$confirmed_RequestPDU=request]);
}

function send_response(c: connection, is_orig: bool, id: int, service: ConfirmedServiceResponse) {
    local response: Confirmed_ResponsePDU = [$invokeID=id, $confirmedServiceResponse=service];
    event mms_pdu(c, is_orig, [$confirmed_ResponsePDU=response]);
}

function send_error(c: connection, is_orig: bool, id: int, error: ServiceError) {
    local err: Confirmed_ErrorPDU = [$invokeID=id, $serviceError=error];
    event mms_pdu(c, is_orig, [$confirmed_ErrorPDU=err]);
}

event zeek_init() {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    local c: connection = [$id=id, $orig=ep, $resp=ep, $start_time=network_time(), $duration=0sec,
                           $service=set("mms"), $history="", $uid="Cfiles"];
    local directory: FileDirectory_Request = [$fileSpecification=vector("cfg", "site"), $continueAfter=vector("old")];
    local listing: FileDirectory_Response = [$listOfDirectoryEntry=vector(), $moreFollows=F];
    local obtain: ObtainFile_Request = [$sourceFile=vector("src", "a"), $destinationFile=vector("dst", "b")];

    # 双向同号、并发、乱序，错误服务和重复响应不消耗请求、不生成操作。
    send_request(c, T, 1, [$fileDirectory=directory]);
    send_request(c, F, 1, [$fileDelete=vector("cfg", "old")]);
    send_request(c, T, 2, [$obtainFile=obtain]);
    send_response(c, F, 1, [$fileDelete=T]);
    send_response(c, T, 1, [$fileDelete=T]);
    send_response(c, F, 2, [$obtainFile=T]);
    send_response(c, F, 1, [$fileDirectory=listing]);
    send_response(c, F, 1, [$fileDirectory=listing]);
    send_request(c, T, 1, [$fileDelete=vector("reused")]);
    send_response(c, F, 1, [$fileDelete=T]);

    # 匹配服务错误，保留原始诊断和通用错误流。
    send_request(c, F, 3, [$obtainFile=obtain]);
    send_error(c, T, 3, [$errorClass=[$_file=file_non_existent]]);
    send_request(c, T, 3, [$fileDirectory=[$continueAfter=vector("last")]]);
    send_error(c, F, 3, [$errorClass=[$_file=file_non_existent]]);
    send_error(c, F, 9, [$errorClass=[$_file=file_busy]]);

    # 同向三次重叠，第三次在已有歧义时进入。计数耗尽后可以再次复用。
    send_request(c, T, 4, [$fileDelete=vector("first")]);
    send_request(c, T, 4, [$fileDirectory=directory]);
    send_request(c, T, 4, [$obtainFile=obtain]);
    send_response(c, F, 4, [$fileDirectory=listing]);
    send_error(c, F, 4, [$errorClass=[$_file=file_busy]]);
    send_response(c, F, 4, [$fileDelete=T]);
    send_request(c, T, 4, [$fileDelete=vector("fresh")]);
    send_response(c, F, 4, [$fileDelete=T]);

    # 无效的布尔确认不能产生成功。缺失响应和未消退的歧义只记一次。
    send_request(c, T, 5, [$fileDelete=vector("false-ack")]);
    send_response(c, F, 5, [$fileDelete=F]);
    send_request(c, F, 6, [$obtainFile=obtain]);
    send_request(c, T, 7, [$fileDirectory=[$continueAfter=vector("page")]]);
    send_request(c, T, 8, [$fileDelete=vector("overlap-1")]);
    send_request(c, T, 8, [$fileDelete=vector("overlap-2")]);

    local codes = vector(ServiceError_errorClass__file_other, filename_ambiguous, file_busy,
                         filename_syntax_error, content_type_invalid, position_invalid, file_acces_denied,
                         duplicate_filename, insufficient_space_in_filestore);
    for (i, code in codes) {
        send_request(c, T, 10, [$fileDelete=vector("denied")]);
        send_error(c, F, 10, [$errorClass=[$_file=code]]);
    }
    send_request(c, T, 11, [$fileDelete=vector("unknown")]);
    send_error(c, F, 11, [$errorClass=[$others=+123]]);
    send_request(c, T, 12, [$obtainFile=obtain]);
    send_error(c, F, 12, [$errorClass=[$application_reference=connection_lost]]);
    send_request(c, T, 13, [$obtainFile=obtain]);
    send_response(c, F, 13, [$obtainFile=F]);
    closed_connection = c;
    event connection_state_remove(c);
}

event zeek_done() {
    if (closed_connection?$mms_pending_calls)
        Reporter::fatal("pending calls remained after connection removal");
}
