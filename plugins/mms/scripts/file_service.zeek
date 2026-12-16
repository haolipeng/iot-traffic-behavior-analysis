module mms;

@load ./log_builder
@load ./helper
@load ./file_handles

export {
    # File service operations share one log stream: mms_file_service.log.
    redef enum Log::ID += { LOG_FILE_SERVICE };

    type FileService: record {
        ts:        time     &log;
        uid:       string   &log;
        id:        conn_id  &log;
        src_ip:    addr     &log;
        dst_ip:    addr     &log;
        src_port:  port     &log;
        dst_port:  port     &log;
        direction: string   &log;
        invoke_id: int      &log;
        operation: string   &log;
        file_path: string   &log;
        source_file_path: string &log &optional;
        destination_file_path: string &log &optional;
        file_handle: int    &log &optional;
        result:    string   &log;
        error_code: string  &log;
        diag:      string   &log &optional;
        parse_status: string &log;
        parse_error: string &log;
        is_high_risk_operation: bool &log;
        success:   bool     &log;
        pdu_seq: count &log &optional;
    };

    global log_mms_file_service: event(rec: FileService);

    const log_file_service: bool = T &redef;
}

function fileName_to_string(name: FileName): string {
    local path = "";

    for(i in name) {
        if(|path| > 0)
            path += "/";

        path += name[i];
    }

    return path;
}

function write_file_service(
    c: connection,
    direction: string,
    invokeID: int,
    operation: string,
    file_handle: int,
    file_path: string,
    result_fields: MMS_ResultFields,
    pdu_seq: count,
    ts: time &default=network_time(),
    source_path: string &default="",
    destination_path: string &default=""
) {
    local common_fields = mms_log_common_fields(c, direction, invokeID, result_fields);
    local rec: FileService = [
        $ts=ts,
        $uid=common_fields$uid,
        $id=common_fields$id,
        $src_ip=common_fields$src_ip,
        $dst_ip=common_fields$dst_ip,
        $src_port=common_fields$src_port,
        $dst_port=common_fields$dst_port,
        $direction=common_fields$direction,
        $invoke_id=common_fields$invoke_id,
        $operation=operation,
        $file_path=file_path,
        $result=common_fields$result,
        $error_code=common_fields$error_code,
        $parse_status=common_fields$parse_status,
        $parse_error=common_fields$parse_error,
        $is_high_risk_operation=mms_is_high_risk_operation(operation),
        $success=common_fields$success
    ];

    if (operation == "obtain_file") {
        rec$source_file_path = source_path;
        rec$destination_file_path = destination_path;
    }

    if(common_fields?$diag)
        rec$diag = common_fields$diag;

    if(file_handle >= 0)
        rec$file_handle = file_handle;

    if (pdu_seq > 0)
        rec$pdu_seq = pdu_seq;

    Log::write(LOG_FILE_SERVICE, rec);
}

function visible_request_result(): MMS_ResultFields {
    return mms_result_fields(
        "unknown",
        "none",
        "",
        "partial",
        "request_response_unmatched"
    );
}

function file_handle_result(matched: bool): MMS_ResultFields {
    if (matched)
        return mms_result_fields();

    return mms_result_fields("success", "none", "", "partial", "file_handle_unmatched");
}

function directory_request_path(pdu: FileDirectory_Request): string {
    if(pdu?$fileSpecification)
        return fileName_to_string(pdu$fileSpecification);

    if(pdu?$continueAfter)
        return fileName_to_string(pdu$continueAfter);

    return "";
}

# 保留解码器的原始枚举名作为 diag。文件错误码只在文件业务流中规范化。
const file_error_codes: table[string] of string = {
    ["ServiceError_errorClass__file_other"] = "file_other",
    ["filename_ambiguous"] = "filename_ambiguous",
    ["file_busy"] = "file_busy",
    ["filename_syntax_error"] = "filename_syntax_error",
    ["content_type_invalid"] = "content_type_invalid",
    ["position_invalid"] = "position_invalid",
    ["file_acces_denied"] = "file_access_denied",
    ["file_non_existent"] = "file_non_existent",
    ["duplicate_filename"] = "duplicate_filename",
    ["insufficient_space_in_filestore"] = "insufficient_space_in_filestore"
} &default="unknown_error";

function file_error_result(error: ServiceError): MMS_ResultFields {
    local diag = errorClass_to_string(error);
    local code = error$errorClass?$_file ? file_error_codes[diag] : mms_service_error_code(diag);
    return mms_result_fields("failure", code, diag);
}

function log_file_request(c: connection, direction: string, invokeID: int,
                          choice: ConfirmedServiceRequest, pdu_seq: count, ts: time,
                          result: MMS_ResultFields) {
    if (choice?$fileDirectory)
        write_file_service(c, direction, invokeID, "file_directory", -1,
                           directory_request_path(choice$fileDirectory), result, pdu_seq, ts);
    else if (choice?$fileDelete)
        write_file_service(c, direction, invokeID, "file_delete", -1,
                           fileName_to_string(choice$fileDelete), result, pdu_seq, ts);
    else if (choice?$obtainFile) {
        local src = fileName_to_string(choice$obtainFile$sourceFile);
        local dst = fileName_to_string(choice$obtainFile$destinationFile);
        write_file_service(c, direction, invokeID, "obtain_file", -1, src + " -> " + dst,
                           result, pdu_seq, ts, src, dst);
    }
}

event unresolved_file_request(c: connection, direction: string, invokeID: int,
                              choice: ConfirmedServiceRequest, pdu_seq: count, ts: time) {
    if (log_file_service)
        log_file_request(c, direction, invokeID, choice, pdu_seq, ts, visible_request_result());
}

event zeek_init() &priority=5
{
    mms_create_detail_stream(mms::LOG_FILE_SERVICE,
        [$columns = FileService,
        $ev = log_mms_file_service,
        $path="mms_file_service"]);
}

function log_file_open(c: connection, direction: string, invokeID: int,
                       request: FileOpen_Request, response: FileOpen_Response, pdu_seq: count) {
    local file_path = fileName_to_string(request$fileName);
    local file_handle = response$frsmID;
    register_file_handle(c, file_request_direction(direction), file_handle, file_path);

    write_file_service(c, direction, invokeID, "file_open", file_handle, file_path, mms_result_fields(), pdu_seq);
}

function log_file_read(c: connection, direction: string, invokeID: int, file_handle: int, pdu_seq: count) {
    local handle = lookup_file_handle(c, direction, file_handle);
    write_file_service(c, direction, invokeID, "file_read", file_handle, handle$path,
                       file_handle_result(handle$matched), pdu_seq);
}

function log_file_close(c: connection, direction: string, invokeID: int, file_handle: int, pdu_seq: count) {
    local requester = file_request_direction(direction);
    local handle = lookup_file_handle(c, requester, file_handle);
    write_file_service(c, direction, invokeID, "file_close", file_handle, handle$path,
                       file_handle_result(handle$matched), pdu_seq);

    if (handle$matched)
        release_file_handle(c, requester, file_handle);
}

# Process all handle operations in the same PDU order.
event project_confirmed_pdu(c: connection, direction: string, pdu: MMSpdu, pdu_seq: count,
                            metadata: ServiceMetadata, choice: ConfirmedServiceRequest) {
    if (!log_file_service)
        return;

    if (metadata$service == "file_read" && pdu?$confirmed_RequestPDU)
        log_file_read(c, direction, metadata$invoke_id, pdu$confirmed_RequestPDU$confirmedServiceRequest$fileRead, pdu_seq);
    else if (metadata$call_status == "matched" && needs_file_result(choice)) {
        if (pdu?$confirmed_ErrorPDU) {
            log_file_request(c, direction, metadata$invoke_id, choice, pdu_seq, metadata$pdu_ts,
                             file_error_result(pdu$confirmed_ErrorPDU$serviceError));
            return;
        }

        local ack = pdu$confirmed_ResponsePDU$confirmedServiceResponse;
        if ((choice?$fileDirectory && ack?$fileDirectory) ||
            (choice?$fileDelete && ack?$fileDelete && ack$fileDelete) ||
            (choice?$obtainFile && ack?$obtainFile && ack$obtainFile))
            log_file_request(c, direction, metadata$invoke_id, choice, pdu_seq, metadata$pdu_ts,
                             mms_result_fields());
        else
            # 无效确认不能判定成功，仍按原请求记录。
            log_file_request(c, file_request_direction(direction), metadata$invoke_id, choice,
                             metadata$request_pdu_seq, metadata$request_ts, visible_request_result());
    }
    else if (pdu?$confirmed_ResponsePDU && metadata$call_status == "matched") {
        local response = pdu$confirmed_ResponsePDU$confirmedServiceResponse;
        if (response?$fileOpen && choice?$fileOpen)
            log_file_open(c, direction, metadata$invoke_id, choice$fileOpen, response$fileOpen, pdu_seq);
        else if (response?$fileClose && response$fileClose && choice?$fileClose)
            log_file_close(c, direction, metadata$invoke_id, choice$fileClose, pdu_seq);
    }
}

# 完整 PDU 分发的公开事件已有连接内序号，结果交由配对层投影。
# 单独注入的请求没有配对上下文，仍在事件到达时记录。
function standalone_file_request(c: connection, pdu_seq: count): bool {
    return log_file_service && (pdu_seq == 0 || pdu_seq > c$mms_pdu_seq);
}

event fileDeleteRequest(c: connection, direction: string, invokeID: int, pdu: FileDelete_Request, pdu_seq: count) {
    if (standalone_file_request(c, pdu_seq))
        log_file_request(c, direction, invokeID, [$fileDelete=pdu], pdu_seq, network_time(), visible_request_result());
}

event fileDirectoryRequest(c: connection, direction: string, invokeID: int, pdu: FileDirectory_Request, pdu_seq: count) {
    if (standalone_file_request(c, pdu_seq))
        log_file_request(c, direction, invokeID, [$fileDirectory=pdu], pdu_seq, network_time(), visible_request_result());
}

event obtainFileRequest(c: connection, direction: string, invokeID: int, pdu: ObtainFile_Request, pdu_seq: count) {
    if (standalone_file_request(c, pdu_seq))
        log_file_request(c, direction, invokeID, [$obtainFile=pdu], pdu_seq, network_time(), visible_request_result());
}
