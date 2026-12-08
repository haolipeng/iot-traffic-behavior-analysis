module mms;

@load ./log_builder
@load ./helper

export {
    # 在 Zeek 的 Log::ID 里增加一个 ID，后面 Log::create_stream / Log::write 用其区分日志
    redef enum Log::ID += { LOG_VAA };

    # GetVariableAccessAttributes 一次查询一条记录 → mms_var_attributes.log
    type VAA: record {
        ts:         time     &log;
        uid:        string   &log;
        id:         conn_id  &log;
        src_ip:     addr     &log;
        dst_ip:     addr     &log;
        src_port:   port     &log;
        dst_port:   port     &log;
        direction:  string   &log;
        invoke_id:  int      &log;
        operation:  string   &log;
        object_path: string  &log;
        result:     string   &log;
        error_code: string   &log;
        parse_status: string &log;
        parse_error: string  &log;
        variable:   string   &log;
        attributes: string   &log &optional;
        success:    bool     &log;
        diag:       string   &log &optional;
        pdu_seq: count &log &optional;
        pdu_type: string &log &optional;
        object_scope: string &log &optional;
        object_domain: string &log &optional;
        object_item: string &log &optional;
        mms_deletable: bool &log &optional;
        type_description: string &log &optional;
        type_description_tree: string &log &optional;
        type_parse_error: string &log &optional;
        source_type_limit: string &log &optional;
        address: string &log &optional;
    };

    # 声明日志 event，供 zeek_init 里 Log::create_stream 的 $ev 绑定（不是 MMS 协议事件）：
    #   log_mms_var_attributes — 写变量属性日志时触发，携带 VAA 记录
    # 后面 handler 调用 Log::write 后，Zeek 会先触发该 event，再写入 mms_var_attributes.log
    global log_mms_var_attributes: event(rec: VAA);

    # 变量属性日志总开关（设为 F 可关闭本脚本全部写入）
    const log_var_attributes: bool = T &redef;
}

event zeek_init() &priority=5 {
    local stream: Log::Stream = [$columns=VAA, $ev=log_mms_var_attributes, $path="mms_var_attributes"];
    if (log_pdu) {
        stream$max_field_string_bytes = 4194304;
        stream$max_total_string_bytes = 6291456;
    }
    Log::create_stream(LOG_VAA, stream);
    if (!log_pdu) {
        local filter = Log::get_filter(LOG_VAA, "default");
        filter$exclude = set("pdu_seq", "pdu_type", "object_scope", "object_domain", "object_item",
                             "mms_deletable", "type_description", "type_description_tree",
                             "type_parse_error", "source_type_limit", "address");
        Log::add_filter(LOG_VAA, filter);
    }
}

function var_attributes_record(c: connection, direction: string, invoke_id: int,
                               request: GetVariableAccessAttributes_Request, pdu_seq: count,
                               pdu_type: string, result: MMS_ResultFields): VAA {
    local fields = mms_log_common_fields(c, direction, invoke_id, result);
    local rec: VAA = [
        $ts=fields$ts, $uid=fields$uid, $id=fields$id,
        $src_ip=fields$src_ip, $dst_ip=fields$dst_ip, $src_port=fields$src_port, $dst_port=fields$dst_port,
        $direction=fields$direction, $invoke_id=fields$invoke_id, $operation="get_variable_access_attributes",
        $object_path="<unknown>", $result=fields$result, $error_code=fields$error_code,
        $parse_status=fields$parse_status, $parse_error=fields$parse_error,
        $variable="<unknown>", $success=fields$success
    ];
    if (fields?$diag)
        rec$diag = fields$diag;
    if (request?$name) {
        local name = request$name;
        rec$object_path = mms_object_path_fields(name)$object_path;
        rec$variable = objectName_to_string(name);
        if (name?$domain_specific) {
            rec$object_scope = "domain_specific";
            rec$object_domain = name$domain_specific$domainId;
            rec$object_item = name$domain_specific$itemId;
        }
        else if (name?$vmd_specific) {
            rec$object_scope = "vmd_specific";
            rec$object_item = name$vmd_specific;
        }
        else if (name?$aa_specific) {
            rec$object_scope = "aa_specific";
            rec$object_item = name$aa_specific;
        }
    }
    if (pdu_seq > 0) {
        rec$pdu_seq = pdu_seq;
        rec$pdu_type = pdu_type;
    }
    return rec;
}

event getVariableAccessAttributesRequest(c: connection, direction: string, invokeID: int,
                                        request: GetVariableAccessAttributes_Request, pdu_seq: count) {
    if (log_var_attributes && log_pdu && pdu_seq > 0)
        Log::write(LOG_VAA, var_attributes_record(c, direction, invokeID, request, pdu_seq,
                                                 "confirmed_request", mms_result_fields("not_applicable")));
}

event VariableAccessAttributes(c: connection, direction: string, invokeID: int,
                               request: GetVariableAccessAttributes_Request,
                               response: GetVariableAccessAttributes_Response, pdu_seq: count) {
    if (!log_var_attributes || response$has_pdu_projection)
        return;

    local rec = var_attributes_record(c, direction, invokeID, request, pdu_seq,
                                      "confirmed_response", mms_result_fields());
    rec$attributes = typeSpecification_to_string(response$typeSpecification, rec$variable);
    Log::write(LOG_VAA, rec);
}

event pdu_decoded(c: connection, direction: string, pdu_seq: count, ts: time, metadata: ServiceMetadata) {
    if (!log_var_attributes || !metadata?$var_attributes_response ||
        (!log_pdu && !metadata?$var_attributes_request))
        return;

    local request: GetVariableAccessAttributes_Request;
    if (metadata?$var_attributes_request)
        request = metadata$var_attributes_request;
    local projection = metadata$var_attributes_response;
    local result = projection?$type_parse_error ?
                   mms_result_fields("success", "none", "", "partial", "mms_parse_error") : mms_result_fields();
    local rec = var_attributes_record(c, direction, metadata$invoke_id, request, pdu_seq,
                                      "confirmed_response", result);
    rec$mms_deletable = projection$mms_deletable;
    if (projection?$address)
        rec$address = to_json(variable_address_for_log(projection$address));
    if (projection?$type_description) {
        rec$type_description = projection$type_description;
        rec$type_description_tree = to_json(projection$type_description_tree);
    }
    if (projection?$type_parse_error)
        rec$type_parse_error = projection$type_parse_error;
    if (projection?$source_type_limit)
        rec$source_type_limit = projection$source_type_limit;
    if (projection?$type_description && metadata?$var_attributes_request) {
        if (metadata?$var_attributes_decoded)
            rec$attributes = typeSpecification_to_string(metadata$var_attributes_decoded$typeSpecification, rec$variable);
        else if (rec?$type_description_tree)
            rec$attributes = rec$type_description_tree;
    }
    Log::write(LOG_VAA, rec);
}

event VariableAccessAttributesError(c: connection, direction: string, invokeID: int,
                                    request: GetVariableAccessAttributes_Request,
                                    response: Confirmed_ErrorPDU, pdu_seq: count) {
    if (!log_var_attributes)
        return;

    local diag = errorClass_to_string(response$serviceError);
    local result = mms_result_fields("failure", mms_service_error_code(diag), diag);
    Log::write(LOG_VAA, var_attributes_record(c, direction, invokeID, request, pdu_seq,
                                             "confirmed_error", result));
}
