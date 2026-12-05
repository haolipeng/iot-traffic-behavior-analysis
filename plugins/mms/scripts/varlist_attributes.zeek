module mms;

@load ./log_builder
@load ./helper

export {
    # 在 Zeek 的 Log::ID 里增加一个 ID，后面 Log::create_stream / Log::write 用其区分日志
    redef enum Log::ID += { LOG_VARLIST_ATTR };

    # GetNamedVariableListAttributes 一次查询一条记录 → mms_varlist_attributes.log
    type VarListAttributes: record {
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
        list:       string   &log &optional;
        attributes: string   &log &optional;
        success:    bool     &log;
        diag:       string   &log &optional;
        pdu_seq: count &log &optional;
        pdu_type: string &log &optional;
        object_name: string &log &optional;
        mms_deletable: bool &log &optional;
        variables: string &log &optional;
        variable_count: count &log &optional;
        variable_list_present: bool &log &optional;
        variable_list_truncated: bool &log &optional;
        variable_list_truncation_reason: string &log &optional;
    };

    # 声明日志 event，供 zeek_init 里 Log::create_stream 的 $ev 绑定（不是 MMS 协议事件）：
    #   log_mms_log_varlist_attributes — 写变量列表属性日志时触发，携带 VarListAttributes 记录
    # 后面 handler 调用 Log::write 后，Zeek 会先触发该 event，再写入 mms_varlist_attributes.log
    global log_mms_log_varlist_attributes: event(rec: VarListAttributes);

    # 变量列表属性日志总开关（设为 F 可关闭本脚本全部写入）
    const log_varlist_attributes: bool = T &redef;
}

const varlist_attribute_member_limit: count = 256;

event zeek_init() &priority=5 {
    local stream: Log::Stream = [$columns=VarListAttributes, $ev=log_mms_log_varlist_attributes,
                                $path="mms_varlist_attributes"];
    if (log_pdu) {
        stream$max_field_string_bytes = 4194304;
        stream$max_total_string_bytes = 6291456;
    }
    Log::create_stream(LOG_VARLIST_ATTR, stream);
    if (!log_pdu) {
        local filter = Log::get_filter(LOG_VARLIST_ATTR, "default");
        filter$exclude = set("pdu_seq", "pdu_type", "object_name", "mms_deletable", "variables",
                             "variable_count", "variable_list_present", "variable_list_truncated",
                             "variable_list_truncation_reason");
        Log::add_filter(LOG_VARLIST_ATTR, filter);
    }
}

function varlist_attribute_name(name: ObjectName): string {
    local fields: record {
        scope: string;
        item: string;
        domain: string &optional;
    };
    if (name?$domain_specific)
        fields = [$scope="domain_specific", $item=name$domain_specific$itemId, $domain=name$domain_specific$domainId];
    else if (name?$vmd_specific)
        fields = [$scope="vmd_specific", $item=name$vmd_specific];
    else if (name?$aa_specific)
        fields = [$scope="aa_specific", $item=name$aa_specific];
    else
        return "";
    return to_json(fields);
}

function varlist_attribute_record(c: connection, direction: string, invoke_id: int,
                                  name: ObjectName, pdu_seq: count, pdu_type: string,
                                  result: MMS_ResultFields): VarListAttributes {
    local fields = mms_log_common_fields(c, direction, invoke_id, result);
    local path = mms_object_path_fields(name)$object_path;
    local rec: VarListAttributes = [
        $ts=fields$ts, $uid=fields$uid, $id=fields$id,
        $src_ip=fields$src_ip, $dst_ip=fields$dst_ip, $src_port=fields$src_port, $dst_port=fields$dst_port,
        $direction=fields$direction, $invoke_id=fields$invoke_id, $operation="get_named_variable_list_attributes",
        $object_path=path, $result=fields$result, $error_code=fields$error_code,
        $parse_status=fields$parse_status, $parse_error=fields$parse_error, $success=fields$success
    ];
    if (path != "<unknown>")
        rec$list = objectName_to_string(name);
    if (fields?$diag)
        rec$diag = fields$diag;
    if (pdu_seq > 0) {
        rec$pdu_seq = pdu_seq;
        rec$pdu_type = pdu_type;
        local object = varlist_attribute_name(name);
        if (object != "")
            rec$object_name = object;
    }
    return rec;
}

function project_varlist_members(rec: VarListAttributes, response: GetNamedVariableListAttributes_Response) {
    local names: vector of string;
    local truncated = F;
    for (i in response$listOfVariable) {
        local spec = response$listOfVariable[i]$variableSpecification;
        if (!spec?$name)
            next;
        local name = varlist_attribute_name(spec$name);
        if (name == "")
            next;
        if (|names| == varlist_attribute_member_limit) {
            truncated = T;
            break;
        }
        names[|names|] = name;
    }
    rec$mms_deletable = response$mmsDeletable;
    rec$variables = "[" + join_string_vec(names, ",") + "]";
    rec$variable_count = |names|;
    rec$variable_list_present = T;
    rec$variable_list_truncated = truncated;
    if (truncated)
        rec$variable_list_truncation_reason = "variable_limit";
}

event getNamedVariableListAttributesRequest(c: connection, direction: string, invokeID: int,
                                           request: GetNamedVariableListAttributes_Request, pdu_seq: count) {
    if (log_varlist_attributes && log_pdu && pdu_seq > 0)
        Log::write(LOG_VARLIST_ATTR, varlist_attribute_record(c, direction, invokeID, request, pdu_seq,
                                                     "confirmed_request", mms_result_fields("not_applicable")));
}

event NamedVariableListAttributes(c: connection, direction: string, invokeID: int,
                                  request: GetNamedVariableListAttributes_Request,
                                  response: GetNamedVariableListAttributes_Response, pdu_seq: count) {
    if (!log_varlist_attributes)
        return;

    local rec = varlist_attribute_record(c, direction, invokeID, request, pdu_seq,
                                        "confirmed_response", mms_result_fields());
    local names: vector of string;
    for (i in response$listOfVariable) {
        local spec = response$listOfVariable[i]$variableSpecification;
        names[i] = to_json(spec?$name ? objectName_to_string(spec$name) : "<unknown>");
    }
    rec$attributes = "[" + join_string_vec(names, ",") + "]";
    if (log_pdu && pdu_seq > 0)
        project_varlist_members(rec, response);
    Log::write(LOG_VARLIST_ATTR, rec);
}

event pdu_decoded(c: connection, direction: string, pdu_seq: count, ts: time, metadata: ServiceMetadata) {
    local missing_list = metadata?$varlist_deletable_without_members;
    if (!log_varlist_attributes || (!missing_list && (!metadata?$varlist_response || metadata$call_status == "matched")))
        return;

    local object: ObjectName;
    if (metadata?$varlist_request)
        object = metadata$varlist_request;
    local result = missing_list ?
                   mms_result_fields("success", "none", "listOfVariable missing", "partial", "mms_parse_error") :
                   mms_result_fields();
    local rec = varlist_attribute_record(c, direction, metadata$invoke_id, object, pdu_seq,
                                        "confirmed_response", result);
    if (missing_list) {
        rec$mms_deletable = metadata$varlist_deletable_without_members;
        rec$variable_list_present = F;
        rec$variable_list_truncated = F;
    }
    else
        project_varlist_members(rec, metadata$varlist_response);
    Log::write(LOG_VARLIST_ATTR, rec);
}

event NamedVariableListAttributesError(c: connection, direction: string, invokeID: int,
                                       request: GetNamedVariableListAttributes_Request,
                                       response: Confirmed_ErrorPDU, pdu_seq: count) {
    if (!log_varlist_attributes)
        return;

    local diag = errorClass_to_string(response$serviceError);
    local result = mms_result_fields("failure", mms_service_error_code(diag), diag);
    Log::write(LOG_VARLIST_ATTR, varlist_attribute_record(c, direction, invokeID, request, pdu_seq,
                                                         "confirmed_error", result));
}
