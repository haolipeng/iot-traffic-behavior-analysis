@load ./write_projection
@load ./pdu_json

module mms;

export {
    redef enum Log::ID += { LOG_PDU };

    ## Opt in to the new per-PDU format while service projections are ported.
    const log_pdu_json = F &redef;

    type PDURecord: record {
        ts:        time    &log;
        uid:       string  &log;
        id:        conn_id &log;
        pdu_seq:   count   &log;
        direction: string  &log;
        pdu_type:  string  &log;
        service:   string  &log &optional;
        invoke_id: int     &log &optional;
        call_status:     string &log &optional;
        request_service: string &log &optional;
        request_pdu_seq: count  &log &optional;
        result_count:    count  &log &optional;
        result_statuses: vector of string &log &optional;
        truncated:       bool   &log &optional;
        original_count:  count  &log &optional;
        truncation_reason: string &log &optional;
        write_items: string &log &optional;
        write_results: string &log &optional;
        write_variable_list: string &log &optional;
        write_item_count_mismatch: bool &log &optional;
        name_list_request: string &log &optional;
        name_list_response: string &log &optional;
        domain_name: string &optional;
        domain_capabilities: vector of string &optional;
        domain_sharable: bool &optional;
        domain_data_length: count &optional;
        domain_more_follows: bool &optional;
        variables: vector of EveObjectName &optional;
        results: vector of EveAccessResult &optional;
    };

    global log_mms_pdu: event(rec: PDURecord);
}

const name_list_object_classes: vector of string = vector(
    "named_variable", "scattered_access", "named_variable_list", "named_type",
    "semaphore", "event_condition", "event_action", "event_enrollment",
    "journal", "domain", "program_invocation", "operator_station"
);

function project_name_list_request(request: GetNameList_Request): string {
    local fields: record {
        object_class: string &optional;
        object_scope: string &optional;
        domain: string &optional;
        continue_after: string &optional;
    };
    if (request$extendedObjectClass?$objectClass) {
        local id = enum_to_int(request$extendedObjectClass$objectClass);
        fields$object_class = id >= 0 && id < |name_list_object_classes| ?
                              name_list_object_classes[id] : "unknown";
    }
    if (request$objectScope?$domainSpecific) {
        fields$object_scope = "domain_specific";
        fields$domain = request$objectScope$domainSpecific;
    }
    else if (request$objectScope?$vmdSpecific)
        fields$object_scope = "vmd_specific";
    else if (request$objectScope?$aaSpecific)
        fields$object_scope = "aa_specific";
    if (request?$continueAfter)
        fields$continue_after = request$continueAfter;
    return to_json(fields);
}

global pdu_json_file: file;

event zeek_init() &priority=5 {
    if (log_pdu && log_pdu_json) {
        pdu_json_file = open_for_append("mms_pdu.log");
        enable_raw_output(pdu_json_file);
    }
    else if (log_pdu)
        Log::create_stream(LOG_PDU, [$columns=PDURecord, $ev=log_mms_pdu, $path="mms_pdu",
                                     $max_field_string_bytes=4194304, $max_total_string_bytes=6291456]);
}

event pdu_decoded(c: connection, direction: string, pdu_seq: count, ts: time,
                  metadata: ServiceMetadata) {
    local rec: PDURecord = [$ts=ts, $uid=c$uid, $id=c$id, $pdu_seq=pdu_seq,
                            $direction=direction, $pdu_type=metadata$pdu_type];
    if (metadata$service != "-")
        rec$service = metadata$service;
    if (metadata?$invoke_id)
        rec$invoke_id = metadata$invoke_id;
    if (metadata?$call_status)
        rec$call_status = metadata$call_status;
    if (metadata?$request_service)
        rec$request_service = metadata$request_service;
    if (metadata?$request_pdu_seq)
        rec$request_pdu_seq = metadata$request_pdu_seq;
    if (metadata?$result_count)
        rec$result_count = metadata$result_count;
    if (metadata?$result_statuses)
        rec$result_statuses = metadata$result_statuses;
    if (metadata?$truncated)
        rec$truncated = metadata$truncated;
    if (metadata?$original_count)
        rec$original_count = metadata$original_count;
    if (metadata?$truncation_reason)
        rec$truncation_reason = metadata$truncation_reason;
    if (log_pdu_json) {
        if (metadata?$read_request) {
            local variables = eve_read_variables(metadata$read_request);
            if (|variables| > 0)
                rec$variables = variables;
        }
        if (metadata?$read_response)
            rec$results = eve_access_results(metadata$read_response$listOfAccessResult, rec$result_count);
        if (metadata?$domain_name)
            rec$domain_name = metadata$domain_name;
        if (metadata?$domain_capabilities) {
            rec$domain_capabilities = metadata$domain_capabilities;
            rec$domain_sharable = metadata$domain_sharable;
        }
        if (metadata?$domain_data_length) {
            rec$domain_data_length = metadata$domain_data_length;
            rec$domain_more_follows = metadata$domain_more_follows;
        }
        print pdu_json_file, to_json(rec) + "\n";
        return;
    }
    if (metadata?$write_request) {
        local write_view = project_write_request(metadata$write_request);
        rec$write_items = write_view$items;
        if (write_view?$variable_list)
            rec$write_variable_list = write_view$variable_list;
        if (write_view$count_mismatch)
            rec$write_item_count_mismatch = T;
    }
    if (metadata?$write_response)
        rec$write_results = project_write_response(metadata$write_response);
    if (metadata?$name_list_request)
        rec$name_list_request = project_name_list_request(metadata$name_list_request);
    if (metadata?$name_list_response)
        rec$name_list_response = to_json(metadata$name_list_response);
    Log::write(LOG_PDU, rec);
}
