@load ./helper
@load ./write_projection
@load ./pdu_report

module mms;

export {
    redef enum Log::ID += { LOG_PDU };

    ## Opt in to the new per-PDU format while service projections are ported.
    const log_pdu_json = F &redef;

    type EveFileEntry: record {
        file_name: string;
        file_size: count;
        file_last_modified: string &optional;
    };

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
        error_class: string &optional;
        error_code: string &optional;
        local_detail: int &optional;
        max_serv_outstanding_calling: int &optional;
        max_serv_outstanding_called: int &optional;
        data_structure_nesting_level: int &optional;
        version_number: int &optional;
        supported_services: string &optional;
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
        object_class: string &optional;
        object_scope: string &optional;
        domain: string &optional;
        continue_after: string &optional;
        identifiers: vector of string &optional;
        identifier_count: count &optional;
        observed_identifier_count: count &optional;
        more_follows: bool &optional;
        more_follows_present: bool &optional;
        name_list_truncated: bool &optional;
        name_list_truncation_reason: string &optional;
        name_list_parse_error: string &optional;
        variable: EveObjectName &optional;
        object_name: EveObjectName &optional;
        mms_deletable: bool &optional;
        type_description: string &optional;
        type_description_tree: VariableTypeDescription &optional;
        type_parse_error: string &optional;
        address: Address &optional;
        source_type_limit: string &optional;
        variable_count: count &optional;
        variable_list_present: bool &optional;
        variable_list_truncated: bool &optional;
        variable_list_truncation_reason: string &optional;
        file_name: string &optional;
        file_new_name: string &optional;
        file_source_name: string &optional;
        file_destination_name: string &optional;
        file_source_server_present: bool &optional;
        file_source_server_raw: string &optional;
        file_continue_after: string &optional;
        file_initial_position: count &optional;
        file_frsm_id: count &optional;
        file_size: count &optional;
        file_last_modified: string &optional;
        file_data_length: count &optional;
        file_more_follows: bool &optional;
        files: vector of EveFileEntry &optional;
        file_count: count &optional;
        file_list_truncated: bool &optional;
        domain_name: string &optional;
        domain_capabilities: vector of string &optional;
        domain_sharable: bool &optional;
        domain_data_length: count &optional;
        domain_more_follows: bool &optional;
        _write_items: vector of EveWriteItem &optional;
        _write_results: vector of EveWriteResult &optional;
        variables: vector of EveObjectName &optional;
        results: vector of EveAccessResult &optional;
        variable_list_name: EveObjectName &optional;
        iec61850_report: EveReport &optional;
        variable_access_unsupported_tag: count &optional;
    };

    global log_mms_pdu: event(rec: PDURecord);
}

function eve_confirmed_error(error: ServiceError, rec: PDURecord) {
    local classes = record_fields(error$errorClass);
    for (field in classes) {
        if (!classes[field]?$value)
            next;
        local value = classes[field]$value;
        rec$error_class = gsub(sub(field, /^_/, ""), /_/, "-");
        local code = field == "others" ? value as int : enum_to_int(value);
        if (code < 0 || code > 4294967295)
            return;

        if (code == 0)
            rec$error_code = "other";
        else {
            local label = cat(value);
            if (field == "others" || /^mms::/ !in label)
                rec$error_code = fmt("%d", code);
            else {
                local name = sub(remove_ns(label), /^(ServiceError_)?_*/, "");
                # Preserve the EVE spellings where the Zeek enum has a typo.
                if (name == "object_sate_conflict")
                    name = "object_state_conflict";
                if (name == "file_acces_denied")
                    name = "file_access_denied";
                rec$error_code = gsub(name, /_/, "-");
            }
        }
        return;
    }
}

function eve_initiate_fields(meta: ServiceMetadata, rec: PDURecord) {
    if (meta?$initiate_request) {
        local request = meta$initiate_request;
        if (request?$localDetailCalling && request$localDetailCalling >= 0)
            rec$local_detail = request$localDetailCalling;
        if (request$proposedMaxServOutstandingCalling >= 0)
            rec$max_serv_outstanding_calling = request$proposedMaxServOutstandingCalling;
        if (request$proposedMaxServOutstandingCalled >= 0)
            rec$max_serv_outstanding_called = request$proposedMaxServOutstandingCalled;
        if (request?$proposedDataStructureNestingLevel && request$proposedDataStructureNestingLevel >= 0)
            rec$data_structure_nesting_level = request$proposedDataStructureNestingLevel;
        if (request$mmsInitRequestDetail$proposedVersionNumber >= 0)
            rec$version_number = request$mmsInitRequestDetail$proposedVersionNumber;
    }
    else if (meta?$initiate_response) {
        local response = meta$initiate_response;
        if (response?$localDetailCalled && response$localDetailCalled >= 0)
            rec$local_detail = response$localDetailCalled;
        if (response$negociatedMaxServOutstandingCalling >= 0)
            rec$max_serv_outstanding_calling = response$negociatedMaxServOutstandingCalling;
        if (response$negociatedMaxServOutstandingCalled >= 0)
            rec$max_serv_outstanding_called = response$negociatedMaxServOutstandingCalled;
        if (response?$negociatedDataStructureNestingLevel && response$negociatedDataStructureNestingLevel >= 0)
            rec$data_structure_nesting_level = response$negociatedDataStructureNestingLevel;
        if (response$mmsInitResponseDetail$negociatedVersionNumber >= 0)
            rec$version_number = response$mmsInitResponseDetail$negociatedVersionNumber;
    }
    if (meta?$initiate_services_supported)
        rec$supported_services = string_to_ascii_hex(meta$initiate_services_supported);
}

const name_list_object_classes: vector of string = vector(
    "named_variable", "scattered_access", "named_variable_list", "named_type",
    "semaphore", "event_condition", "event_action", "event_enrollment",
    "journal", "domain", "program_invocation", "operator_station"
);

type EveNameListRequest: record {
    object_class: string &optional;
    object_scope: string &optional;
    domain: string &optional;
    continue_after: string &optional;
};

function project_name_list_request(request: GetNameList_Request): EveNameListRequest {
    local fields: EveNameListRequest;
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
    return fields;
}

function eve_name_list_fields(meta: ServiceMetadata, rec: PDURecord) {
    if (meta?$name_list_request) {
        local req = project_name_list_request(meta$name_list_request);
        if (req?$object_class)
            rec$object_class = req$object_class;
        if (req?$object_scope)
            rec$object_scope = req$object_scope;
        if (req?$domain)
            rec$domain = req$domain;
        if (req?$continue_after)
            rec$continue_after = req$continue_after;
    }
    else if (meta?$name_list_response) {
        local resp = meta$name_list_response;
        if (resp?$identifiers)
            rec$identifiers = resp$identifiers;
        rec$identifier_count = resp$identifier_count;
        rec$observed_identifier_count = resp$observed_identifier_count;
        rec$more_follows = resp$more_follows;
        rec$more_follows_present = resp$more_follows_present;
        rec$name_list_truncated = resp$name_list_truncated;
        if (resp?$name_list_truncation_reason)
            rec$name_list_truncation_reason = resp$name_list_truncation_reason;
        if (resp?$name_list_parse_error)
            rec$name_list_parse_error = resp$name_list_parse_error;
    }
}

function eve_attribute_fields(meta: ServiceMetadata, rec: PDURecord) {
    if (meta?$var_attributes_observed_request && meta$var_attributes_observed_request?$name)
        rec$variable = eve_object_name(meta$var_attributes_observed_request$name);
    else if (meta?$var_attributes_response) {
        local attr = meta$var_attributes_response;
        rec$mms_deletable = attr$mms_deletable;
        if (attr?$address)
            rec$address = variable_address_for_log(attr$address);
        if (attr?$source_type_limit)
            rec$source_type_limit = attr$source_type_limit;
        if (attr?$type_description)
            rec$type_description = attr$type_description;
        if (attr?$type_description_tree)
            rec$type_description_tree = attr$type_description_tree;
        if (attr?$type_parse_error)
            rec$type_parse_error = attr$type_parse_error;
    }
    else if (meta?$varlist_observed_request)
        rec$object_name = eve_object_name(meta$varlist_observed_request);
    else if (meta?$varlist_deletable_without_members) {
        rec$mms_deletable = meta$varlist_deletable_without_members;
        rec$variable_list_present = F;
        rec$variable_list_truncated = F;
    }
    else if (meta?$varlist_response) {
        local resp = meta$varlist_response;
        local names: vector of EveObjectName;
        rec$mms_deletable = resp$mmsDeletable;
        rec$variable_list_present = T;
        rec$variable_list_truncated = F;
        for (i in resp$listOfVariable) {
            local spec = resp$listOfVariable[i]$variableSpecification;
            if (!spec?$name)
                next;
            if (|names| == 256) {
                rec$variable_list_truncated = T;
                rec$variable_list_truncation_reason = "variable_limit";
                break;
            }
            names[|names|] = eve_object_name(spec$name);
        }
        rec$variable_count = |names|;
        rec$variables = names;
    }
}

function eve_file_name(name: FileName): string {
    local segments: vector of string;
    for (i in name) {
        if (name[i] != "")
            segments[|segments|] = name[i];
    }
    return join_string_vec(segments, "/");
}

function eve_file_request(req: ConfirmedServiceRequest, rec: PDURecord) {
    if (req?$fileRename) {
        rec$file_name = eve_file_name(req$fileRename$currentFileName);
        rec$file_new_name = eve_file_name(req$fileRename$newFileName);
    }
    else if (req?$fileDelete)
        rec$file_name = eve_file_name(req$fileDelete);
    else if (req?$obtainFile) {
        rec$file_name = eve_file_name(req$obtainFile$sourceFile);
        rec$file_source_name = rec$file_name;
        rec$file_destination_name = eve_file_name(req$obtainFile$destinationFile);
    }
    else if (req?$fileDirectory) {
        if (req$fileDirectory?$fileSpecification)
            rec$file_name = eve_file_name(req$fileDirectory$fileSpecification);
        if (req$fileDirectory?$continueAfter)
            rec$file_continue_after = eve_file_name(req$fileDirectory$continueAfter);
    }
    else if (req?$fileOpen && req$fileOpen$initialPosition >= 0) {
        rec$file_name = eve_file_name(req$fileOpen$fileName);
        rec$file_initial_position = to_count(fmt("%d", req$fileOpen$initialPosition));
    }
    else if (req?$fileRead && req$fileRead >= 0)
        rec$file_frsm_id = to_count(fmt("%d", req$fileRead));
    else if (req?$fileClose && req$fileClose >= 0)
        rec$file_frsm_id = to_count(fmt("%d", req$fileClose));
}

function eve_file_response(resp: ConfirmedServiceResponse, rec: PDURecord) {
    if (resp?$fileOpen && resp$fileOpen$frsmID >= 0) {
        rec$file_frsm_id = to_count(fmt("%d", resp$fileOpen$frsmID));
        local attrs = resp$fileOpen$fileAttributes;
        if (attrs$sizeOfFile >= 0)
            rec$file_size = to_count(fmt("%d", attrs$sizeOfFile));
        if (attrs?$lastModified)
            rec$file_last_modified = attrs$lastModified;
    }
    else if (resp?$fileRead) {
        rec$file_data_length = |resp$fileRead$fileData|;
        rec$file_more_follows = resp$fileRead$moreFollows;
    }
    else if (resp?$fileDirectory) {
        local data = resp$fileDirectory;
        local files: vector of EveFileEntry;
        for (i in data$listOfDirectoryEntry) {
            if (i >= 64)
                break;
            local entry = data$listOfDirectoryEntry[i];
            if (entry$fileAttributes$sizeOfFile < 0)
                return;
            local file_entry: EveFileEntry = [$file_name=eve_file_name(entry$filename),
                                              $file_size=to_count(fmt("%d", entry$fileAttributes$sizeOfFile))];
            if (entry$fileAttributes?$lastModified)
                file_entry$file_last_modified = entry$fileAttributes$lastModified;
            files[i] = file_entry;
        }
        rec$files = files;
        rec$file_count = |files|;
        rec$file_list_truncated = |data$listOfDirectoryEntry| > |files|;
        rec$file_more_follows = data$moreFollows;
    }
}

function eve_information_report(info: InformationReport, rec: PDURecord) {
    local spec = info$variableAccessSpecification;
    if (spec?$variableListName)
        rec$variable_list_name = eve_object_name(spec$variableListName);
    else if (spec?$listOfVariable) {
        local names: vector of EveObjectName;
        for (i in spec$listOfVariable) {
            local entry = spec$listOfVariable[i]$variableSpecification;
            if (entry?$name)
                names[|names|] = eve_object_name(entry$name);
            if (|names| == 64)
                break;
        }
        if (|names| > 0)
            rec$variables = names;
    }
    local items = info$listOfAccessResult;
    local observed = |items|;
    rec$truncated = observed > 1024;
    rec$result_count = rec$truncated ? 1024 : observed;
    if (rec$truncated) {
        # EVE counts at most 1024 more AccessResults after reaching the retention limit.
        rec$original_count = observed > 2048 ? 2048 : observed;
        rec$truncation_reason = "access_result_limit";
    }
    local report = eve_report(items, rec$result_count);
    if (report?$rpt_id)
        rec$iec61850_report = report;
    if (log_pdu_information_report_values)
        rec$results = eve_access_results(items, rec$result_count);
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
    if (!log_pdu)
        return;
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
    if (metadata?$result_count && (!log_pdu_json || metadata$service != "write"))
        rec$result_count = metadata$result_count;
    if (!log_pdu_json && metadata?$result_statuses)
        rec$result_statuses = metadata$result_statuses;
    if (metadata?$truncated)
        rec$truncated = metadata$truncated;
    if (metadata?$original_count)
        rec$original_count = metadata$original_count;
    if (metadata?$truncation_reason)
        rec$truncation_reason = metadata$truncation_reason;
    if (log_pdu_json) {
        if (metadata?$confirmed_error)
            eve_confirmed_error(metadata$confirmed_error, rec);
        eve_initiate_fields(metadata, rec);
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
        if (metadata?$write_request) {
            local projection = eve_write_request(metadata$write_request);
            if (|projection$items| > 0)
                rec$_write_items = projection$items;
            if (projection$count_mismatch)
                rec$write_item_count_mismatch = T;
        }
        if (metadata?$write_response) {
            local write_results = eve_write_results(metadata$write_response);
            if (|write_results| > 0)
                rec$_write_results = write_results;
        }
        eve_name_list_fields(metadata, rec);
        eve_attribute_fields(metadata, rec);
        if (metadata?$file_request)
            eve_file_request(metadata$file_request, rec);
        if (metadata?$file_response)
            eve_file_response(metadata$file_response, rec);
        if (metadata?$obtain_source_server) {
            rec$file_source_server_present = T;
            rec$file_source_server_raw = string_to_ascii_hex(metadata$obtain_source_server);
        }
        if (log_pdu_information_report && metadata?$information_report) {
            eve_information_report(metadata$information_report, rec);
            if (metadata?$report_unsupported_access)
                rec$variable_access_unsupported_tag = metadata$report_unsupported_access;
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
        rec$name_list_request = to_json(project_name_list_request(metadata$name_list_request));
    if (metadata?$name_list_response)
        rec$name_list_response = to_json(metadata$name_list_response);
    Log::write(LOG_PDU, rec);
}
