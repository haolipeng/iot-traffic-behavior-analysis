@load base/protocols/conn/removal-hooks
# 配对缓存字段必须先声明，随后本文件才能声明并分发其他模块会处理的事件。
@load ./pairing_state

module mms;

const write_item_limit: count = 64;

# 文件句柄状态属于文件服务行为，不属于 invokeID 配对状态。
redef record connection += {
    mms_file_handles: table[int] of string &optional;
    mms_pdu_seq: count &default=0;
};

export {
    ## Enable the per-PDU log and sequence numbers on its business log rows.
    const log_pdu = F &redef;

    type NameListResponseProjection: record {
        identifiers: vector of string &optional;
        identifier_count: count;
        observed_identifier_count: count;
        more_follows: bool;
        more_follows_present: bool;
        name_list_truncated: bool;
        name_list_truncation_reason: string &optional;
        name_list_parse_error: string &optional;
    };

    type VariableTypeName: record {
        scope: string;
        domain: string &optional;
        item: string;
    };

    type VariableTypeDescription: record {
        kind: string;
    };
    type VariableTypeComponent: record {
        name: string &optional;
        _type: VariableTypeDescription;
    };
    type VariableTypeComponents: vector of VariableTypeComponent;
    redef record VariableTypeDescription += {
        type_name: VariableTypeName &optional;
        number_of_elements: count &optional;
        element_type: VariableTypeDescription &optional;
        components: VariableTypeComponents &optional;
        bit_length: int &optional;
        size: int &optional;
        width: count &optional;
        digits: count &optional;
        format_width: count &optional;
        exponent_width: count &optional;
    };

    type VariableAttributesProjection: record {
        mms_deletable: bool;
        address: Address &optional;
        type_description: string &optional;
        type_description_tree: VariableTypeDescription &optional;
        type_parse_error: string &optional;
        source_type_limit: string &optional;
    };

    redef record GetVariableAccessAttributes_Response += {
        has_pdu_projection: bool &default=F;
    };

    redef record MMSpdu += {
        initiate_services_supported: string &optional;
        obtain_source_server: string &optional;
        report_unsupported_access: count &optional;
        name_list_response: NameListResponseProjection &optional;
        var_attributes_response: VariableAttributesProjection &optional;
        varlist_deletable_without_members: bool &optional;
    };

    type ServiceMetadata: record {
        pdu_type: string;
        service: string;
        invoke_id: int &optional;
        call_status: string &optional;
        request_service: string &optional;
        request_pdu_seq: count &optional;
        confirmed_error: ServiceError &optional;
        initiate_request: Initiate_RequestPDU &optional;
        initiate_response: Initiate_ResponsePDU &optional;
        initiate_services_supported: string &optional;
        result_count: count &optional;
        result_statuses: vector of string &optional;
        truncated: bool &optional;
        original_count: count &optional;
        truncation_reason: string &optional;
        obtain_source_server: string &optional;
        report_unsupported_access: count &optional;
        file_request: ConfirmedServiceRequest &optional;
        file_response: ConfirmedServiceResponse &optional;
        domain_name: string &optional;
        domain_capabilities: vector of string &optional;
        domain_sharable: bool &optional;
        domain_data_length: count &optional;
        domain_more_follows: bool &optional;
        information_report: InformationReport &optional;
        read_request: Read_Request &optional;
        read_response: Read_Response &optional;
        write_request: Write_Request &optional;
        write_response: Write_Response &optional;
        name_list_request: GetNameList_Request &optional;
        name_list_response: NameListResponseProjection &optional;
        var_attributes_response: VariableAttributesProjection &optional;
        var_attributes_request: GetVariableAccessAttributes_Request &optional;
        var_attributes_observed_request: GetVariableAccessAttributes_Request &optional;
        varlist_observed_request: GetNamedVariableListAttributes_Request &optional;
        var_attributes_decoded: GetVariableAccessAttributes_Response &optional;
        varlist_response: GetNamedVariableListAttributes_Response &optional;
        varlist_deletable_without_members: bool &optional;
        varlist_request: ObjectName &optional;
    };

    ## Identify the service selected by a decoded MMS PDU.
    global service_metadata: function(pdu: MMSpdu): ServiceMetadata;

    ## One observation for each decoded PDU when log_pdu is enabled.
    global pdu_decoded: event(c: connection, direction: string, pdu_seq: count, ts: time,
                              metadata: ServiceMetadata);
    global observe_call: event(c: connection, direction: string, pdu: MMSpdu, pdu_seq: count,
                               ts: time, metadata: ServiceMetadata);
    global retire_call: event(c: connection, direction: string, metadata: ServiceMetadata);

    # =====================================================================
    # The trailing sequence is zero for callers that raise a service event directly.
    # Alternate prototypes retain the existing handler signatures.
    # 服务级事件：mms_pdu 按 PDU 类型分发后触发
    # （Initiate、Confirmed 读写/查询、上报、错误等）。
    # =====================================================================
    global initiateRequestPdu: event(c: connection, direction: string, pdu: Initiate_RequestPDU);
    global initiateResponsePdu: event(c: connection, direction: string, pdu: Initiate_ResponsePDU);
    global initiateErrorPdu: event(c: connection, direction: string, pdu: Initiate_ErrorPDU);
    global readRequest: event(c: connection, direction: string, invokeID: int, pdu: Read_Request, pdu_seq: count &default=0);
    global readRequest: event(c: connection, direction: string, invokeID: int, pdu: Read_Request);
    global writeRequest: event(c: connection, direction: string, invokeID: int, pdu: Write_Request, pdu_seq: count &default=0);
    global writeRequest: event(c: connection, direction: string, invokeID: int, pdu: Write_Request);
    global getNameListRequest: event(c: connection, direction: string, invokeID: int, pdu: GetNameList_Request, pdu_seq: count &default=0);
    global getNameListRequest: event(c: connection, direction: string, invokeID: int, pdu: GetNameList_Request);
    global getVariableAccessAttributesRequest: event(c: connection, direction: string, invokeID: int, pdu: GetVariableAccessAttributes_Request, pdu_seq: count &default=0);
    global getVariableAccessAttributesRequest: event(c: connection, direction: string, invokeID: int, pdu: GetVariableAccessAttributes_Request);
    global getNamedVariableListAttributesRequest: event(c: connection, direction: string, invokeID: int, pdu: GetNamedVariableListAttributes_Request, pdu_seq: count &default=0);
    global getNamedVariableListAttributesRequest: event(c: connection, direction: string, invokeID: int, pdu: GetNamedVariableListAttributes_Request);
    global fileOpenRequest: event(c: connection, direction: string, invokeID: int, pdu: FileOpen_Request, pdu_seq: count &default=0);
    global fileOpenRequest: event(c: connection, direction: string, invokeID: int, pdu: FileOpen_Request);
    global fileReadRequest: event(c: connection, direction: string, invokeID: int, pdu: FileRead_Request, pdu_seq: count &default=0);
    global fileReadRequest: event(c: connection, direction: string, invokeID: int, pdu: FileRead_Request);
    global fileCloseRequest: event(c: connection, direction: string, invokeID: int, pdu: FileClose_Request, pdu_seq: count &default=0);
    global fileCloseRequest: event(c: connection, direction: string, invokeID: int, pdu: FileClose_Request);
    global fileRenameRequest: event(c: connection, direction: string, invokeID: int, pdu: FileRename_Request);
    global fileDeleteRequest: event(c: connection, direction: string, invokeID: int, pdu: FileDelete_Request, pdu_seq: count &default=0);
    global fileDeleteRequest: event(c: connection, direction: string, invokeID: int, pdu: FileDelete_Request);
    global fileDirectoryRequest: event(c: connection, direction: string, invokeID: int, pdu: FileDirectory_Request, pdu_seq: count &default=0);
    global fileDirectoryRequest: event(c: connection, direction: string, invokeID: int, pdu: FileDirectory_Request);
    global obtainFileRequest: event(c: connection, direction: string, invokeID: int, pdu: ObtainFile_Request, pdu_seq: count &default=0);
    global obtainFileRequest: event(c: connection, direction: string, invokeID: int, pdu: ObtainFile_Request);
    global readResponse: event(c: connection, direction: string, invokeID: int, pdu: Read_Response, pdu_seq: count &default=0);
    global readResponse: event(c: connection, direction: string, invokeID: int, pdu: Read_Response);
    global writeResponse: event(c: connection, direction: string, invokeID: int, pdu: Write_Response, pdu_seq: count &default=0);
    global writeResponse: event(c: connection, direction: string, invokeID: int, pdu: Write_Response);
    global getNameListResponse: event(c: connection, direction: string, invokeID: int, pdu: GetNameList_Response, pdu_seq: count &default=0);
    global getNameListResponse: event(c: connection, direction: string, invokeID: int, pdu: GetNameList_Response);
    global getVariableAccessAttributesResponse: event(c: connection, direction: string, invokeID: int, pdu: GetVariableAccessAttributes_Response, pdu_seq: count &default=0);
    global getVariableAccessAttributesResponse: event(c: connection, direction: string, invokeID: int, pdu: GetVariableAccessAttributes_Response);
    global getNamedVariableListAttributesResponse: event(c: connection, direction: string, invokeID: int, pdu: GetNamedVariableListAttributes_Response, pdu_seq: count &default=0);
    global getNamedVariableListAttributesResponse: event(c: connection, direction: string, invokeID: int, pdu: GetNamedVariableListAttributes_Response);
    global obtainFileResponse: event(c: connection, direction: string, invokeID: int, pdu: ObtainFile_Response);
    global fileOpenResponse: event(c: connection, direction: string, invokeID: int, pdu: FileOpen_Response, pdu_seq: count &default=0);
    global fileOpenResponse: event(c: connection, direction: string, invokeID: int, pdu: FileOpen_Response);
    global fileReadResponse: event(c: connection, direction: string, invokeID: int, pdu: FileRead_Response);
    global fileCloseResponse: event(c: connection, direction: string, invokeID: int, pdu: FileClose_Response, pdu_seq: count &default=0);
    global fileCloseResponse: event(c: connection, direction: string, invokeID: int, pdu: FileClose_Response);
    global fileRenameResponse: event(c: connection, direction: string, invokeID: int, pdu: FileRename_Response);
    global fileDeleteResponse: event(c: connection, direction: string, invokeID: int, pdu: FileDelete_Response);
    global fileDirectoryResponse: event(c: connection, direction: string, invokeID: int, pdu: FileDirectory_Response);
    global informationReport_evt: event(c: connection, direction: string, pdu: InformationReport, pdu_seq: count &default=0);
    global informationReport_evt: event(c: connection, direction: string, pdu: InformationReport);
    global confirmedErrorPDU_evt: event(c: connection, direction: string, invokeID: int, pdu: Confirmed_ErrorPDU, pdu_seq: count &default=0);
    global confirmedErrorPDU_evt: event(c: connection, direction: string, invokeID: int, pdu: Confirmed_ErrorPDU);
    global UnmatchedConfirmedError: event(c: connection, direction: string, invokeID: int, pdu: Confirmed_ErrorPDU,
                                          pdu_seq: count &default=0, request_matched: bool &default=F);
    global UnmatchedConfirmedError: event(c: connection, direction: string, invokeID: int, pdu: Confirmed_ErrorPDU, pdu_seq: count);
    global UnmatchedConfirmedError: event(c: connection, direction: string, invokeID: int, pdu: Confirmed_ErrorPDU);
    global RejectPDU_evt: event(c: connection, direction: string, pdu: RejectPDU, pdu_seq: count &default=0);
    global RejectPDU_evt: event(c: connection, direction: string, pdu: RejectPDU);
    global CancelErrorPDU_evt: event(c: connection, direction: string, pdu: Cancel_ErrorPDU, pdu_seq: count &default=0);
    global CancelErrorPDU_evt: event(c: connection, direction: string, pdu: Cancel_ErrorPDU);
    global ConcludeErrorPDU_evt: event(c: connection, direction: string, pdu: Conclude_ErrorPDU, pdu_seq: count &default=0);
    global ConcludeErrorPDU_evt: event(c: connection, direction: string, pdu: Conclude_ErrorPDU);

    # =====================================================================
    # 见到 identify 响应时触发下列事件。
    # =====================================================================
    global IdentifyResponse: event (c: connection, direction: string, id: Identify_Response);

    # =====================================================================
    # 变量级事件：在读、写或上报变量（或变量列表）时触发；
    # 一个 PDU 可能产生多个此类事件。
    # =====================================================================
    global VariableReadRequest: event(c: connection, direction: string, invokeID: int, name: ObjectName, pdu_seq: count &default=0);
    global VariableReadRequest: event(c: connection, direction: string, invokeID: int, name: ObjectName);
    global VariableListReadRequest: event(c: connection, direction: string, invokeID: int, listname: ObjectName, pdu_seq: count &default=0);
    global VariableListReadRequest: event(c: connection, direction: string, invokeID: int, listname: ObjectName);
    global VariableReadResponse: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data, pdu_seq: count &default=0);
    global VariableReadResponse: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data);
    global VariableReadResponseError: event(c: connection, direction: string, invokeID: int, name: ObjectName, error: DataAccessError, pdu_seq: count &default=0);
    global VariableReadResponseError: event(c: connection, direction: string, invokeID: int, name: ObjectName, error: DataAccessError);
    global VariableReadConfirmedError: event(c: connection, direction: string, invokeID: int, name: ObjectName, response: Confirmed_ErrorPDU, pdu_seq: count &default=0);
    global VariableReadConfirmedError: event(c: connection, direction: string, invokeID: int, name: ObjectName, response: Confirmed_ErrorPDU);
    global VariableListReadResponse: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, data: Data, pdu_seq: count &default=0);
    global VariableListReadResponse: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, data: Data);
    global VariableListReadResponseError: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, error: DataAccessError, pdu_seq: count &default=0);
    global VariableListReadResponseError: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, error: DataAccessError);
    global VariableListReadConfirmedError: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, response: Confirmed_ErrorPDU, pdu_seq: count &default=0);
    global VariableListReadConfirmedError: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, response: Confirmed_ErrorPDU);

    global VariableWriteRequest: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data, pdu_seq: count &default=0);
    global VariableWriteRequest: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data);
    global VariableListWriteRequest: event(c: connection, direction: string, invokeID: int, listname: ObjectName,
                                          data: Data, pdu_seq: count &default=0, listindex: count &default=0);
    global VariableListWriteRequest: event(c: connection, direction: string, invokeID: int, listname: ObjectName, data: Data, pdu_seq: count);
    global VariableListWriteRequest: event(c: connection, direction: string, invokeID: int, listname: ObjectName, data: Data);
    global VariableWriteResponse: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data, pdu_seq: count &default=0);
    global VariableWriteResponse: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data);
    global VariableWriteResponseError: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data, error: DataAccessError, pdu_seq: count &default=0);
    global VariableWriteResponseError: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data, error: DataAccessError);
    global VariableWriteConfirmedError: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data, response: Confirmed_ErrorPDU, pdu_seq: count &default=0);
    global VariableWriteConfirmedError: event(c: connection, direction: string, invokeID: int, name: ObjectName, data: Data, response: Confirmed_ErrorPDU);
    global VariableListWriteResponse: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, data: Data, pdu_seq: count &default=0);
    global VariableListWriteResponse: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, data: Data);
    global VariableListWriteResponseError: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, data: Data, error: DataAccessError, pdu_seq: count &default=0);
    global VariableListWriteResponseError: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, data: Data, error: DataAccessError);
    global VariableListWriteConfirmedError: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, data: Data, response: Confirmed_ErrorPDU, pdu_seq: count &default=0);
    global VariableListWriteConfirmedError: event(c: connection, direction: string, invokeID: int, listname: ObjectName, listindex: count, data: Data, response: Confirmed_ErrorPDU);

    global VariableReport: event(c: connection, direction: string, name: ObjectName, data: Data, pdu_seq: count &default=0);
    global VariableReport: event(c: connection, direction: string, name: ObjectName, data: Data);
    global VariableReportError: event(c: connection, direction: string, name: ObjectName, error: DataAccessError, pdu_seq: count &default=0);
    global VariableReportError: event(c: connection, direction: string, name: ObjectName, error: DataAccessError);
    global VariableListReport: event(c: connection, direction: string, listname: ObjectName, listindex: count, data: Data, pdu_seq: count &default=0);
    global VariableListReport: event(c: connection, direction: string, listname: ObjectName, listindex: count, data: Data);
    global VariableListReportError: event(c: connection, direction: string, listname: ObjectName, listindex: count, error: DataAccessError, pdu_seq: count &default=0);
    global VariableListReportError: event(c: connection, direction: string, listname: ObjectName, listindex: count, error: DataAccessError);

    # =====================================================================
    # 配对级事件：invokeID 在缓存中命中时，将请求与响应（或错误）一并触发。
    # =====================================================================
    global NameList: event(c: connection, direction: string, invokeID: int, request: GetNameList_Request, response: GetNameList_Response, pdu_seq: count &default=0);
    global NameList: event(c: connection, direction: string, invokeID: int, request: GetNameList_Request, response: GetNameList_Response);
    global NameListError: event (c: connection, direction: string, invokeID: int, request: GetNameList_Request, response: Confirmed_ErrorPDU, pdu_seq: count &default=0);
    global NameListError: event (c: connection, direction: string, invokeID: int, request: GetNameList_Request, response: Confirmed_ErrorPDU);

    global VariableAccessAttributes: event(c: connection, direction: string, invokeID: int, request: GetVariableAccessAttributes_Request, response: GetVariableAccessAttributes_Response, pdu_seq: count &default=0);
    global VariableAccessAttributes: event(c: connection, direction: string, invokeID: int, request: GetVariableAccessAttributes_Request, response: GetVariableAccessAttributes_Response);
    global VariableAccessAttributesError: event(c: connection, direction: string, invokeID: int, request: GetVariableAccessAttributes_Request, response: Confirmed_ErrorPDU, pdu_seq: count &default=0);
    global VariableAccessAttributesError: event(c: connection, direction: string, invokeID: int, request: GetVariableAccessAttributes_Request, response: Confirmed_ErrorPDU);

    global NamedVariableListAttributes: event(c: connection, direction: string, invokeID: int, request: GetNamedVariableListAttributes_Request, response: GetNamedVariableListAttributes_Response, pdu_seq: count &default=0);
    global NamedVariableListAttributes: event(c: connection, direction: string, invokeID: int, request: GetNamedVariableListAttributes_Request, response: GetNamedVariableListAttributes_Response);
    global NamedVariableListAttributesError: event(c: connection, direction: string, invokeID: int, request: GetNamedVariableListAttributes_Request, response: Confirmed_ErrorPDU, pdu_seq: count &default=0);
    global NamedVariableListAttributesError: event(c: connection, direction: string, invokeID: int, request: GetNamedVariableListAttributes_Request, response: Confirmed_ErrorPDU);
}

# CHOICE field names differ from the names reported by Suricata. Use one
# mapping in both confirmed directions, including the response spelling of
# requestDomainDownload in the generated record.
const service_names: table[string] of string = {
    ["status"] = "status",
    ["getNameList"] = "get_name_list",
    ["identify"] = "identify",
    ["_rename"] = "rename",
    ["read"] = "read",
    ["write"] = "write",
    ["getVariableAccessAttributes"] = "get_variable_access_attributes",
    ["defineNamedVariableList"] = "define_named_variable_list",
    ["getNamedVariableListAttributes"] = "get_named_variable_list_attributes",
    ["deleteNamedVariableList"] = "delete_named_variable_list",
    ["takeControl"] = "take_control",
    ["relinquishControl"] = "relinquish_control",
    ["initiateDownloadSequence"] = "initiate_download_sequence",
    ["downloadSegment"] = "download_segment",
    ["terminateDownloadSequence"] = "terminate_download_sequence",
    ["initiateUploadSequence"] = "initiate_upload_sequence",
    ["uploadSegment"] = "upload_segment",
    ["terminateUploadSequence"] = "terminate_upload_sequence",
    ["requestDomainDownload"] = "request_domain_download",
    ["requestDomainDownLoad"] = "request_domain_download",
    ["requestDomainUpload"] = "request_domain_upload",
    ["loadDomainContent"] = "load_domain_content",
    ["storeDomainContent"] = "store_domain_content",
    ["deleteDomain"] = "delete_domain",
    ["getDomainAttributes"] = "get_domain_attributes",
    ["createProgramInvocation"] = "create_program_invocation",
    ["deleteProgramInvocation"] = "delete_program_invocation",
    ["start"] = "start",
    ["stop"] = "stop",
    ["resume"] = "resume",
    ["reset"] = "reset",
    ["kill"] = "kill",
    ["getProgramInvocationAttributes"] = "get_program_invocation_attributes",
    ["obtainFile"] = "obtain_file",
    ["getAlarmSummary"] = "get_alarm_summary",
    ["getCapabilityList"] = "get_capability_list",
    ["fileOpen"] = "file_open",
    ["fileRead"] = "file_read",
    ["fileClose"] = "file_close",
    ["fileRename"] = "file_rename",
    ["fileDelete"] = "file_delete",
    ["fileDirectory"] = "file_directory",
    ["informationReport"] = "information_report",
    ["unsolicitedStatus"] = "unsolicited_status",
    ["eventNotification"] = "event_notification"
} &default="unknown";

function selected_service(fields: record_field_table): string {
    for (field in fields)
        if (fields[field]?$value)
            return service_names[field];
    return "unknown";
}

function service_metadata(pdu: MMSpdu): ServiceMetadata {
    if (pdu?$confirmed_RequestPDU) {
        local request = pdu$confirmed_RequestPDU;
        return [$pdu_type="confirmed_request", $invoke_id=request$invokeID,
                $service=selected_service(record_fields(request$confirmedServiceRequest))];
    }
    if (pdu?$confirmed_ResponsePDU) {
        local response = pdu$confirmed_ResponsePDU;
        local service = selected_service(record_fields(response$confirmedServiceResponse));
        if (pdu?$name_list_response)
            service = "get_name_list";
        else if (pdu?$var_attributes_response)
            service = "get_variable_access_attributes";
        else if (pdu?$varlist_deletable_without_members)
            service = "get_named_variable_list_attributes";
        return [$pdu_type="confirmed_response", $invoke_id=response$invokeID, $service=service];
    }
    if (pdu?$unconfirmed_PDU)
        return [$pdu_type="unconfirmed",
                $service=selected_service(record_fields(pdu$unconfirmed_PDU$unconfirmedService))];
    if (pdu?$confirmed_ErrorPDU) {
        local error = pdu$confirmed_ErrorPDU;
        return [$pdu_type="confirmed_error", $service="-", $invoke_id=error$invokeID,
                $confirmed_error=error$serviceError];
    }
    if (pdu?$rejectPDU) {
        local metadata: ServiceMetadata = [$pdu_type="reject", $service="-"];
        if (pdu$rejectPDU?$originalInvokeID)
            metadata$invoke_id = pdu$rejectPDU$originalInvokeID;
        return metadata;
    }
    if (pdu?$cancel_RequestPDU)
        return [$pdu_type="cancel_request", $service="-", $invoke_id=pdu$cancel_RequestPDU];
    if (pdu?$cancel_ResponsePDU)
        return [$pdu_type="cancel_response", $service="-", $invoke_id=pdu$cancel_ResponsePDU];
    if (pdu?$cancel_ErrorPDU)
        return [$pdu_type="cancel_error", $service="-", $invoke_id=pdu$cancel_ErrorPDU$originalInvokeID];
    if (pdu?$initiate_RequestPDU)
        return [$pdu_type="initiate_request", $service="-", $initiate_request=pdu$initiate_RequestPDU];
    if (pdu?$initiate_ResponsePDU)
        return [$pdu_type="initiate_response", $service="-", $initiate_response=pdu$initiate_ResponsePDU];
    if (pdu?$initiate_ErrorPDU)
        return [$pdu_type="initiate_error", $service="-"];
    if (pdu?$conclude_RequestPDU)
        return [$pdu_type="conclude_request", $service="-"];
    if (pdu?$conclude_ResponsePDU)
        return [$pdu_type="conclude_response", $service="-"];
    if (pdu?$conclude_ErrorPDU)
        return [$pdu_type="conclude_error", $service="-"];
    return [$pdu_type="unknown", $service="-"];
}

# =====================================================================
# 将通用 MMSpdu 映射为其所包含的具体 PDU 类型。
# =====================================================================
event mms::mms_pdu(c: connection, is_orig: bool, pdu: MMSpdu) {
    local direction = is_orig ? "orig_to_resp" : "resp_to_orig";
    ++c$mms_pdu_seq;
    local pdu_seq = c$mms_pdu_seq;
    local metadata = service_metadata(pdu);
    if (pdu?$var_attributes_response && pdu?$confirmed_ResponsePDU &&
        pdu$confirmed_ResponsePDU$confirmedServiceResponse?$getVariableAccessAttributes)
        pdu$confirmed_ResponsePDU$confirmedServiceResponse$getVariableAccessAttributes$has_pdu_projection = T;
    # Keep observation, business dispatch and retirement in the same queue.
    if (log_pdu || pdu?$confirmed_RequestPDU || pdu?$var_attributes_response)
        event observe_call(c, direction, pdu, pdu_seq, network_time(), metadata);

    # Initiate 阶段（MMS 会话建立，非底层 TCP 连接）。
    if(pdu ?$ initiate_RequestPDU) {
        event initiateRequestPdu(
            c,
            direction,
            pdu $ initiate_RequestPDU
        );
    } else if(pdu ?$ initiate_ResponsePDU) {
        event initiateResponsePdu(
            c,
            direction,
            pdu $ initiate_ResponsePDU
        );
    } else if(pdu ?$ initiate_ErrorPDU) {
        event initiateErrorPdu(
            c,
            direction,
            pdu $ initiate_ErrorPDU
        );
    # Confirmed 请求：按服务类型分发，携带 invokeID。
    } else if(pdu ?$ confirmed_RequestPDU) {
        if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ read) {
            event readRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ read,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ write) {
            event writeRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ write,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ getNameList) {
            event getNameListRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ getNameList,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ getVariableAccessAttributes) {
            event getVariableAccessAttributesRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ getVariableAccessAttributes,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ getNamedVariableListAttributes) {
            event getNamedVariableListAttributesRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ getNamedVariableListAttributes,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ obtainFile) {
            event obtainFileRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ obtainFile,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ fileOpen) {
            event fileOpenRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ fileOpen,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ fileRead) {
            event fileReadRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ fileRead,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ fileClose) {
            event fileCloseRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ fileClose,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ fileRename) {
            event fileRenameRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ fileRename
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ fileDelete) {
            event fileDeleteRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ fileDelete,
                pdu_seq
            );
        } else if(pdu $ confirmed_RequestPDU $ confirmedServiceRequest ?$ fileDirectory) {
            event fileDirectoryRequest(
                c,
                direction,
                pdu $ confirmed_RequestPDU $ invokeID,
                pdu $ confirmed_RequestPDU $ confirmedServiceRequest $ fileDirectory,
                pdu_seq
            );
        }
    # Confirmed 响应：按服务类型分发；多数服务凭 invokeID 与请求配对
    # （identify 除外，IdentifyResponse 不携带 invokeID）。
    } else if(pdu ?$ confirmed_ResponsePDU) {
        if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ read) {
            event readResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ read,
                pdu_seq
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ write) {
            event writeResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ write,
                pdu_seq
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ getNameList) {
            event getNameListResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ getNameList,
                pdu_seq
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ getVariableAccessAttributes) {
            event getVariableAccessAttributesResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ getVariableAccessAttributes,
                pdu_seq
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ getNamedVariableListAttributes) {
            event getNamedVariableListAttributesResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ getNamedVariableListAttributes,
                pdu_seq
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ identify) {
            event IdentifyResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ identify
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ obtainFile) {
            event obtainFileResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ obtainFile
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ fileOpen) {
            event fileOpenResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ fileOpen,
                pdu_seq
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ fileRead) {
            event fileReadResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ fileRead
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ fileClose) {
            event fileCloseResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ fileClose,
                pdu_seq
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ fileRename) {
            event fileRenameResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ fileRename
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ fileDelete) {
            event fileDeleteResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ fileDelete
            );
        } else if(pdu $ confirmed_ResponsePDU $ confirmedServiceResponse ?$ fileDirectory) {
            event fileDirectoryResponse(
                c,
                direction,
                pdu $ confirmed_ResponsePDU $ invokeID,
                pdu $ confirmed_ResponsePDU $ confirmedServiceResponse $ fileDirectory
            );
        }

    # Confirmed 错误 PDU。
    } else if(pdu ?$ confirmed_ErrorPDU) {
        event confirmedErrorPDU_evt(
            c,
            direction,
            pdu $ confirmed_ErrorPDU $ invokeID,
            pdu $ confirmed_ErrorPDU,
            pdu_seq
        );
    # Reject PDU：没有 invokeID 缓存可配对，直接输出到通用错误日志。
    } else if(pdu ?$ rejectPDU) {
        event RejectPDU_evt(
            c,
            direction,
            pdu $ rejectPDU,
            pdu_seq
        );
    # Cancel / Conclude 错误：写入通用错误日志。
    } else if(pdu ?$ cancel_ErrorPDU) {
        event CancelErrorPDU_evt(
            c,
            direction,
            pdu $ cancel_ErrorPDU,
            pdu_seq
        );
    } else if(pdu ?$ conclude_ErrorPDU) {
        event ConcludeErrorPDU_evt(
            c,
            direction,
            pdu $ conclude_ErrorPDU,
            pdu_seq
        );
    # Unconfirmed PDU 中的 informationReport（无 invokeID；其他 unconfirmed 服务未实现）。
    } else if(pdu ?$ unconfirmed_PDU && pdu$unconfirmed_PDU$unconfirmedService?$informationReport) {
        event informationReport_evt(
            c,
            direction,
            pdu $ unconfirmed_PDU $ unconfirmedService $ informationReport,
            pdu_seq
        );
    }

    if (pdu?$confirmed_ResponsePDU || pdu?$confirmed_ErrorPDU)
        event retire_call(c, direction, metadata);
}

# =====================================================================
# 将 InformationReport PDU 映射为 VariableReport / VariableListReport 等事件。
# =====================================================================
event informationReport_evt(c: connection, direction: string, pdu: InformationReport, pdu_seq: count) {
    local name: ObjectName;
    for(i in pdu $ listOfAccessResult) {
        if(pdu $ variableAccessSpecification ?$ listOfVariable) {
            name = pdu $ variableAccessSpecification $ listOfVariable[i] $ variableSpecification $ name;
            if(pdu $ listOfAccessResult[i] ?$ success) {
                event VariableReport(c, direction, name, pdu $ listOfAccessResult[i] $ success, pdu_seq);
            } else {
                event VariableReportError(c, direction, name, pdu $ listOfAccessResult[i] $ failure, pdu_seq);
            }
        } else {
            name = pdu $ variableAccessSpecification $ variableListName;
            if(pdu $ listOfAccessResult[i] ?$ success) {
                event VariableListReport(c, direction, name, i, pdu $ listOfAccessResult[i] $ success, pdu_seq);
            } else {
                event VariableListReportError(c, direction, name, i, pdu $ listOfAccessResult[i] $ failure, pdu_seq);
            }
        }
    }
}

# 配对处理器依赖上面导出的事件，因此等事件声明和 mms_pdu 分发器可见后再加载。
@load ./pairing
