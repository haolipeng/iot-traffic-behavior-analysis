module mms;

@load ./pairing_state

const read_result_limit: count = 256;
const file_pdu_services: set[string] = {
    "file_open", "file_read", "file_close", "file_directory",
    "obtain_file", "file_rename", "file_delete",
};

# 缓存按连接、请求方向和 invokeID 隔离。重叠使用同号时，相关
# 终结报文都不能信任缓存的业务字段，直至该号的未完成调用耗尽。
function remember_call(c: connection, direction: string, invokeID: int, service: string,
                       choice: ConfirmedServiceRequest, pdu_seq: count &default=0) {
    if (!c?$mms_pending_calls)
        c$mms_pending_calls = table();

    if ([direction, invokeID] in c$mms_pending_calls) {
        local previous = c$mms_pending_calls[direction, invokeID];
        if (pdu_seq > 0 && pdu_seq == previous$pdu_seq)
            return;
        ++previous$outstanding;
        previous$ambiguous = T;
        previous$pdu_seq = pdu_seq;
        return;
    }

    c$mms_pending_calls[direction, invokeID] = [$service=service, $choice=choice, $pdu_seq=pdu_seq];
}

function request_direction(direction: string): string {
    return direction == "orig_to_resp" ? "resp_to_orig" : "orig_to_resp";
}

function find_call(c: connection, direction: string, invokeID: int, service: string): PendingCall {
    local empty: ConfirmedServiceRequest;
    local unmatched: PendingCall = [$service="", $choice=empty, $outstanding=0];
    local origin = request_direction(direction);
    if (!c?$mms_pending_calls || [origin, invokeID] !in c$mms_pending_calls)
        return unmatched;

    local call = c$mms_pending_calls[origin, invokeID];
    if (!call$ambiguous && service != "" && call$service != service)
        return unmatched;
    return call;
}

function take_call(c: connection, direction: string, invokeID: int,
                   service: string, consume: bool): ConfirmedServiceRequest {
    local call = find_call(c, direction, invokeID, service);
    if (consume && call$outstanding > 0) {
        if (call$outstanding > 1)
            --call$outstanding;
        else
            delete c$mms_pending_calls[request_direction(direction), invokeID];
    }

    local empty: ConfirmedServiceRequest;
    return call$ambiguous ? empty : call$choice;
}

event observe_call(c: connection, direction: string, pdu: MMSpdu, pdu_seq: count, ts: time,
                   metadata: ServiceMetadata) {
    if (pdu?$confirmed_RequestPDU) {
        local request = pdu$confirmed_RequestPDU$confirmedServiceRequest;
        remember_call(c, direction, metadata$invoke_id, metadata$service,
                      request, pdu_seq);
        if (log_pdu) {
            if (metadata$service in file_pdu_services)
                metadata$file_request = request;
            if (request?$read)
                metadata$read_request = request$read;
            else if (request?$write)
                metadata$write_request = request$write;
            else if (request?$getNameList)
                metadata$name_list_request = request$getNameList;
            else if (request?$getVariableAccessAttributes)
                metadata$var_attributes_observed_request = request$getVariableAccessAttributes;
            else if (request?$getNamedVariableListAttributes)
                metadata$varlist_observed_request = request$getNamedVariableListAttributes;
            else if (request?$initiateDownloadSequence) {
                local initiation = request$initiateDownloadSequence;
                if (|initiation$listOfCapabilities| <= 64) {
                    metadata$domain_name = initiation$domainName;
                    metadata$domain_capabilities = initiation$listOfCapabilities;
                    metadata$domain_sharable = initiation$sharable;
                }
            }
            else if (request?$downloadSegment && |request$downloadSegment| > 0)
                metadata$domain_name = request$downloadSegment;
            else if (request?$terminateDownloadSequence && !request$terminateDownloadSequence?$discard)
                metadata$domain_name = request$terminateDownloadSequence$domainName;
        }
    }
    else if (pdu?$confirmed_ResponsePDU || pdu?$confirmed_ErrorPDU) {
        local service = pdu?$confirmed_ErrorPDU ? "" : metadata$service;
        local call = find_call(c, direction, metadata$invoke_id, service);
        metadata$call_status = call$ambiguous ? "ambiguous" : call$outstanding == 0 ? "unmatched" : "matched";
        if (metadata$call_status == "matched") {
            if (call$pdu_seq > 0)
                metadata$request_pdu_seq = call$pdu_seq;
            if (call$service != "unknown")
                metadata$request_service = call$service;
        }
        if (pdu?$confirmed_ResponsePDU) {
            if (pdu?$name_list_response)
                metadata$name_list_response = pdu$name_list_response;
            local response = pdu$confirmed_ResponsePDU$confirmedServiceResponse;
            if (log_pdu && metadata$service in file_pdu_services)
                metadata$file_response = response;
            if (pdu?$var_attributes_response) {
                metadata$var_attributes_response = pdu$var_attributes_response;
                if (metadata$call_status == "matched" && call$choice?$getVariableAccessAttributes)
                    metadata$var_attributes_request = call$choice$getVariableAccessAttributes;
                if (response?$getVariableAccessAttributes)
                    metadata$var_attributes_decoded = response$getVariableAccessAttributes;
            }
            if (log_pdu && response?$getNamedVariableListAttributes)
                metadata$varlist_response = response$getNamedVariableListAttributes;
            if (pdu?$varlist_deletable_without_members) {
                metadata$varlist_deletable_without_members = pdu$varlist_deletable_without_members;
                if (metadata$call_status == "matched" && call$choice?$getNamedVariableListAttributes)
                    metadata$varlist_request = call$choice$getNamedVariableListAttributes;
            }
            if (response?$read) {
                if (log_pdu)
                    metadata$read_response = response$read;
                local count_seen = |response$read$listOfAccessResult|;
                metadata$truncated = count_seen > read_result_limit;
                metadata$result_count = metadata$truncated ? read_result_limit : count_seen;
                if (metadata$truncated) {
                    # Suricata Read stops at the limit without counting the remainder.
                    metadata$original_count = read_result_limit;
                    metadata$truncation_reason = "access_result_limit";
                }
            }
            else if (log_pdu && response?$downloadSegment && response$downloadSegment$loadData?$non_coded) {
                metadata$domain_data_length = |response$downloadSegment$loadData$non_coded|;
                metadata$domain_more_follows = response$downloadSegment$moreFollows;
            }
            else if (response?$write) {
                metadata$write_response = response$write;
                metadata$result_count = |response$write|;
                if (metadata$call_status != "matched") {
                    local statuses: vector of string;
                    for (i in response$write) {
                        local result = response$write[i];
                        statuses[i] = result?$failure ? cat(result$failure) :
                                      result?$success && result$success ? "success" : "unknown";
                    }
                    metadata$result_statuses = statuses;
                }
            }
        }
    }

    if (log_pdu && pdu?$unconfirmed_PDU && pdu$unconfirmed_PDU$unconfirmedService?$informationReport)
        metadata$information_report = pdu$unconfirmed_PDU$unconfirmedService$informationReport;

    if (pdu?$obtain_source_server)
        metadata$obtain_source_server = pdu$obtain_source_server;
    if (pdu?$report_unsupported_access)
        metadata$report_unsupported_access = pdu$report_unsupported_access;
    if (pdu?$initiate_services_supported)
        metadata$initiate_services_supported = pdu$initiate_services_supported;
    if (log_pdu || metadata?$var_attributes_response)
        event pdu_decoded(c, direction, pdu_seq, ts, metadata);
}

event retire_call(c: connection, direction: string, metadata: ServiceMetadata) {
    if (metadata$pdu_type == "confirmed_response" || metadata$pdu_type == "confirmed_error")
        take_call(c, direction, metadata$invoke_id, metadata$pdu_type == "confirmed_error" ? "" : metadata$service);
}

global clear_pending_calls: event(c: connection);

event clear_pending_calls(c: connection) {
    if (c?$mms_pending_calls)
        delete c$mms_pending_calls;
}

event connection_state_remove(c: connection) {
    if (c?$mms_pending_calls || c$mms_pdu_seq > 0)
        event clear_pending_calls(c);
}

# 将 Read_Request PDU 映射为一个或多个 VariableReadRequest / VariableListReadRequest 事件。
event readRequest(c: connection, direction: string, invokeID: int, pdu: Read_Request, pdu_seq: count) {
    remember_call(c, direction, invokeID, "read", [$read=pdu], pdu_seq);

    if(pdu$variableAccessSpecificatn?$listOfVariable) {
        for(i in pdu$variableAccessSpecificatn$listOfVariable)
            event VariableReadRequest(c, direction, invokeID, pdu$variableAccessSpecificatn$listOfVariable[i]$variableSpecification$name, pdu_seq);
    }

    if(pdu$variableAccessSpecificatn?$variableListName)
        event VariableListReadRequest(c, direction, invokeID, pdu$variableAccessSpecificatn$variableListName, pdu_seq);
}

# 将 Read_Response PDU 映射为一个或多个读响应或读错误事件。
event readResponse(c: connection, direction: string, invokeID: int, pdu: Read_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "read", pdu_seq == 0);
    if (!pdu?$variableAccessSpecificatn && !choice?$read)
        return;

    local vas = pdu?$variableAccessSpecificatn
        ? pdu$variableAccessSpecificatn
        : choice$read$variableAccessSpecificatn;
    local name: ObjectName;

    for(i in pdu$listOfAccessResult) {
        if (log_pdu && i >= read_result_limit)
            break;
        if(vas?$listOfVariable) {
            if (i !in vas$listOfVariable)
                next;
            name = vas$listOfVariable[i]$variableSpecification$name;
            if(pdu$listOfAccessResult[i]?$success)
                event VariableReadResponse(c, direction, invokeID, name, pdu$listOfAccessResult[i]$success, pdu_seq);
            else
                event VariableReadResponseError(c, direction, invokeID, name, pdu$listOfAccessResult[i]$failure, pdu_seq);
        } else if (vas?$variableListName) {
            name = vas$variableListName;
            if(pdu$listOfAccessResult[i]?$success)
                event VariableListReadResponse(c, direction, invokeID, name, i, pdu$listOfAccessResult[i]$success, pdu_seq);
            else
                event VariableListReadResponseError(c, direction, invokeID, name, i, pdu$listOfAccessResult[i]$failure, pdu_seq);
        }
    }
}

# 将 Write_Request PDU 映射为一个或多个 VariableWriteRequest / VariableListWriteRequest 事件。
event writeRequest(c: connection, direction: string, invokeID: int, pdu: Write_Request, pdu_seq: count) {
    remember_call(c, direction, invokeID, "write", [$write=pdu], pdu_seq);

    if(pdu$variableAccessSpecificatn?$listOfVariable) {
        for(i in pdu$variableAccessSpecificatn$listOfVariable) {
            if (i !in pdu$listOfData ||
                !pdu$variableAccessSpecificatn$listOfVariable[i]$variableSpecification?$name)
                next;
            event VariableWriteRequest(
                c,
                direction,
                invokeID,
                pdu$variableAccessSpecificatn$listOfVariable[i]$variableSpecification$name,
                pdu$listOfData[i],
                pdu_seq
            );
        }
    }

    if (pdu$variableAccessSpecificatn?$variableListName) {
        local listname = pdu$variableAccessSpecificatn$variableListName;
        if (log_pdu) {
            for (i in pdu$listOfData) {
                if (i >= write_item_limit)
                    break;
                event VariableListWriteRequest(c, direction, invokeID, listname, pdu$listOfData[i], pdu_seq, i);
            }
        } else if (0 in pdu$listOfData)
            event VariableListWriteRequest(c, direction, invokeID, listname, pdu$listOfData[0], pdu_seq);
    }
}

# 将 Write_Response PDU 映射为一个或多个写响应或写错误事件。
event writeResponse(c: connection, direction: string, invokeID: int, pdu: Write_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "write", pdu_seq == 0);
    if (!choice?$write)
        return;

    local request = choice$write;
    local name: ObjectName;
    for(i in pdu) {
        if(request$variableAccessSpecificatn?$listOfVariable) {
            if (i !in request$variableAccessSpecificatn$listOfVariable || i !in request$listOfData ||
                !request$variableAccessSpecificatn$listOfVariable[i]$variableSpecification?$name)
                next;
            name = request$variableAccessSpecificatn$listOfVariable[i]$variableSpecification$name;
            if(pdu[i]?$success)
                event VariableWriteResponse(c, direction, invokeID, name, request$listOfData[i], pdu_seq);
            else
                event VariableWriteResponseError(c, direction, invokeID, name, request$listOfData[i], pdu[i]$failure, pdu_seq);
        } else if (request$variableAccessSpecificatn?$variableListName && i in request$listOfData) {
            name = request$variableAccessSpecificatn$variableListName;
            if(pdu[i]?$success)
                event VariableListWriteResponse(c, direction, invokeID, name, i, request$listOfData[i], pdu_seq);
            else
                event VariableListWriteResponseError(c, direction, invokeID, name, i, request$listOfData[i], pdu[i]$failure, pdu_seq);
        }
    }
}

# 配对类服务按请求方向缓存，仅关联同服务的反向响应。

event getNameListRequest(c: connection, direction: string, invokeID: int, pdu: GetNameList_Request, pdu_seq: count) {
    remember_call(c, direction, invokeID, "get_name_list", [$getNameList=pdu], pdu_seq);
}

event getNameListResponse(c: connection, direction: string, invokeID: int, pdu: GetNameList_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "get_name_list", pdu_seq == 0);
    if (choice?$getNameList)
        event NameList(c, direction, invokeID, choice$getNameList, pdu, pdu_seq);
}

event getVariableAccessAttributesRequest(c: connection, direction: string, invokeID: int, pdu: GetVariableAccessAttributes_Request, pdu_seq: count) {
    remember_call(c, direction, invokeID, "get_variable_access_attributes", [$getVariableAccessAttributes=pdu], pdu_seq);
}

event getVariableAccessAttributesResponse(c: connection, direction: string, invokeID: int, pdu: GetVariableAccessAttributes_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "get_variable_access_attributes", pdu_seq == 0);
    if (choice?$getVariableAccessAttributes)
        event VariableAccessAttributes(c, direction, invokeID, choice$getVariableAccessAttributes, pdu, pdu_seq);
}

event getNamedVariableListAttributesRequest(c: connection, direction: string, invokeID: int, pdu: GetNamedVariableListAttributes_Request, pdu_seq: count) {
    remember_call(c, direction, invokeID, "get_named_variable_list_attributes", [$getNamedVariableListAttributes=pdu], pdu_seq);
}

event getNamedVariableListAttributesResponse(c: connection, direction: string, invokeID: int, pdu: GetNamedVariableListAttributes_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "get_named_variable_list_attributes", pdu_seq == 0);
    if (choice?$getNamedVariableListAttributes)
        event NamedVariableListAttributes(c, direction, invokeID, choice$getNamedVariableListAttributes, pdu, pdu_seq);
}

event fileOpenRequest(c: connection, direction: string, invokeID: int, pdu: FileOpen_Request, pdu_seq: count) {
    remember_call(c, direction, invokeID, "file_open", [$fileOpen=pdu], pdu_seq);
}

event fileCloseRequest(c: connection, direction: string, invokeID: int, pdu: FileClose_Request, pdu_seq: count) {
    remember_call(c, direction, invokeID, "file_close", [$fileClose=pdu], pdu_seq);
}

# 独立错误没有服务标签。可信的反向请求提供业务对象和服务归属。
event confirmedErrorPDU_evt(c: connection, direction: string, invokeID: int, pdu: Confirmed_ErrorPDU, pdu_seq: count) {
    local call = find_call(c, direction, invokeID, "");
    local request_matched = call$outstanding > 0 && !call$ambiguous;
    local choice = take_call(c, direction, invokeID, "", pdu_seq == 0);
    if (choice?$read) {
        local read_request = choice$read;
        if(read_request$variableAccessSpecificatn?$listOfVariable) {
            for(i in read_request$variableAccessSpecificatn$listOfVariable)
                event VariableReadConfirmedError(c, direction, invokeID, read_request$variableAccessSpecificatn$listOfVariable[i]$variableSpecification$name, pdu, pdu_seq);
        } else {
            event VariableListReadConfirmedError(c, direction, invokeID, read_request$variableAccessSpecificatn$variableListName, 0, pdu, pdu_seq);
        }
    } else if (choice?$write) {
        local write_request = choice$write;
        if(write_request$variableAccessSpecificatn?$listOfVariable) {
            for(i in write_request$variableAccessSpecificatn$listOfVariable) {
                if (i !in write_request$listOfData ||
                    !write_request$variableAccessSpecificatn$listOfVariable[i]$variableSpecification?$name)
                    next;
                event VariableWriteConfirmedError(c, direction, invokeID, write_request$variableAccessSpecificatn$listOfVariable[i]$variableSpecification$name, write_request$listOfData[i], pdu, pdu_seq);
            }
        } else if (write_request$variableAccessSpecificatn?$variableListName && 0 in write_request$listOfData) {
            event VariableListWriteConfirmedError(c, direction, invokeID, write_request$variableAccessSpecificatn$variableListName, 0, write_request$listOfData[0], pdu, pdu_seq);
        } else {
            event UnmatchedConfirmedError(c, direction, invokeID, pdu, pdu_seq, request_matched);
        }
    } else if (choice?$getVariableAccessAttributes)
        event VariableAccessAttributesError(c, direction, invokeID, choice$getVariableAccessAttributes, pdu, pdu_seq);
    else if (choice?$getNameList)
        event NameListError(c, direction, invokeID, choice$getNameList, pdu, pdu_seq);
    else if (choice?$getNamedVariableListAttributes)
        event NamedVariableListAttributesError(c, direction, invokeID, choice$getNamedVariableListAttributes, pdu, pdu_seq);
    else
        event UnmatchedConfirmedError(c, direction, invokeID, pdu, pdu_seq, request_matched);
}
