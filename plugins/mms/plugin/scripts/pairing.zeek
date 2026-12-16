module mms;

type PendingCall: record {
    service: string;
    choice: ConfirmedServiceRequest;
    pdu_seq: count;
    ts: time;
    outstanding: count &default=1;
    overlapping_services: table[string] of count &optional;
};

redef record connection += {
    mms_pending_calls: table[string, int] of PendingCall &optional;
};

global project_confirmed_pdu: event(c: connection, direction: string, pdu: MMSpdu,
                                    pdu_seq: count, metadata: ServiceMetadata,
                                    choice: ConfirmedServiceRequest);

# 只通知需要等待终结报文的文件操作。缺目标路径的 ObtainFile 没有请求体。
global unresolved_file_request: event(c: connection, direction: string, invokeID: int,
                                      choice: ConfirmedServiceRequest, pdu_seq: count, ts: time);

function needs_file_result(choice: ConfirmedServiceRequest): bool {
    return choice?$fileDirectory || choice?$fileDelete || choice?$obtainFile;
}

function notify_unresolved_file(c: connection, direction: string, invokeID: int, call: PendingCall) {
    if (needs_file_result(call$choice))
        event unresolved_file_request(c, direction, invokeID, call$choice, call$pdu_seq, call$ts);
}

const read_result_limit: count = 256;
const file_pdu_services: set[string] = {
    "file_open", "file_read", "file_close", "file_directory",
    "obtain_file", "file_rename", "file_delete",
};

# 缓存按连接、请求方向和 invokeID 隔离。重叠使用同号时，相关
# 终结报文都不能信任缓存的业务字段，直至该号的未完成调用耗尽。
function remember_call(c: connection, direction: string, invokeID: int, service: string,
                       choice: ConfirmedServiceRequest, pdu_seq: count, ts: time) {
    local call: PendingCall = [$service=service, $choice=choice, $pdu_seq=pdu_seq, $ts=ts];
    if (!c?$mms_pending_calls)
        c$mms_pending_calls = table();

    if ([direction, invokeID] in c$mms_pending_calls) {
        local previous = c$mms_pending_calls[direction, invokeID];
        if (!previous?$overlapping_services) {
            # 首次重叠时结清原请求，此后只通知新加入的请求。
            notify_unresolved_file(c, direction, invokeID, previous);
            local services: table[string] of count = { [previous$service] = 1 } &default=0;
            previous$overlapping_services = services;
        }
        notify_unresolved_file(c, direction, invokeID, call);
        ++previous$overlapping_services[service];
        ++previous$outstanding;
        return;
    }

    c$mms_pending_calls[direction, invokeID] = call;
}

# Capture the association before retiring the slot. Queued projections own
# their request choice and do not consult the pending table.
function complete_call(c: connection, direction: string, metadata: ServiceMetadata,
                       invoke_only: bool, ts: time): ConfirmedServiceRequest {
    local choice: ConfirmedServiceRequest;
    local origin = direction == "orig_to_resp" ? "resp_to_orig" : "orig_to_resp";
    local invokeID = metadata$invoke_id;
    metadata$call_status = "unmatched";
    if (!c?$mms_pending_calls || [origin, invokeID] !in c$mms_pending_calls)
        return choice;

    local call = c$mms_pending_calls[origin, invokeID];
    # 缺少服务字段时仅报告已有的歧义，不取出请求，也不减少待处理计数。
    if (invoke_only) {
        if (call?$overlapping_services)
            metadata$call_status = "ambiguous";
        return choice;
    }

    local response = metadata$pdu_type == "confirmed_response";
    local service = metadata$service;
    if (call?$overlapping_services) {
        # An error retires one call without identifying its service, so
        # these counts bound how many calls each service could still have.
        if (response) {
            if (call$overlapping_services[service] == 0)
                return choice;
            --call$overlapping_services[service];
        }
        metadata$call_status = "ambiguous";
    }
    else {
        if (response && call$service != service)
            return choice;
        metadata$call_status = "matched";
        metadata$request_pdu_seq = call$pdu_seq;
        if (needs_file_result(call$choice)) {
            metadata$pdu_ts = ts;
            metadata$request_ts = call$ts;
        }
        if (call$service != "unknown")
            metadata$request_service = call$service;
        choice = call$choice;
    }

    if (call$outstanding > 1)
        --call$outstanding;
    else
        delete c$mms_pending_calls[origin, invokeID];
    return choice;
}

function publish_pdu(c: connection, direction: string, pdu: MMSpdu, pdu_seq: count, ts: time,
                     metadata: ServiceMetadata, choice: ConfirmedServiceRequest) {
    if (pdu?$confirmed_RequestPDU) {
        local request = pdu$confirmed_RequestPDU$confirmedServiceRequest;
        if (log_pdu) {
            if (metadata$service in file_pdu_services)
                metadata$file_request = request;
            if (request?$read)
                metadata$read_request = request$read;
            else if (request?$readJournal)
                metadata$read_journal_request = request$readJournal;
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
    else if (pdu?$confirmed_ResponsePDU) {
        if (pdu?$name_list_response)
            metadata$name_list_response = pdu$name_list_response;
        local response = pdu$confirmed_ResponsePDU$confirmedServiceResponse;
        if (log_pdu && response?$readJournal)
            metadata$read_journal_response = response$readJournal;
        if (log_pdu && metadata$service in file_pdu_services)
            metadata$file_response = response;
        if (pdu?$var_attributes_response) {
            metadata$var_attributes_response = pdu$var_attributes_response;
            if (choice?$getVariableAccessAttributes)
                metadata$var_attributes_request = choice$getVariableAccessAttributes;
            if (response?$getVariableAccessAttributes) {
                response$getVariableAccessAttributes$has_pdu_projection = T;
                metadata$var_attributes_decoded = response$getVariableAccessAttributes;
            }
        }
        if (log_pdu && response?$getNamedVariableListAttributes)
            metadata$varlist_response = response$getNamedVariableListAttributes;
        if (pdu?$varlist_deletable_without_members) {
            metadata$varlist_deletable_without_members = pdu$varlist_deletable_without_members;
            if (choice?$getNamedVariableListAttributes)
                metadata$varlist_request = choice$getNamedVariableListAttributes;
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

function process_pdu(c: connection, direction: string, pdu: MMSpdu, pdu_seq: count,
                     ts: time, metadata: ServiceMetadata) {
    local choice: ConfirmedServiceRequest;
    local invoke_only = pdu?$invoke_id_only_response && pdu$invoke_id_only_response;
    if (metadata$pdu_type == "confirmed_request")
        remember_call(c, direction, metadata$invoke_id, metadata$service,
                      pdu$confirmed_RequestPDU$confirmedServiceRequest, pdu_seq, ts);
    else if (metadata$pdu_type == "confirmed_response" || metadata$pdu_type == "confirmed_error")
        choice = complete_call(c, direction, metadata, invoke_only, ts);

    if (log_pdu || pdu?$var_attributes_response)
        publish_pdu(c, direction, pdu, pdu_seq, ts, metadata, choice);
    if (invoke_only)
        return;
    if (metadata?$call_status || (metadata$pdu_type == "confirmed_request" && metadata$service == "file_read"))
        event project_confirmed_pdu(c, direction, pdu, pdu_seq, metadata, choice);
}

event connection_state_remove(c: connection) {
    if (!c?$mms_pending_calls)
        return;

    for ([direction, invokeID], call in c$mms_pending_calls)
        if (!call?$overlapping_services)
            notify_unresolved_file(c, direction, invokeID, call);
    delete c$mms_pending_calls;
}

# 将 Read_Request PDU 映射为一个或多个 VariableReadRequest / VariableListReadRequest 事件。
event readRequest(c: connection, direction: string, invokeID: int, pdu: Read_Request, pdu_seq: count) {
    if(pdu$variableAccessSpecificatn?$listOfVariable) {
        for(i in pdu$variableAccessSpecificatn$listOfVariable)
            event VariableReadRequest(c, direction, invokeID, pdu$variableAccessSpecificatn$listOfVariable[i]$variableSpecification$name, pdu_seq);
    }

    if(pdu$variableAccessSpecificatn?$variableListName)
        event VariableListReadRequest(c, direction, invokeID, pdu$variableAccessSpecificatn$variableListName, pdu_seq);
}

# 将 Read_Response PDU 映射为一个或多个读响应或读错误事件。
function project_read_response(c: connection, direction: string, invokeID: int, pdu: Read_Response, pdu_seq: count,
                               choice: ConfirmedServiceRequest) {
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
function project_write_response(c: connection, direction: string, invokeID: int, pdu: Write_Response, pdu_seq: count,
                               choice: ConfirmedServiceRequest) {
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

# 独立错误没有服务标签。可信的反向请求提供业务对象和服务归属。
function project_confirmed_error(c: connection, direction: string, invokeID: int, pdu: Confirmed_ErrorPDU, pdu_seq: count,
                                 choice: ConfirmedServiceRequest, request_matched: bool) {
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

event readResponse(c: connection, direction: string, invokeID: int, pdu: Read_Response, pdu_seq: count) {
    if (pdu?$variableAccessSpecificatn) {
        local empty: ConfirmedServiceRequest;
        project_read_response(c, direction, invokeID, pdu, pdu_seq, empty);
    }
}

event project_confirmed_pdu(c: connection, direction: string, pdu: MMSpdu, pdu_seq: count,
                            metadata: ServiceMetadata, choice: ConfirmedServiceRequest) {
    local invokeID = metadata$invoke_id;
    if (pdu?$confirmed_ResponsePDU) {
        local response = pdu$confirmed_ResponsePDU$confirmedServiceResponse;
        if (response?$read && !response$read?$variableAccessSpecificatn)
            project_read_response(c, direction, invokeID, response$read, pdu_seq, choice);
        else if (response?$write)
            project_write_response(c, direction, invokeID, response$write, pdu_seq, choice);
        else if (response?$getNameList && choice?$getNameList)
            event NameList(c, direction, invokeID, choice$getNameList, response$getNameList, pdu_seq);
        else if (response?$getVariableAccessAttributes && choice?$getVariableAccessAttributes)
            event VariableAccessAttributes(c, direction, invokeID, choice$getVariableAccessAttributes,
                                           response$getVariableAccessAttributes, pdu_seq);
        else if (response?$getNamedVariableListAttributes && choice?$getNamedVariableListAttributes)
            event NamedVariableListAttributes(c, direction, invokeID, choice$getNamedVariableListAttributes,
                                              response$getNamedVariableListAttributes, pdu_seq);
    }
    else if (pdu?$confirmed_ErrorPDU)
        project_confirmed_error(c, direction, invokeID, pdu$confirmed_ErrorPDU, pdu_seq, choice,
                                metadata$call_status == "matched");
}
