module mms;

@load ./pairing_state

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
        return;
    }

    c$mms_pending_calls[direction, invokeID] = [$service=service, $choice=choice, $pdu_seq=pdu_seq];
}

function request_direction(direction: string): string {
    return direction == "orig_to_resp" ? "resp_to_orig" : "orig_to_resp";
}

function take_call(c: connection, direction: string, invokeID: int,
                   service: string): ConfirmedServiceRequest {
    local empty: ConfirmedServiceRequest;
    local origin = request_direction(direction);
    if (!c?$mms_pending_calls || [origin, invokeID] !in c$mms_pending_calls)
        return empty;

    local call = c$mms_pending_calls[origin, invokeID];
    if (!call$ambiguous && service != "" && call$service != service)
        return empty;

    if (call$outstanding > 1)
        --call$outstanding;
    else
        delete c$mms_pending_calls[origin, invokeID];

    return call$ambiguous ? empty : call$choice;
}

event connection_state_remove(c: connection) {
    if (c?$mms_pending_calls)
        delete c$mms_pending_calls;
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
    local choice = take_call(c, direction, invokeID, "read");
    if (!pdu?$variableAccessSpecificatn && !choice?$read)
        return;

    local vas = choice?$read && !choice$read$specificationWithResult
        ? choice$read$variableAccessSpecificatn
        : pdu?$variableAccessSpecificatn
            ? pdu$variableAccessSpecificatn
            : choice$read$variableAccessSpecificatn;
    local name: ObjectName;

    for(i in pdu$listOfAccessResult) {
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
        for(i in pdu$variableAccessSpecificatn$listOfVariable)
            event VariableWriteRequest(
                c,
                direction,
                invokeID,
                pdu$variableAccessSpecificatn$listOfVariable[i]$variableSpecification$name,
                pdu$listOfData[i],
                pdu_seq
            );
    }

    if(pdu$variableAccessSpecificatn?$variableListName)
        event VariableListWriteRequest(
            c,
            direction,
            invokeID,
            pdu$variableAccessSpecificatn$variableListName,
            pdu$listOfData[0],
            pdu_seq
        );
}

# 将 Write_Response PDU 映射为一个或多个写响应或写错误事件。
event writeResponse(c: connection, direction: string, invokeID: int, pdu: Write_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "write");
    if (!choice?$write)
        return;

    local request = choice$write;
    local name: ObjectName;
    for(i in pdu) {
        if(request$variableAccessSpecificatn?$listOfVariable) {
            if (i !in request$variableAccessSpecificatn$listOfVariable || i !in request$listOfData)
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

event getNameListRequest(c: connection, direction: string, invokeID: int, pdu: GetNameList_Request) {
    remember_call(c, direction, invokeID, "get_name_list", [$getNameList=pdu]);
}

event getNameListResponse(c: connection, direction: string, invokeID: int, pdu: GetNameList_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "get_name_list");
    if (choice?$getNameList)
        event NameList(c, direction, invokeID, choice$getNameList, pdu, pdu_seq);
}

event getVariableAccessAttributesRequest(c: connection, direction: string, invokeID: int, pdu: GetVariableAccessAttributes_Request) {
    remember_call(c, direction, invokeID, "get_variable_access_attributes", [$getVariableAccessAttributes=pdu]);
}

event getVariableAccessAttributesResponse(c: connection, direction: string, invokeID: int, pdu: GetVariableAccessAttributes_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "get_variable_access_attributes");
    if (choice?$getVariableAccessAttributes)
        event VariableAccessAttributes(c, direction, invokeID, choice$getVariableAccessAttributes, pdu, pdu_seq);
}

event getNamedVariableListAttributesRequest(c: connection, direction: string, invokeID: int, pdu: GetNamedVariableListAttributes_Request) {
    remember_call(c, direction, invokeID, "get_named_variable_list_attributes", [$getNamedVariableListAttributes=pdu]);
}

event getNamedVariableListAttributesResponse(c: connection, direction: string, invokeID: int, pdu: GetNamedVariableListAttributes_Response, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "get_named_variable_list_attributes");
    if (choice?$getNamedVariableListAttributes)
        event NamedVariableListAttributes(c, direction, invokeID, choice$getNamedVariableListAttributes, pdu, pdu_seq);
}

event fileOpenRequest(c: connection, direction: string, invokeID: int, pdu: FileOpen_Request) {
    remember_call(c, direction, invokeID, "file_open", [$fileOpen=pdu]);
}

event fileCloseRequest(c: connection, direction: string, invokeID: int, pdu: FileClose_Request) {
    remember_call(c, direction, invokeID, "file_close", [$fileClose=pdu]);
}

# 独立错误没有服务标签。可信的反向请求提供业务对象和服务归属。
event confirmedErrorPDU_evt(c: connection, direction: string, invokeID: int, pdu: Confirmed_ErrorPDU, pdu_seq: count) {
    local choice = take_call(c, direction, invokeID, "");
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
            for(i in write_request$variableAccessSpecificatn$listOfVariable)
                event VariableWriteConfirmedError(c, direction, invokeID, write_request$variableAccessSpecificatn$listOfVariable[i]$variableSpecification$name, write_request$listOfData[i], pdu, pdu_seq);
        } else {
            event VariableListWriteConfirmedError(c, direction, invokeID, write_request$variableAccessSpecificatn$variableListName, 0, write_request$listOfData[0], pdu, pdu_seq);
        }
    } else if (choice?$getVariableAccessAttributes)
        event VariableAccessAttributesError(c, direction, invokeID, choice$getVariableAccessAttributes, pdu, pdu_seq);
    else if (choice?$getNameList)
        event NameListError(c, direction, invokeID, choice$getNameList, pdu, pdu_seq);
    else if (choice?$getNamedVariableListAttributes)
        event NamedVariableListAttributesError(c, direction, invokeID, choice$getNamedVariableListAttributes, pdu, pdu_seq);
    else
        event UnmatchedConfirmedError(c, direction, invokeID, pdu, pdu_seq);
}
