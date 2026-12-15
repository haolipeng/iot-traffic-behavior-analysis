module mms;

type FileHandleLookup: record {
    path: string;
    matched: bool;
};

# Open 和 Close 在响应时处理，句柄归发出请求的一端。Read 直接使用请求方向。
function file_request_direction(response_direction: string): string {
    return response_direction == "orig_to_resp" ? "resp_to_orig" : "orig_to_resp";
}

function register_file_handle(c: connection, requester: string, handle: int, path: string) {
    if (!c?$mms_file_handles)
        c$mms_file_handles = table();

    c$mms_file_handles[requester, handle] = path;
}

function lookup_file_handle(c: connection, requester: string, handle: int): FileHandleLookup {
    if (!c?$mms_file_handles || [requester, handle] !in c$mms_file_handles)
        return [$path="", $matched=F];

    return [$path=c$mms_file_handles[requester, handle], $matched=T];
}

function release_file_handle(c: connection, requester: string, handle: int) {
    if (c?$mms_file_handles)
        delete c$mms_file_handles[requester, handle];
}

# 连接移除时，队列中可能还有已配对但尚未处理的文件操作。
global clear_file_handles: event(c: connection);

event clear_file_handles(c: connection) {
    if (c?$mms_file_handles)
        delete c$mms_file_handles;
}

event connection_state_remove(c: connection) {
    if (c$mms_pdu_seq > 0)
        event clear_file_handles(c);
}
