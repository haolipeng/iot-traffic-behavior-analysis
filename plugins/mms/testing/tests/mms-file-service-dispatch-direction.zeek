# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" %INPUT > output
# @TEST-EXEC: btest-diff output

module mms;

event fileRenameRequest(c: connection, direction: string, invokeID: int, pdu: FileRename_Request) {
    print fmt(
        "file_rename_request=%s,%d,%s->%s",
        direction,
        invokeID,
        cat(pdu$currentFileName),
        cat(pdu$newFileName)
    );
}

event fileRenameResponse(c: connection, direction: string, invokeID: int, pdu: FileRename_Response) {
    print fmt("file_rename_response=%s,%d,%s", direction, invokeID, pdu ? "T" : "F");
}

event zeek_init() {
    local id: conn_id = [
        $orig_h=192.168.1.10,
        $orig_p=12000/tcp,
        $resp_h=192.168.1.20,
        $resp_p=102/tcp
    ];

    local ep: endpoint = [
        $size=0,
        $state=0,
        $flow_label=0
    ];

    local c: connection = [
        $id=id,
        $orig=ep,
        $resp=ep,
        $start_time=network_time(),
        $duration=0sec,
        $service=set("mms"),
        $history="",
        $uid="Cfiledispatch"
    ];

    local request: FileRename_Request = [
        $currentFileName=vector("cfg", "old.bin"),
        $newFileName=vector("cfg", "new.bin")
    ];
    local service_request: ConfirmedServiceRequest = [$fileRename=request];
    local confirmed_request: Confirmed_RequestPDU = [
        $invokeID=9101,
        $confirmedServiceRequest=service_request
    ];
    local request_pdu: MMSpdu = [
        $confirmed_RequestPDU=confirmed_request
    ];

    local service_response: ConfirmedServiceResponse = [$fileRename=T];
    local confirmed_response: Confirmed_ResponsePDU = [
        $invokeID=9101,
        $confirmedServiceResponse=service_response
    ];
    local response_pdu: MMSpdu = [
        $confirmed_ResponsePDU=confirmed_response
    ];

    # Deliberately invert business semantics and PDU flow to prove direction
    # comes from is_orig, not from request/response naming.
    event mms_pdu(c, F, request_pdu);
    event mms_pdu(c, T, response_pdu);
}
