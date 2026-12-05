module mms;

export {
    redef enum Log::ID += { LOG_PDU };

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
    };

    global log_mms_pdu: event(rec: PDURecord);
}

event zeek_init() &priority=5 {
    if (log_pdu)
        Log::create_stream(LOG_PDU, [$columns=PDURecord, $ev=log_mms_pdu, $path="mms_pdu"]);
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
    Log::write(LOG_PDU, rec);
}
