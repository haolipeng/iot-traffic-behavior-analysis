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
    Log::write(LOG_PDU, rec);
}
