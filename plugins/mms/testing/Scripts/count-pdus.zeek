type ReplayMmsPdu: record {
    seq: count;
    ts: time;
    uid: string;
    orig_h: addr;
    orig_p: count;
    resp_h: addr;
    resp_p: count;
    is_orig: bool;
    pdu_type: string;
    service: string;
    invoke_id: int &optional;
};

global replay_mms_count: count = 0;
global replay_mms_pdus: file;

event zeek_init() {
    replay_mms_pdus = open("mms-pdus.jsonl");
    enable_raw_output(replay_mms_pdus);
}

event mms::mms_pdu(c: connection, is_orig: bool, apdu: mms::MMSpdu) {
    ++replay_mms_count;
    local metadata = mms::service_metadata(apdu);
    local row: ReplayMmsPdu = [
        $seq=replay_mms_count, $ts=network_time(), $uid=c$uid,
        $orig_h=c$id$orig_h, $orig_p=port_to_count(c$id$orig_p),
        $resp_h=c$id$resp_h, $resp_p=port_to_count(c$id$resp_p),
        $is_orig=is_orig, $pdu_type=metadata$pdu_type, $service=metadata$service
    ];
    if (metadata?$invoke_id)
        row$invoke_id = metadata$invoke_id;
    print replay_mms_pdus, to_json(row) + "\n";
}

event zeek_done() {
    close(replay_mms_pdus);
    print fmt("mms_pdu_count=%d", replay_mms_count);
}
