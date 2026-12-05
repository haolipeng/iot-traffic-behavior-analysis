# @TEST-EXEC: mkdir disabled enabled
# @TEST-EXEC: cd disabled && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" %INPUT
# @TEST-EXEC: test ! -e disabled/mms_pdu.log
# @TEST-EXEC: cd enabled && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=T
# @TEST-EXEC: zeek-cut uid pdu_seq direction pdu_type service invoke_id < enabled/mms_pdu.log > pdus
# @TEST-EXEC: printf 'C1\t1\torig_to_resp\tconfirmed_request\tidentify\t0\nC1\t2\tresp_to_orig\tunconfirmed\tunsolicited_status\t-\nC2\t1\torig_to_resp\tconfirmed_request\tidentify\t0\nC1\t3\torig_to_resp\tconfirmed_request\tidentify\t0\n' > expected
# @TEST-EXEC: diff -u expected pdus

module mms;

function test_connection(uid: string): connection {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    return [$id=id, $orig=ep, $resp=ep, $start_time=network_time(), $duration=0sec,
            $service=set("mms"), $history="", $uid=uid];
}

event zeek_init() {
    local first = test_connection("C1");
    local second = test_connection("C2");
    local request: Confirmed_RequestPDU = [$invokeID=0, $confirmedServiceRequest=[$identify=T]];
    local pdu: MMSpdu = [$confirmed_RequestPDU=request];
    event mms_pdu(first, T, pdu);
    local report: Unconfirmed_PDU;
    # The unconfirmed CHOICE is present, with no invokeID.
    local status_body: Status_Response = [$vmdLogicalStatus=state_changes_allowed,
                                    $vmdPhysicalStatus=operational];
    report = [$unconfirmedService=[$unsolicitedStatus=status_body]];
    event mms_pdu(first, F, [$unconfirmed_PDU=report]);
    event mms_pdu(second, T, pdu);
    event mms_pdu(first, T, pdu);
}
