# @TEST-EXEC: mkdir disabled enabled json
# @TEST-EXEC: cd disabled && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" "$PACKAGE/var_access.zeek" %INPUT
# @TEST-EXEC: test ! -e disabled/mms_pdu.log
# @TEST-EXEC: ! grep -F pdu_seq disabled/mms_var_access.log
# @TEST-EXEC: cd enabled && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" "$PACKAGE/var_access.zeek" %INPUT mms::log_pdu=T
# @TEST-EXEC: zeek-cut uid pdu_seq direction pdu_type service invoke_id < enabled/mms_pdu.log > pdus
# @TEST-EXEC: printf 'C1\t1\torig_to_resp\tconfirmed_request\tidentify\t0\nC1\t2\tresp_to_orig\tunconfirmed\tunsolicited_status\t-\nC2\t1\torig_to_resp\tconfirmed_request\tidentify\t0\nC1\t3\torig_to_resp\tconfirmed_request\tread\t0\nC1\t4\torig_to_resp\tconfirmed_request\tread\t0\nC1\t5\tresp_to_orig\tunconfirmed\tinformation_report\t-\nC1\t6\tresp_to_orig\tconfirmed_response\tunknown\t0\n' > expected
# @TEST-EXEC: diff -u expected pdus
# @TEST-EXEC: zeek-cut uid pdu_seq operation object_path invoke_id < enabled/mms_var_access.log > variables
# @TEST-EXEC: printf 'C1\t3\tread_request\tvmd:first\t0\nC1\t3\tread_request\tvmd:second\t0\nC1\t4\tread_request\tvmd:second\t0\nC1\t4\tread_request\tvmd:first\t0\n' > expected
# @TEST-EXEC: diff -u expected variables
# @TEST-EXEC: zeek-cut uid pdu_seq operation listindex invoke_id < enabled/mms_varlist_access.log > reports
# @TEST-EXEC: printf 'C1\t5\treport\t0\t-\nC1\t5\treport\t1\t-\n' > expected
# @TEST-EXEC: diff -u expected reports
# @TEST-EXEC: cd json && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" "$PACKAGE/var_access.zeek" %INPUT mms::log_pdu=T mms::log_pdu_json=T
# @TEST-EXEC: jq -se 'map([.uid, .pdu_seq]) | length == (unique | length)' json/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.pdu_type == "unconfirmed")) | length == 2 and all(.[]; .direction == "resp_to_orig" and (has("invoke_id") | not))' json/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.service == "unknown")) | length == 1 and .[0].pdu_type == "confirmed_response" and .[0].direction == "resp_to_orig" and .[0].invoke_id == 0' json/mms_pdu.log

module mms;

function test_connection(uid: string): connection {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    return [$id=id, $orig=ep, $resp=ep, $start_time=network_time(), $duration=0sec,
            $service=set("mms"), $history="", $uid=uid];
}

function read_pdu(first: string, second: string): MMSpdu {
    local first_name: ObjectName = [$vmd_specific=first];
    local second_name: ObjectName = [$vmd_specific=second];
    local first_spec: VariableSpecification = [$name=first_name];
    local second_spec: VariableSpecification = [$name=second_name];
    local vars: vector of record {
        variableSpecification: VariableSpecification;
        alternateAccess: AlternateAccess &optional;
    };
    vars[0] = [$variableSpecification=first_spec];
    vars[1] = [$variableSpecification=second_spec];
    local read_body: Read_Request = [$specificationWithResult=F, $variableAccessSpecificatn=[$listOfVariable=vars]];
    local choice: ConfirmedServiceRequest = [$read=read_body];
    local request: Confirmed_RequestPDU = [$invokeID=0, $confirmedServiceRequest=choice];
    local pdu: MMSpdu = [$confirmed_RequestPDU=request];
    return pdu;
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
    event mms_pdu(first, T, read_pdu("first", "second"));
    event mms_pdu(first, T, read_pdu("second", "first"));

    local name: ObjectName = [$vmd_specific="report"];
    local data: Data = [$boolean=T];
    local item: AccessResult = [$success=data];
    local info: InformationReport = [$variableAccessSpecification=[$variableListName=name],
                                     $listOfAccessResult=vector(item, item)];
    local choice: UnconfirmedService = [$informationReport=info];
    local info_pdu: Unconfirmed_PDU = [$unconfirmedService=choice];
    event mms_pdu(first, F, [$unconfirmed_PDU=info_pdu]);

    local journal: ReadJournal_Response = [$listOfJournalEntry=vector(), $moreFollows=F];
    local response: Confirmed_ResponsePDU = [$invokeID=0, $confirmedServiceResponse=[$readJournal=journal]];
    event mms_pdu(first, F, [$confirmed_ResponsePDU=response]);
}
