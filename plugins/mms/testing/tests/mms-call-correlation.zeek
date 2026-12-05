# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/var_access.zeek" "$PACKAGE/error.zeek" %INPUT
# @TEST-EXEC: zeek-cut uid variable invoke_id operation < mms_var_access.log | awk '$4=="read" {print $1,$2,$3}' > matches
# @TEST-EXEC: printf 'C1 forward 7\nC1 reverse 7\nC2 other 7\nC1 reused 7\nC1 after_overlap 9\n' > expected
# @TEST-EXEC: diff -u expected matches
# @TEST-EXEC: zeek-cut uid direction invoke_id < mms_error.log > errors
# @TEST-EXEC: printf 'C1\tresp_to_orig\t7\nC1\tresp_to_orig\t9\nC1\tresp_to_orig\t9\nC3\tresp_to_orig\t7\n' > expected
# @TEST-EXEC: diff -u expected errors

module mms;

function test_connection(uid: string): connection {
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    return [$id=id, $orig=ep, $resp=ep, $start_time=network_time(), $duration=0sec,
            $service=set("mms"), $history="", $uid=uid];
}

function read_named(name: string): Read_Request {
    local item: ObjectName = [$vmd_specific=name];
    local spec: VariableSpecification = [$name=item];
    local members: vector of record {
        variableSpecification: VariableSpecification;
        alternateAccess: AlternateAccess &optional;
    };
    members[0] = [$variableSpecification=spec];
    return [$specificationWithResult=F, $variableAccessSpecificatn=[$listOfVariable=members]];
}

function call_error(id: int): Confirmed_ErrorPDU {
    return [$invokeID=id, $serviceError=[$errorClass=[$access=ServiceError_object_non_existent]]];
}

event zeek_init() {
    local c = test_connection("C1");
    local other = test_connection("C2");
    event readRequest(c, "orig_to_resp", 7, read_named("forward"));
    event readRequest(c, "resp_to_orig", 7, read_named("reverse"));
    event readRequest(other, "orig_to_resp", 7, read_named("other"));
    event confirmedErrorPDU_evt(c, "resp_to_orig", 7, call_error(7));
    event confirmedErrorPDU_evt(c, "orig_to_resp", 7, call_error(7));
    event confirmedErrorPDU_evt(other, "resp_to_orig", 7, call_error(7));
    event confirmedErrorPDU_evt(c, "resp_to_orig", 7, call_error(7));
    event readRequest(c, "orig_to_resp", 7, read_named("reused"));
    event confirmedErrorPDU_evt(c, "resp_to_orig", 7, call_error(7));

    event readRequest(c, "orig_to_resp", 9, read_named("a"));
    event readRequest(c, "orig_to_resp", 9, read_named("b"));
    event confirmedErrorPDU_evt(c, "resp_to_orig", 9, call_error(9));
    event confirmedErrorPDU_evt(c, "resp_to_orig", 9, call_error(9));
    event readRequest(c, "orig_to_resp", 9, read_named("after_overlap"));
    event confirmedErrorPDU_evt(c, "resp_to_orig", 9, call_error(9));

    event readRequest(c, "orig_to_resp", 7, read_named("closed"));
    event connection_state_remove(c);
    event confirmedErrorPDU_evt(test_connection("C3"), "resp_to_orig", 7, call_error(7));
}
