# @TEST-EXEC: zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=T
# @TEST-EXEC: zeek-cut invoke_id write_variable_list write_item_count_mismatch write_items < mms_pdu.log > writes
# @TEST-EXEC: python3 -c 'import json; a,b,c,d=[line.rstrip("\n").split("\t") for line in open("writes")]; item=json.loads(a[3])[0]; assert item["alternate_path"]=="part[1][2..4]"; assert item["alternate_access"]==[{"kind":"component","name":"part"},{"kind":"index","value":1},{"kind":"index_range","low":2,"count":2}]; assert item["value_canonical"]=="integer:7"; lst=json.loads(b[3]); assert b[1:3]==["vmd:list","T"]; assert len(lst)==2 and lst[0]["object"]=="vmd:list" and "object" not in lst[1]; items=json.loads(c[3]); assert c[2]=="T" and len(items)==2 and "data" not in items[1]; capped=json.loads(d[3])[0]; assert len(capped["alternate_access"])==64 and capped["alternate_access_truncated"] and "alternate_path" not in capped'
# @TEST-EXEC: zeek-cut invoke_id operation < mms_var_access.log | awk '$1==3 {n++} END {exit n!=1}'
# @TEST-EXEC: zeek-cut invoke_id operation object_path listindex < mms_varlist_access.log | awk '$1==2 && $2=="write_request" {if ($3!="vmd:list" || $4!=seen++) exit 1} END {if (seen!=2) exit 1}'

# @TEST-EXEC: mkdir json
# @TEST-EXEC: cd json && zeek -b "$PACKAGE/../plugin/scripts/__preload__.zeek" "$PACKAGE/../plugin/scripts/events.zeek" "$PACKAGE/pdu_log.zeek" %INPUT mms::log_pdu=T mms::log_pdu_json=T
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 5) | .write_items[0]) | length == 1 and (.[0] | .alternate_path == "[4][3][2][1][0][*]" and (has("alternate_access_truncated") | not))' json/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 6) | .write_items[0]) | length == 1 and (.[0] | (.alternate_access | map(.value)) == [5,4,3,2,1] and .alternate_access_truncated == true and (has("alternate_path") | not))' json/mms_pdu.log
# @TEST-EXEC: jq -se 'map(select(.invoke_id == 7) | .write_items[0]) | length == 1 and (.[0] | (.alternate_access | map(.value)) == [4,3,2,1,0,null] and .alternate_access[-1].kind == "all_elements" and .alternate_access_truncated == true and (has("alternate_path") | not))' json/mms_pdu.log

module mms;

function check_control_origin() {
    local text = "operator-\xe4\xb8\xad";
    local result = project_control_origin(3, text);
    if (!ends_with(result, "\"orIdent\":" + to_json(text) + "}"))
        Reporter::fatal("Valid UTF-8 origin must retain its text");

    result = project_control_origin(-1, "\xed\xa0\x80");
    if (result != "{\"orCat\":\"unknown(-1)\",\"orIdent_hex\":\"eda080\"}")
        Reporter::fatal("Invalid UTF-8 origin must retain its original bytes");
}

function send_write(c: connection, id: int, selection: VariableAccessSpecification, values: vector of Data) {
    local body: Write_Request = [$variableAccessSpecificatn=selection, $listOfData=values];
    local choice: ConfirmedServiceRequest = [$write=body];
    local request: Confirmed_RequestPDU = [$invokeID=id, $confirmedServiceRequest=choice];
    event mms_pdu(c, T, [$confirmed_RequestPDU=request]);
}

function nested_access(leaf: AlternateAccess, levels: int): AlternateAccess {
    local access = leaf;
    local index: int = 0;
    while (index < levels) {
        local selection: AlternateAccessSelection = [
            $selectAlternateAccess=[$accessSelection=[$index=index], $alternateAccess=access]
        ];
        local member: AlternateAccessMember = [$unnamed=selection];
        access = vector(member);
        ++index;
    }
    return access;
}

function write_access(spec: VariableSpecification, alternate: AlternateAccess): VariableAccessSpecification {
    local vars: vector of record {
        variableSpecification: VariableSpecification;
        alternateAccess: AlternateAccess &optional;
    };
    vars[0] = [$variableSpecification=spec, $alternateAccess=alternate];
    return [$listOfVariable=vars];
}

event zeek_init() {
    check_control_origin();
    local id: conn_id = [$orig_h=192.0.2.1, $orig_p=12345/tcp, $resp_h=192.0.2.2, $resp_p=102/tcp];
    local ep: endpoint = [$size=0, $state=0, $flow_label=0];
    local c: connection = [$id=id, $orig=ep, $resp=ep, $start_time=network_time(),
                           $duration=0sec, $service=set("mms"), $history="", $uid="Cwrite"];
    local name: ObjectName = [$vmd_specific="variable"];
    local spec: VariableSpecification = [$name=name];
    local data_value: Data = [$integer=7];
    local one: int = 1;
    local two: int = 2;
    local component: AlternateAccessSelection = [$selectAccess=[$component="part"]];
    local index: AlternateAccessSelection = [$selectAccess=[$index=one]];
    local range_step: AlternateAccessSelection = [$selectAccess=[$indexRange=[$lowIndex=two, $nmberOfElements=two]]];
    local all: AlternateAccessSelection = [$selectAccess=[$allElements=T]];
    local entry1: AlternateAccessMember = [$unnamed=component];
    local entry2: AlternateAccessMember = [$unnamed=index];
    local entry3: AlternateAccessMember = [$unnamed=range_step];
    local members: AlternateAccess = vector(entry1, entry2, entry3);
    local vars: vector of record {
        variableSpecification: VariableSpecification;
        alternateAccess: AlternateAccess &optional;
    };
    vars[0] = [$variableSpecification=spec, $alternateAccess=members];
    send_write(c, 1, [$listOfVariable=vars], vector(data_value));

    local list_name: ObjectName = [$vmd_specific="list"];
    send_write(c, 2, [$variableListName=list_name], vector(data_value, data_value));

    local other: ObjectName = [$vmd_specific="missing-value"];
    local other_spec: VariableSpecification = [$name=other];
    local mismatched: vector of record {
        variableSpecification: VariableSpecification;
        alternateAccess: AlternateAccess &optional;
    };
    mismatched[0] = [$variableSpecification=spec];
    mismatched[1] = [$variableSpecification=other_spec];
    send_write(c, 3, [$listOfVariable=mismatched], vector(data_value));

    local all_member: AlternateAccessMember = [$unnamed=all];
    local many: AlternateAccess;
    local i: count = 0;
    while (i < 65) {
        many[i] = all_member;
        ++i;
    }
    local limited: vector of record {
        variableSpecification: VariableSpecification;
        alternateAccess: AlternateAccess &optional;
    };
    limited[0] = [$variableSpecification=spec, $alternateAccess=many];
    send_write(c, 4, [$listOfVariable=limited], vector(data_value));

    if (log_pdu_json) {
        send_write(c, 5, write_access(spec, nested_access(vector(all_member), 5)), vector(data_value));
        send_write(c, 6, write_access(spec, nested_access(vector(all_member), 6)), vector(data_value));

        # The named wrapper would exceed the depth limit. Its direct sibling still fits.
        local named: AlternateAccessMember = [$named=[$componentName="label", $accesst=index]];
        send_write(c, 7, write_access(spec, nested_access(vector(named, all_member), 5)), vector(data_value));
    }
}
