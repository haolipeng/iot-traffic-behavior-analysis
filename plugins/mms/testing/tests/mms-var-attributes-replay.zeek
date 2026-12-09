# @TEST-DOC: Check GetVariableAccessAttributes logs against the replay evidence.
# @TEST-REQUIRES: test -n "$MMS_VAR_ATTRIBUTES_REPLAY"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

function sequence_key(row: Value, field: string): string
    {
    local value = get(row, field);
    require(present(value), fmt("missing %s in %s", field, json(row)));
    return value?$text ? value$text : json(value);
    }

function check_call_rows(name: string): table[string, string] of Value
    {
    local service = to_json("get_variable_access_attributes");
    local pdus = select_rows(rows(name + "/pdus"), "service", service);
    local details = rows(name + "/business");
    expect_count(details, |pdus|, "variable attributes business rows");
    local by_pdu: table[string, string] of Value = table();
    for ( _, row in details )
        {
        local business_uid = string_field(row, "uid");
        local business_seq = string_field(row, "pdu_seq");
        require([business_uid, business_seq] !in by_pdu, fmt("duplicate business row for %s/%s", business_uid, business_seq));
        by_pdu[business_uid, business_seq] = row;
        }
    local seen: set[string, string] = set();
    for ( _, pdu_row in pdus )
        {
        local uid = string_field(pdu_row, "uid");
        local seq = sequence_key(pdu_row, "pdu_seq");
        require([uid, seq] !in seen && [uid, seq] in by_pdu, fmt("expected one matching business row for %s/%s", uid, seq));
        add seen[uid, seq];
        if ( json(get(pdu_row, "pdu_type")) == to_json("confirmed_response") )
            {
            expect(pdu_row, "call_status", to_json("matched"));
            local request_seq = sequence_key(pdu_row, "request_pdu_seq");
            require([uid, request_seq] in by_pdu, fmt("missing request row %s/%s for response %s", uid, request_seq, seq));
            same_field(by_pdu[uid, seq], "object_path", by_pdu[uid, request_seq], "object_path");
            }
        }
    return by_pdu;
    }

event ready()
    {
    local basic = compared("basic");
    expect_count(basic, 2, "basic request and response");
    expect(basic[0], "pdu_type", to_json("confirmed_request"));
    expect(basic[0], "actual/variable", "{\"item\":\"mu\",\"scope\":\"vmd_specific\"}");
    expect(basic[1], "pdu_type", to_json("confirmed_response"));
    expect(basic[1], "actual", "{\"mms_deletable\":false,\"type_description\":\"boolean\",\"type_description_tree\":{\"kind\":\"boolean\"}}");

    local structure = compared("structure");
    expect_count(structure, 4, "structure PDUs");
    local components = array(get(structure[1], "actual/type_description_tree/components"));
    expect_count(components, 3, "structure components");
    expect(components[0], "name", to_json("mag"));
    expect(components[1], "name", to_json("q"));
    expect(components[2], "name", to_json("t"));
    expect(components[0], "type/components/0", "{\"name\":\"f\",\"type\":{\"exponent_width\":8,\"format_width\":32,\"kind\":\"floating-point\"}}");
    expect(components[1], "type/bit_length", "-13");
    expect(components[2], "type/kind", to_json("utc-time"));
    expect(structure[3], "actual/type_description", to_json("structure"));

    local address = compared("optional-address");
    expect_count(address, 2, "optional-address PDUs");
    expect(address[1], "actual/mms_deletable", "false");
    expect(address[1], "actual/address", "{\"symbolicAddress\":\"simple\"}");
    expect(address[1], "actual/type_description", to_json("structure"));
    same_field(address[1], "actual/type_description_tree", structure[1], "actual/type_description_tree");
    expect(address[1], "actual/source_type_limit", to_json("primitive_optional_address"));
    local address_value = get(address[1], "actual");
    require(|address_value$object| == 5, fmt("expected 5 address fields, got %s", json(address_value)));
    local address_rows = check_call_rows("optional-address");
    local address_uid = string_field(address[1], "uid");
    local address_seq = sequence_key(address[1], "pdu_seq");
    require([address_uid, address_seq] in address_rows, fmt("missing address detail for %s/%s", address_uid, address_seq));
    local detail = address_rows[address_uid, address_seq];
    expect(detail, "parse_status", to_json("ok"));
    expect(detail, "parse_error", to_json("none"));
    expect(detail, "address", "{\"symbolicAddress\":\"simple\"}");

    local narrow = compared("array");
    expect_count(narrow, 2, "array PDUs");
    expect(narrow[1], "actual/mms_deletable", "true");
    expect(narrow[1], "actual/type_description_tree",
           "{\"element_type\":{\"components\":[{\"name\":\"stVal\",\"type\":{\"kind\":\"boolean\"}},{\"type\":{\"kind\":\"integer\",\"width\":8}}],\"kind\":\"structure\"},\"kind\":\"array\",\"number_of_elements\":2}");

    local wide = compared("wide-array");
    expect_count(wide, 2, "wide-array PDUs");
    local members = array(get(wide[1], "actual/type_description_tree/element_type/components"));
    expect_count(members, 82, "wide-array components");
    expect(members[81], "name", to_json("member-079-" + gsub(fmt("%080d", 0), /0/, "x")));
    for ( _, name in vector("basic", "structure", "array", "wide-array") )
        check_call_rows(name);
    print fmt("%d GetVariableAccessAttributes PDUs match", |basic| + |structure| + |address| + |narrow| + |wide|);
    finish();
    }

# @TEST-START-FILE collect.sh
for name in basic structure optional-address array wide-array; do
    run="$MMS_VAR_ATTRIBUTES_REPLAY/$name"
    mms-replay-data compare "$name" "$run" get_variable_access_attributes
    mms-replay-data json "$name/pdus" "$run/zeek/mms_pdu.log"
    mms-replay-data tsv "$name/business" "$run/zeek/mms_var_attributes.log" address
done
# @TEST-END-FILE
