@load ./var_access

module mms;

const control_origin_categories: vector of string = vector(
    "not-supported", "bay-control", "station-control", "remote-control",
    "automatic-bay", "automatic-station", "automatic-remote"
);

# Match Unicode scalar values encoded in UTF-8, including ASCII control bytes.
const control_origin_utf8 = /^([\x00-\x7f]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee-\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})*$/;

function project_control_origin(category: int, identifier: string): string {
    local label = fmt("unknown(%d)", category);
    if (category >= 0 && category < |control_origin_categories|)
        label = control_origin_categories[category];
    local field = "orIdent";
    if (control_origin_utf8 !in identifier) {
        field = "orIdent_hex";
        identifier = string_to_ascii_hex(identifier);
    }
    return "{\"orCat\":" + to_json(label) + ",\"" + field + "\":" + to_json(identifier) + "}";
}

function project_write_control(name: ObjectName, data: Data): string {
    if (!data?$structure)
        return "";
    local item_id = "";
    if (name?$domain_specific)
        item_id = name$domain_specific$itemId;
    else if (name?$vmd_specific)
        item_id = name$vmd_specific;
    else if (name?$aa_specific)
        item_id = name$aa_specific;

    local action: string;
    if (ends_with(item_id, "$Oper"))
        action = "operate";
    else if (ends_with(item_id, "$SBOw"))
        action = "select_with_value";
    else if (ends_with(item_id, "$Cancel"))
        action = "cancel";
    else
        return "";

    local has_check = action != "cancel";
    local required: count = has_check ? 6 : 5;
    local members = data$structure;
    if (|members| != required && |members| != required + 1)
        return "";

    local origin_index = |members| - required + 1;
    local origin = members[origin_index];
    local sequence = members[origin_index + 1];
    local test = members[origin_index + 3];
    if (!origin?$structure || |origin$structure| < 2 ||
        !origin$structure[0]?$integer || !origin$structure[1]?$octet_string ||
        !sequence?$unsigned || sequence$unsigned < 0 || sequence$unsigned > 4294967295 ||
        !test?$boolean)
        return "";

    local fields = vector(
        "\"action\":" + to_json(action),
        "\"ctlVal\":" + bounded_data_to_string(members[0]),
        "\"origin\":" + project_control_origin(origin$structure[0]$integer, origin$structure[1]$octet_string),
        "\"ctlNum\":" + to_json(sequence$unsigned),
        "\"T\":" + bounded_data_to_string(members[origin_index + 2]),
        "\"test\":" + to_json(test$boolean)
    );
    if (origin_index == 2)
        fields[|fields|] = "\"operTm\":" + bounded_data_to_string(members[1]);

    if (has_check) {
        local check = members[origin_index + 4];
        if (!check?$bit_string)
            return "";

        # asn1c clears unused bits in the final octet during BER decoding.
        local flags = |check$bit_string| == 0 ? 0 : bytestring_to_count(check$bit_string[0:1]);
        fields[|fields|] = "\"check\":{\"interlockcheck\":" + to_json(flags >= 128) +
                           ",\"synchrocheck\":" + to_json(flags % 128 >= 64) + "}";
    }
    return "{" + join_string_vec(fields, ",") + "}";
}
