@load ./var_access

module mms;

const control_origin_categories: vector of string = vector(
    "not-supported", "bay-control", "station-control", "remote-control",
    "automatic-bay", "automatic-station", "automatic-remote"
);

# Match Unicode scalar values encoded in UTF-8, including ASCII control bytes.
const control_origin_utf8 = /^([\x00-\x7f]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee-\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})*$/;

type ControlOriginProjection: record {
    orCat: string;
    orIdent: string &optional;
    orIdent_hex: string &optional;
};

function control_origin_fields(category: int, identifier: string): ControlOriginProjection {
    local label = fmt("unknown(%d)", category);
    if (category >= 0 && category < |control_origin_categories|)
        label = control_origin_categories[category];
    if (control_origin_utf8 in identifier)
        return [$orCat=label, $orIdent=identifier];
    return [$orCat=label, $orIdent_hex=string_to_ascii_hex(identifier)];
}

type ControlLayout: record {
    action: string &default="";
    origin_index: count &default=0;
    has_check: bool &default=F;
};

function control_layout(name: ObjectName, data: Data): ControlLayout {
    local missing: ControlLayout;
    if (!data?$structure)
        return missing;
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
        return missing;

    local has_check = action != "cancel";
    local required: count = has_check ? 6 : 5;
    local members = data$structure;
    if (|members| != required && |members| != required + 1)
        return missing;

    local origin_index = |members| - required + 1;
    local origin = members[origin_index];
    local sequence = members[origin_index + 1];
    local test = members[origin_index + 3];
    if (!origin?$structure || |origin$structure| < 2 ||
        !origin$structure[0]?$integer || !origin$structure[1]?$octet_string ||
        !sequence?$unsigned || sequence$unsigned < 0 || sequence$unsigned > 4294967295 ||
        !test?$boolean)
        return missing;

    if (has_check && !members[origin_index + 4]?$bit_string)
        return missing;
    return [$action=action, $origin_index=origin_index, $has_check=has_check];
}
