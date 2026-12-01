module goose;

export {
    type GooseBaselineFields: record {
        src_mac_seen: bool &optional;
        goose_publisher_seen: bool &optional;
    };

    const goose_baseline_loaded: bool = F &redef;
    const goose_known_src_macs: set[string] = set() &redef;
    const goose_known_publishers: set[string] = set() &redef;

    global goose_baseline_fields: function(src_mac: string, appid: string, gocb_ref: string, parse_status: string): GooseBaselineFields;
}

function goose_publisher_key(src_mac: string, appid: string, gocb_ref: string): string
{
    return src_mac + "|" + appid + "|" + gocb_ref;
}

function goose_baseline_fields(src_mac: string, appid: string, gocb_ref: string, parse_status: string): GooseBaselineFields
{
    local result: GooseBaselineFields = [];

    if ( ! goose_baseline_loaded )
        return result;

    if ( src_mac != "" )
        result$src_mac_seen = src_mac in goose_known_src_macs;

    if ( parse_status != PARSE_STATUS_FAILED && src_mac != "" && appid != "" && gocb_ref != "" ) {
        local publisher = goose_publisher_key(src_mac, appid, gocb_ref);
        result$goose_publisher_seen = publisher in goose_known_publishers;
    }

    return result;
}
