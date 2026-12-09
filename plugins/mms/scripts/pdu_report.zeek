@load ./pdu_json

module mms;

export {
    ## Settings for the InformationReport business projection in PDU JSON.
    const log_pdu_information_report = T &redef;
    const log_pdu_information_report_values = F &redef;
}

type EveReportFlags: record {
    sequence_number: bool &default=F;
    report_time_stamp: bool &default=F;
    reason_for_inclusion: bool &default=F;
    data_set_name: bool &default=F;
    data_reference: bool &default=F;
    buffer_overflow: bool &default=F;
    entry_id: bool &default=F;
    conf_revision: bool &default=F;
    segmentation: bool &default=F;
};

type EveReport: record {
    rpt_id: string &optional;
    dat_set: string &optional;
    sq_num: count &optional;
    conf_rev: count &optional;
    time_of_entry: string &optional;
    opt_flds_hex: string &optional;
    opt_flds: EveReportFlags;
    inclusion_count: count &optional;
    references: vector of string &optional;
    decode_ok: bool &default=F;
    decode_error: string &optional;
};

function report_node(items: vector of AccessResult, index: count, limit: count): Data {
    local empty: Data;
    return index < limit && items[index]?$success ? items[index]$success : empty;
}

function report_string(node: Data): string {
    return node?$visible_string ? node$visible_string : node$mMSString;
}

function report_unsigned(node: Data): int {
    local value = node?$unsigned ? node$unsigned : node?$integer ? node$integer : -1;
    return value >= 0 && value <= 4294967295 ? value : -1;
}

function report_error(report: EveReport, message: string): EveReport {
    report$decode_error = message;
    return report;
}

type EveReportReferences: record {
    paths: vector of string;
    error_text: string &default="";
};

function report_paths(items: vector of AccessResult, limit: count, start: count,
                      count_items: count, stride: count): EveReportReferences {
    local paths: vector of string;
    local idx: count = 0;
    while (idx < count_items) {
        local pos = start + idx * stride;
        if (pos >= limit)
            return [$paths=paths, $error_text="data_reference_expected"];
        if (!items[pos]?$success)
            return [$paths=paths, $error_text="data_reference_not_success"];
        local node = items[pos]$success;
        if (!node?$visible_string && !node?$mMSString)
            return [$paths=paths, $error_text="data_reference_not_string"];
        local path = report_string(node);
        if (/^[^\/[:space:][:cntrl:]]+\/[^\/[:space:][:cntrl:]]+$/ !in path)
            return [$paths=paths, $error_text="invalid_data_reference"];
        paths[idx] = path;
        ++idx;
    }
    return [$paths=paths];
}

function eve_report(items: vector of AccessResult, limit: count): EveReport {
    local flags: EveReportFlags;
    local result: EveReport = [$opt_flds=flags];
    local node = report_node(items, 0, limit);
    if (!node?$visible_string && !node?$mMSString)
        return result;
    result$rpt_id = report_string(node);
    if (limit < 2)
        return report_error(result, "missing_opt_flds");
    if (!items[1]?$success)
        return report_error(result, "opt_flds_not_success");
    node = items[1]$success;
    if (!node?$bit_string)
        return report_error(result, "opt_flds_not_bit_string");

    local options = node$bit_string;
    flags = [$sequence_number=mms_bit(options, 1), $report_time_stamp=mms_bit(options, 2),
             $reason_for_inclusion=mms_bit(options, 3), $data_set_name=mms_bit(options, 4),
             $data_reference=mms_bit(options, 5), $buffer_overflow=mms_bit(options, 6),
             $entry_id=mms_bit(options, 7), $conf_revision=mms_bit(options, 8),
             $segmentation=mms_bit(options, 9)];
    result$opt_flds = flags;
    local wire_options = node?$bit_string_wire_bytes ? node$bit_string_wire_bytes : options;
    result$opt_flds_hex = string_to_ascii_hex(wire_options);
    local idx: count = 2;
    if (flags$sequence_number) {
        local sq = report_unsigned(report_node(items, idx, limit));
        if (sq < 0)
            return report_error(result, "sq_num_expected");
        result$sq_num = to_count(fmt("%d", sq));
        ++idx;
    }
    if (flags$report_time_stamp) {
        node = report_node(items, idx, limit);
        if (!node?$binary_time)
            return report_error(result, "time_of_entry_expected");
        local binary = eve_binary_time(node$binary_time);
        if (!binary?$_time)
            return report_error(result, "time_of_entry_expected");
        result$time_of_entry = binary?$timestamp ? binary$timestamp : binary$_time;
        ++idx;
    }
    if (flags$data_set_name) {
        node = report_node(items, idx, limit);
        if (!node?$visible_string && !node?$mMSString)
            return report_error(result, "dat_set_expected");
        result$dat_set = report_string(node);
        ++idx;
    }
    if (flags$buffer_overflow) {
        node = report_node(items, idx, limit);
        if (!node?$boolean)
            return report_error(result, "buf_ovfl_expected");
        ++idx;
    }
    if (flags$entry_id) {
        node = report_node(items, idx, limit);
        if (!node?$octet_string)
            return report_error(result, "entry_id_expected");
        ++idx;
    }
    if (flags$conf_revision) {
        local rev = report_unsigned(report_node(items, idx, limit));
        if (rev < 0)
            return report_error(result, "conf_rev_expected");
        result$conf_rev = to_count(fmt("%d", rev));
        ++idx;
    }
    if (flags$segmentation) {
        if (limit - idx < 2)
            return report_error(result, "segmentation_fields_expected");
        idx += 2;
    }

    if (idx >= limit)
        return report_error(result, "inclusion_expected");
    if (!items[idx]?$success)
        return report_error(result, "inclusion_not_success");
    node = items[idx]$success;
    if (!node?$bit_string)
        return report_error(result, "inclusion_not_bit_string");
    local inclusion = node$bit_string;
    local included: count = 0;
    local bit: count = 0;
    while (bit < |inclusion| * 8) {
        if (mms_bit(inclusion, bit))
            ++included;
        ++bit;
    }
    result$inclusion_count = included;
    ++idx;

    if (flags$data_reference) {
        local paired = report_paths(items, limit, idx, included, 2);
        local grouped = report_paths(items, limit, idx, included, 1);
        if (paired$error_text != "" && grouped$error_text != "")
            return report_error(result, paired$error_text);
        if (limit - idx < 2 * included)
            return report_error(result, "member_value_expected");
        if (paired$error_text == "" && grouped$error_text == "" &&
            to_json(paired$paths) != to_json(grouped$paths))
            return report_error(result, "ambiguous_data_references");
        if (included > 0)
            result$references = paired$error_text == "" ? paired$paths : grouped$paths;
        idx += 2 * included;
    }
    else if (limit - idx < included)
        return report_error(result, "member_value_expected");
    else
        idx += included;

    if (flags$reason_for_inclusion && limit - idx < included)
        return report_error(result, "reason_expected");
    result$decode_ok = T;
    return result;
}
