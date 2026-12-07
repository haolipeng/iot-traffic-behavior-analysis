@load ./var_access

module mms;

type EveObjectName: record {
    scope: string;
    item: string;
    domain: string &optional;
    canonical: string &optional;
};

function eve_object_name(name: ObjectName): EveObjectName {
    if (name?$domain_specific)
        return [$scope="domain_specific", $domain=name$domain_specific$domainId, $item=name$domain_specific$itemId];
    if (name?$aa_specific)
        return [$scope="aa_specific", $item=name$aa_specific];
    return [$scope="vmd_specific", $item=name$vmd_specific];
}

function eve_read_variables(request: Read_Request): vector of EveObjectName {
    local variables: vector of EveObjectName;
    local spec = request$variableAccessSpecificatn;
    if (spec?$variableListName)
        return vector(eve_object_name(spec$variableListName));
    if (spec?$listOfVariable) {
        for (i in spec$listOfVariable) {
            local item = spec$listOfVariable[i]$variableSpecification;
            if (item?$name) {
                variables[|variables|] = eve_object_name(item$name);
                if (|variables| == 64)
                    break;
            }
        }
    }
    return variables;
}

type EveData: record {
    _type: string;
    value: any &optional;
    canonical: string &optional;
    parse_status: string &optional;
    value_hex: string &optional;
    format_width: count &optional;
    tag: count &optional;
    unused_bits: count &optional;
    bits: vector of bool &optional;
    milliseconds: count &optional;
    days_since_epoch: count &optional;
    _time: string &optional;
    date: string &optional;
    timestamp: string &optional;
    seconds: count &optional;
    fraction: count &optional;
    quality: count &optional;
    index: count &optional;
    truncated: bool &optional;
    children: vector of any &optional;
};

type EveAccessError: record {
    code: int &optional;
    name: string;
};

type EveAccessResult: record {
    success: bool;
    data: EveData &optional;
    error: EveAccessError &optional;
};

const mms_bit_weights = vector(128, 64, 32, 16, 8, 4, 2, 1);

function mms_bit(bytes: string, index: count): bool {
    local octet = index / 8;
    return octet < |bytes| &&
           bytestring_to_count(bytes[octet:octet + 1]) / mms_bit_weights[index % 8] % 2 == 1;
}

function eve_bit_data(kind: string, bytes: string, unused: count): EveData {
    local bits: vector of bool;
    local length = |bytes| * 8 - unused;
    local i: count = 0;
    while (i < length) {
        bits[i] = mms_bit(bytes, i);
        ++i;
    }
    return [$_type=kind, $bits=bits, $unused_bits=unused, $value_hex=string_to_ascii_hex(bytes)];
}

function mms_leap_year(year: count): bool {
    return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
}

function mms_date(days: count): string {
    local year: count = 1984;
    local year_length: count = 366;
    while (days >= year_length) {
        days -= year_length;
        ++year;
        year_length = mms_leap_year(year) ? 366 : 365;
    }
    local lengths = vector(31, mms_leap_year(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31);
    local month: count = 0;
    while (days >= lengths[month]) {
        days -= lengths[month];
        ++month;
    }
    return fmt("%04d-%02d-%02d", year, month + 1, days + 1);
}

function eve_binary_time(bytes: string): EveData {
    local hex = string_to_ascii_hex(bytes);
    if (|bytes| != 4 && |bytes| != 6)
        return [$_type="unknown", $tag=12, $value_hex=hex];
    local ms = bytestring_to_count(bytes[0:4]);
    if (ms >= 86400000)
        return [$_type="unknown", $tag=12, $value_hex=hex];
    local result: EveData = [$_type="binary-time", $value_hex=hex, $milliseconds=ms,
        $_time=fmt("%02d:%02d:%02d.%03d", ms / 3600000, ms / 60000 % 60, ms / 1000 % 60, ms % 1000)];
    if (|bytes| == 6) {
        result$days_since_epoch = bytestring_to_count(bytes[4:6]);
        result$date = mms_date(result$days_since_epoch);
        result$timestamp = result$date + "T" + result$_time;
    }
    return result;
}

function eve_data(data: Data, budget: DataTreeBudget, depth: count): EveData {
    --budget$remaining;
    if (data?$array || data?$structure) {
        local elements = data?$array ? data$array : data$structure;
        local children: vector of any;
        local before = budget$truncated;
        if (depth > 12)
            ++budget$truncated;
        else {
            for (i in elements) {
                if (budget$remaining == 0) {
                    ++budget$truncated;
                    break;
                }
                local child = eve_data(elements[i], budget, depth + 1);
                child$index = i;
                children[i] = child;
            }
        }
        return [$_type=data?$array ? "array" : "structure",
                $truncated=budget$truncated > before, $children=children];
    }
    if (data?$floating_point) {
        local raw = data$floating_point;
        local value: EveData = [$_type="floating-point"];
        if (|raw| > 0) {
            value$format_width = bytestring_to_count(raw[0:1]);
            value$value_hex = string_to_ascii_hex(raw[1:]);
            local number: double;
            if (|raw| == 5 && value$format_width == 8)
                number = bytestring_to_float(raw[1:]);
            else if (|raw| == 9 && value$format_width == 11)
                number = bytestring_to_double(raw[1:]);
            else
                return value;

            if (number >= -1.7976931348623157e308 && number <= 1.7976931348623157e308)
                value$value = number;
        }
        return value;
    }
    if (data?$boolean)
        return [$_type="boolean", $value=data$boolean];
    if (data?$integer)
        return [$_type="integer", $value=data$integer];
    if (data?$unsigned)
        return [$_type="unsigned", $value=data$unsigned];
    if (data?$visible_string)
        return [$_type="visible-string", $value=data$visible_string];
    if (data?$mMSString)
        return [$_type="mms-string", $value=data$mMSString];
    if (data?$octet_string)
        return [$_type="octet-string", $value_hex=string_to_ascii_hex(data$octet_string)];
    if (data?$binary_time)
        return eve_binary_time(data$binary_time);
    if (data?$utc_time) {
        local utc = data$utc_time;
        if (|utc| == 8)
            return [$_type="utc-time", $seconds=bytestring_to_count(utc[0:4]),
                    $fraction=bytestring_to_count(utc[4:7]), $quality=bytestring_to_count(utc[7:8])];
        return [$_type="unknown", $tag=17, $value_hex=string_to_ascii_hex(utc)];
    }
    if (data?$bit_string && data?$bit_unused)
        return eve_bit_data("bit-string", data$bit_string, data$bit_unused);
    if (data?$booleanArray && data?$bit_unused)
        return eve_bit_data("boolean-array", data$booleanArray, data$bit_unused);
    if (data?$real_bytes)
        return [$_type="unknown", $tag=8, $value_hex=string_to_ascii_hex(data$real_bytes)];
    if (data?$generalized_time_bytes)
        return [$_type="unknown", $tag=11, $value_hex=string_to_ascii_hex(data$generalized_time_bytes)];
    if (data?$object_id_bytes)
        return [$_type="unknown", $tag=15, $value_hex=string_to_ascii_hex(data$object_id_bytes)];
    # Keep unsupported native Data choices distinguishable from values the
    # comparator can verify. Do not coerce them to strings or synthetic values.
    return [$_type="unknown"];
}

function eve_access_results(items: vector of AccessResult, limit: count): vector of EveAccessResult {
    local results: vector of EveAccessResult;
    for (i in items) {
        if (i >= limit)
            break;
        local item = items[i];
        if (item?$success) {
            local budget: DataTreeBudget = [$remaining=4096, $truncated=0];
            results[i] = [$success=T, $data=eve_data(item$success, budget, 0)];
        }
        else if (item?$failure) {
            local name = item$failure == object_value_invalid ? "object-value-invalid" :
                         gsub(data_access_error_code(item$failure), /_/, "-");
            results[i] = [$success=F, $error=[$code=enum_to_int(item$failure), $name=name]];
        }
        else
            results[i] = [$success=F, $error=[$name="unknown"]];
    }
    return results;
}
