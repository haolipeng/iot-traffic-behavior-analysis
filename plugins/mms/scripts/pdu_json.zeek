@load ./var_access

module mms;

type EveObjectName: record {
    scope: string;
    item: string;
    domain: string &optional;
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
    value_hex: string &optional;
    format_width: count &optional;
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
            local budget: DataTreeBudget;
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
