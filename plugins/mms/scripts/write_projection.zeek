@load ./control_projection
@load ./pdu_json

module mms;

# EVE counts the enclosing MMS and Write BER levels before AlternateAccess.
const write_alternate_access_start_depth: count = 6;
const alternate_access_max_ber_depth: count = 16;

type WriteProjection: record {
    items: string;
    variable_list: string &optional;
    count_mismatch: bool;
};

type AlternateStep: record {
    kind: string;
    name: string &optional;
    value: int &optional;
    low: int &optional;
    _count: int &optional;
};

type AlternateProjection: record {
    steps: vector of AlternateStep;
    path: string &default="";
    complete: bool &default=T;
    truncated: bool &default=F;
};

function add_component(projection: AlternateProjection, name: string) {
    projection$steps[|projection$steps|] = [$kind="component", $name=name];
    if (projection$path != "")
        projection$path += ".";
    projection$path += name;
}

function add_index(projection: AlternateProjection, index: int) {
    projection$steps[|projection$steps|] = [$kind="index", $value=index];
    projection$path += fmt("[%d]", index);
}

function add_range(projection: AlternateProjection, low: int, elements: int) {
    projection$steps[|projection$steps|] = [$kind="index_range", $low=low, $_count=elements];
    local end = low + elements;
    projection$path += fmt("[%d..%d]", low, end > 4294967295 ? 4294967295 : end);
}

function add_all_elements(projection: AlternateProjection) {
    projection$steps[|projection$steps|] = [$kind="all_elements"];
    projection$path += "[*]";
}

function add_unknown_access(projection: AlternateProjection) {
    projection$steps[|projection$steps|] = [$kind="unknown"];
    projection$complete = F;
}

global collect_alternate: function(access: AlternateAccess, projection: AlternateProjection, depth: count);

function collect_selection(selection: AlternateAccessSelection, projection: AlternateProjection, depth: count) {
    if (depth > alternate_access_max_ber_depth ||
        (depth == alternate_access_max_ber_depth && selection?$selectAlternateAccess)) {
        projection$truncated = T;
        return;
    }

    if (selection?$selectAlternateAccess) {
        local nested = selection$selectAlternateAccess;
        local step = nested$accessSelection;
        if (step?$component)
            add_component(projection, step$component);
        else if (step?$index)
            add_index(projection, step$index);
        else if (step?$indexRange)
            add_range(projection, step$indexRange$lowIndex, step$indexRange$numberOfElements);
        else if (step?$allElements)
            add_all_elements(projection);
        else
            add_unknown_access(projection);

        # The recursive choice and nested AlternateAccess sequence each add a BER level.
        collect_alternate(nested$alternateAccess, projection, depth + 2);
    } else if (selection?$selectAccess) {
        local direct = selection$selectAccess;
        if (direct?$component)
            add_component(projection, direct$component);
        else if (direct?$index)
            add_index(projection, direct$index);
        else if (direct?$indexRange)
            add_range(projection, direct$indexRange$lowIndex, direct$indexRange$nmberOfElements);
        else if (direct?$allElements)
            add_all_elements(projection);
        else
            add_unknown_access(projection);
    } else
        add_unknown_access(projection);
}

function collect_alternate(access: AlternateAccess, projection: AlternateProjection, depth: count) {
    if (depth > alternate_access_max_ber_depth) {
        projection$truncated = T;
        return;
    }

    for (i in access) {
        if (|projection$steps| >= write_item_limit) {
            projection$truncated = T;
            return;
        }
        local entry = access[i];
        if (entry?$unnamed)
            collect_selection(entry$unnamed, projection, depth);
        else if (entry?$named)
            collect_selection(entry$named$accesst, projection, depth + 1);
        else
            add_unknown_access(projection);
    }
}

function write_value_canonical(data: Data): string {
    if (data?$boolean)
        return data$boolean ? "boolean:true" : "boolean:false";
    if (data?$integer)
        return fmt("integer:%d", data$integer);
    if (data?$unsigned)
        return fmt("unsigned:%d", data$unsigned);
    if (data?$visible_string)
        return "visible-string:" + data$visible_string;
    if (data?$mMSString)
        return "mms-string:" + data$mMSString;
    if (data?$octet_string)
        return "octet-string:" + string_to_ascii_hex(data$octet_string);
    if (data?$floating_point) {
        local raw = data$floating_point;
        if (|raw| == 5 && raw[0:1] == "\x08")
            return fmt("floating-point:%.17g", bytestring_to_float(raw[1:5]));
        if (|raw| == 9 && raw[0:1] == "\x0b")
            return fmt("floating-point:%.17g", bytestring_to_double(raw[1:9]));
    }
    return "";
}

function write_object_canonical(name: ObjectName): string {
    if (name?$domain_specific)
        return fmt("domain_specific:%s/%s", name$domain_specific$domainId, name$domain_specific$itemId);
    if (name?$vmd_specific)
        return "vmd_specific:" + name$vmd_specific;
    if (name?$aa_specific)
        return "aa_specific:" + name$aa_specific;
    return "";
}

function project_write_request(request: Write_Request): WriteProjection {
    local access = request$variableAccessSpecificatn;
    local variable_count: count = 0;
    if (access?$listOfVariable)
        variable_count = |access$listOfVariable|;
    else if (access?$variableListName)
        variable_count = 1;

    local value_count = |request$listOfData|;
    local entry_count = variable_count > value_count ? variable_count : value_count;
    local items: vector of string;
    local i: count = 0;
    while (i < entry_count && i < write_item_limit) {
        local fields: vector of string = vector();
        local have_object = F;
        local name: ObjectName;
        if (access?$listOfVariable && i in access$listOfVariable) {
            local entry = access$listOfVariable[i];
            if (entry$variableSpecification?$name) {
                name = entry$variableSpecification$name;
                have_object = T;
            }
            if (entry?$alternateAccess) {
                local alternates: AlternateProjection = [$steps=vector()];
                collect_alternate(entry$alternateAccess, alternates, write_alternate_access_start_depth);
                fields[|fields|] = "\"alternate_access\":" + to_json(alternates$steps);
                if (alternates$truncated)
                    fields[|fields|] = "\"alternate_access_truncated\":true";
                else if (alternates$complete && |alternates$steps| > 0)
                    fields[|fields|] = "\"alternate_path\":" + to_json(alternates$path);
            }
        } else if (access?$variableListName && i == 0) {
            name = access$variableListName;
            have_object = T;
        }

        if (have_object)
            fields[|fields|] = "\"object\":" + to_json(mms_object_path_fields(name)$object_path);
        if (i in request$listOfData) {
            local data = request$listOfData[i];
            fields[|fields|] = "\"data\":" + bounded_data_to_string(data);
            local control = "";
            if (have_object && variable_count == value_count)
                control = project_write_control(name, data);
            if (control != "")
                fields[|fields|] = "\"control\":" + control;
            else if (variable_count == 1 && value_count == 1 && have_object) {
                fields[|fields|] = "\"object_canonical\":" + to_json(write_object_canonical(name));
                local canonical = write_value_canonical(data);
                fields[|fields|] = canonical == "" ? "\"parse_status\":\"unsupported\"" :
                                                    "\"value_canonical\":" + to_json(canonical);
            }
        }
        items[i] = "{" + join_string_vec(fields, ",") + "}";
        ++i;
    }

    local projection: WriteProjection = [$items="[" + join_string_vec(items, ",") + "]",
                                         $count_mismatch=variable_count != value_count];
    if (access?$variableListName)
        projection$variable_list = mms_object_path_fields(access$variableListName)$object_path;
    return projection;
}

function project_write_response(response: Write_Response): string {
    local items: vector of string;
    for (i in response) {
        if (i >= write_item_limit)
            break;
        local result = response[i];
        if (result?$failure)
            items[|items|] = "{\"success\":false,\"error\":" +
                             to_json(gsub(data_access_error_code(result$failure), /_/, "-")) + "}";
        else if (result?$success)
            items[|items|] = "{\"success\":true}";
        else
            items[|items|] = "{\"success\":false,\"error\":\"unknown\"}";
    }
    return "[" + join_string_vec(items, ",") + "]";
}

type EveWriteCheck: record {
    interlockcheck: bool;
    synchrocheck: bool;
};

type EveWriteControl: record {
    action: string;
    ctlVal: EveData;
    origin: ControlOriginProjection;
    ctlNum: int;
    _T: EveData;
    test: bool;
    operTm: EveData &optional;
    check: EveWriteCheck &optional;
};

type EveWriteItem: record {
    variable: EveObjectName &optional;
    data: EveData &optional;
    control: EveWriteControl &optional;
    alternate_access: vector of AlternateStep &optional;
    alternate_path: string &optional;
    alternate_access_truncated: bool &optional;
};

type EveWriteResult: record {
    success: bool;
    error: string &optional;
};

type EveWriteRequest: record {
    items: vector of EveWriteItem;
    count_mismatch: bool;
};

function eve_write_control(layout: ControlLayout, data: Data, tree: EveData): EveWriteControl {
    local members = data$structure;
    local index = layout$origin_index;
    local origin = members[index]$structure;
    local value: EveData = tree$children[0];
    local timestamp: EveData = tree$children[index + 2];
    local result: EveWriteControl = [$action=layout$action, $ctlVal=value,
        $origin=control_origin_fields(origin[0]$integer, origin[1]$octet_string),
        $ctlNum=members[index + 1]$unsigned, $_T=timestamp, $test=members[index + 3]$boolean];
    if (index == 2)
        result$operTm = tree$children[1];
    if (layout$has_check) {
        local bytes = members[index + 4]$bit_string;
        result$check = [$interlockcheck=mms_bit(bytes, 0), $synchrocheck=mms_bit(bytes, 1)];
    }
    return result;
}

function eve_write_item(request: Write_Request, idx: count, variables: count, values: count): EveWriteItem {
    local access = request$variableAccessSpecificatn;
    local item: EveWriteItem;
    local name: ObjectName;
    if (access?$listOfVariable && idx in access$listOfVariable) {
        local entry = access$listOfVariable[idx];
        if (entry$variableSpecification?$name)
            name = entry$variableSpecification$name;
        if (entry?$alternateAccess) {
            local alt: AlternateProjection = [$steps=vector()];
            collect_alternate(entry$alternateAccess, alt, write_alternate_access_start_depth);
            item$alternate_access = alt$steps;
            if (alt$truncated)
                item$alternate_access_truncated = T;
            else if (alt$complete && |alt$steps| > 0)
                item$alternate_path = alt$path;
        }
    }
    else if (access?$variableListName && idx == 0)
        name = access$variableListName;

    if (name?$vmd_specific || name?$aa_specific || name?$domain_specific)
        item$variable = eve_object_name(name);
    if (idx in request$listOfData) {
        local data = request$listOfData[idx];
        local budget: DataTreeBudget;
        local tree = eve_data(data, budget, 0);
        local layout: ControlLayout;
        if (item?$variable && variables == values)
            layout = control_layout(name, data);
        if (layout$action != "" && tree?$children && |tree$children| == |data$structure|)
            item$control = eve_write_control(layout, data, tree);
        else {
            if (item?$variable && variables == 1 && values == 1) {
                item$variable$canonical = write_object_canonical(name);
                local canonical = write_value_canonical(data);
                if (canonical == "")
                    tree$parse_status = "unsupported";
                else
                    tree$canonical = canonical;
            }
            item$data = tree;
        }
    }
    return item;
}

function eve_write_request(request: Write_Request): EveWriteRequest {
    local access = request$variableAccessSpecificatn;
    local variables: count = access?$listOfVariable ? |access$listOfVariable| : access?$variableListName ? 1 : 0;
    local values = |request$listOfData|;
    local count_items = variables > values ? variables : values;
    local result: vector of EveWriteItem;
    local idx: count = 0;
    while (idx < count_items && idx < write_item_limit) {
        result[idx] = eve_write_item(request, idx, variables, values);
        ++idx;
    }
    return [$items=result, $count_mismatch=variables != values];
}

function eve_write_results(response: Write_Response): vector of EveWriteResult {
    local items: vector of EveWriteResult;
    for (i in response) {
        if (i >= write_item_limit)
            break;
        local outcome = response[i];
        if (outcome?$failure) {
            local name = outcome$failure == object_value_invalid ? "object-value-invalid" :
                         gsub(data_access_error_code(outcome$failure), /_/, "-");
            items[i] = [$success=F, $error=name];
        }
        else if (outcome?$success)
            items[i] = [$success=T];
    }
    return items;
}
