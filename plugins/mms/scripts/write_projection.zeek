@load ./control_projection

module mms;

type WriteProjection: record {
    items: string;
    variable_list: string &optional;
    count_mismatch: bool;
};

type AlternateProjection: record {
    steps: vector of string;
    path: string &default="";
    complete: bool &default=T;
    truncated: bool &default=F;
};

function add_component(projection: AlternateProjection, name: string) {
    projection$steps[|projection$steps|] = "{\"kind\":\"component\",\"name\":" + to_json(name) + "}";
    if (projection$path != "")
        projection$path += ".";
    projection$path += name;
}

function add_index(projection: AlternateProjection, index: int) {
    projection$steps[|projection$steps|] = fmt("{\"kind\":\"index\",\"value\":%d}", index);
    projection$path += fmt("[%d]", index);
}

function add_range(projection: AlternateProjection, low: int, elements: int) {
    projection$steps[|projection$steps|] = fmt("{\"kind\":\"index_range\",\"low\":%d,\"count\":%d}", low, elements);
    local end = low + elements;
    projection$path += fmt("[%d..%d]", low, end > 4294967295 ? 4294967295 : end);
}

function add_all_elements(projection: AlternateProjection) {
    projection$steps[|projection$steps|] = "{\"kind\":\"all_elements\"}";
    projection$path += "[*]";
}

function add_unknown_access(projection: AlternateProjection) {
    projection$steps[|projection$steps|] = "{\"kind\":\"unknown\"}";
    projection$complete = F;
}

global collect_alternate: function(access: AlternateAccess, projection: AlternateProjection, depth: count);

function collect_selection(selection: AlternateAccessSelection, projection: AlternateProjection, depth: count) {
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

        collect_alternate(nested$alternateAccess, projection, depth + 1);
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
    for (i in access) {
        if (|projection$steps| >= write_item_limit || depth > 16) {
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
                collect_alternate(entry$alternateAccess, alternates, 6);
                fields[|fields|] = "\"alternate_access\":[" + join_string_vec(alternates$steps, ",") + "]";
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
