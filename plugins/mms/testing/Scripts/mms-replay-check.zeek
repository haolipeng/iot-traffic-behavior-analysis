@load base/frameworks/input

module MMSReplay;

type Value: record {
    scalar: string &optional;
    text: string &optional;
};

redef record Value += {
    object: table[string] of Value &optional;
    items: vector of Value &optional;
};

type Values: vector of Value;
type Evidence: record {
    name: string;
    value: Value;
};

global evidence: table[string] of Value;
global context = "replay";
global ready: event();
redef exit_only_after_terminate = T;

function require(ok: bool, message: string)
    {
    if ( ! ok )
        {
        Reporter::error(fmt("%s: %s", context, message));
        exit(1);
        }
    }

function get(value: Value, path: string): Value
    {
    if ( path == "" )
        return value;

    for ( _, key in split_string(path, /\//) )
        {
        if ( value?$object && key in value$object )
            value = value$object[key];
        else if ( value?$items && /^[0-9]+$/ == key && to_count(key) < |value$items| )
            value = value$items[to_count(key)];
        else
            return [];
        }
    return value;
    }

function present(value: Value): bool
    {
    return value?$scalar || value?$items || value?$object;
    }

function json(value: Value): string
    {
    if ( value?$scalar )
        return value$scalar;

    local parts: string_vec = vector();
    if ( value?$items )
        {
        for ( _, item in value$items )
            parts += json(item);
        return fmt("[%s]", join_string_vec(parts, ","));
        }

    if ( value?$object )
        {
        local keys: string_vec = vector();
        for ( key in value$object )
            keys += key;
        keys = sort(keys, strcmp) as string_vec;
        for ( _, key in keys )
            parts += fmt("%s:%s", to_json(key), json(value$object[key]));
        return fmt("{%s}", join_string_vec(parts, ","));
        }

    return "<missing>";
    }

function expect(value: Value, path: string, expected: string)
    {
    local actual = json(get(value, path));
    require(actual == expected, fmt("%s expected %s, got %s", path, expected, actual));
    }

function same(actual: Value, expected: Value, label: string)
    {
    local a = json(actual);
    local b = json(expected);
    require(a == b, fmt("%s expected %s, got %s", label, b, a));
    }

function array(value: Value): Values
    {
    require(value?$items, fmt("expected array, got %s", json(value)));
    return value$items;
    }

function string_field(value: Value, path: string): string
    {
    local field = get(value, path);
    require(field?$text, fmt("%s expected string, got %s", path, json(field)));
    return field$text;
    }

function select_rows(rows: Values, path: string, expected: string): Values
    {
    local selected: Values = vector();
    for ( _, row in rows )
        {
        if ( json(get(row, path)) == expected )
            selected += row;
        }
    return selected;
    }

function one(rows: Values, label: string): Value
    {
    require(|rows| == 1, fmt("%s expected 1 row, got %d", label, |rows|));
    return rows[0];
    }

function document(name: string): Value
    {
    require(name in evidence, fmt("missing evidence %s", name));
    return evidence[name];
    }

function rows(name: string): Values
    {
    context = name;
    return array(document(name));
    }

function compared(name: string, expected_exit: count &default=0): Values
    {
    context = name;
    local result = document(name);
    local output = array(get(result, "rows"));
    local code = json(get(result, "exit_code"));
    local diagnostic = string_field(result, "stderr");
    if ( code != fmt("%d", expected_exit) )
        {
        if ( diagnostic == "" )
            for ( _, row in output )
                if ( json(get(row, "status")) != to_json("match") )
                    {
                    diagnostic = json(row);
                    break;
                    }
        require(F, fmt("comparator exit expected %d, got %s. %s", expected_exit, code, diagnostic));
        }
    require(diagnostic == "", fmt("comparator exited %s with an error: %s", code, diagnostic));
    if ( expected_exit == 0 )
        {
        require(|output| > 0, "comparator exit 0 expected at least one result, got 0");
        for ( index, row in output )
            {
            local status = json(get(row, "status"));
            require(status == to_json("match"),
                    fmt("comparator row %d status expected \"match\", got %s", index + 1, status));
            }
        }
    return output;
    }

function expect_count(values: Values, expected: count, label: string)
    {
    require(|values| == expected, fmt("%s expected %d rows, got %d", label, expected, |values|));
    }

function find_pdu(records: Values, kind: string, invoke: string): Value
    {
    return one(select_rows(select_rows(records, "pdu_type", to_json(kind)), "invoke_id", invoke),
               fmt("%s with invoke_id %s", kind, invoke));
    }

function same_field(actual: Value, actual_path: string, expected: Value, expected_path: string)
    {
    local expected_value = get(expected, expected_path);
    require(present(expected_value), fmt("%s is missing in the reference row", expected_path));
    expect(actual, actual_path, json(expected_value));
    }

function check_direction(source: Value, target: Value, direction: string)
    {
    expect(target, "direction", to_json(direction));
    expect(source, "iec61850_mms/direction", to_json(direction == "orig_to_resp" ? "request" : "response"));
    local src = direction == "orig_to_resp" ? "orig" : "resp";
    local dst = direction == "orig_to_resp" ? "resp" : "orig";
    same_field(target, fmt("id/%s_h", src), source, "src_ip");
    same_field(target, fmt("id/%s_p/port", src), source, "src_port");
    same_field(target, fmt("id/%s_h", dst), source, "dest_ip");
    same_field(target, fmt("id/%s_p/port", dst), source, "dest_port");
    }

function check_call(source: Values, target: Values, kind: string, invoke: string, direction: string): Value
    {
    local events = select_rows(source, "event_type", to_json("iec61850_mms"));
    local kind_rows = select_rows(events, "iec61850_mms/pdu_type", to_json(kind));
    local eve = one(select_rows(kind_rows, "iec61850_mms/invoke_id", invoke), "EVE PDU");
    local actual = find_pdu(target, kind, invoke);
    check_direction(eve, actual, direction);
    return get(eve, "iec61850_mms");
    }

function expect_link(response: Value, request: Value)
    {
    expect(response, "call_status", to_json("matched"));
    same_field(response, "uid", request, "uid");
    same_field(response, "request_pdu_seq", request, "pdu_seq");
    }

function call_status(log_name: string, comparison: Value): Value
    {
    local status = get(comparison, "call_status");
    if ( present(status) )
        return status;

    local line = one(array(get(comparison, "zeek_pdus")), "Zeek PDU reference");
    local pdus = array(document(log_name));
    local index = to_count(json(line));
    require(index > 0 && index <= |pdus|, fmt("invalid Zeek line number %s in %s", json(line), log_name));
    return get(pdus[index - 1], "call_status");
    }

type Line: record { contents: string; };

event evidence_line(description: Input::EventDescription, kind: Input::Event, line: string)
    {
    local parsed = from_json(line, Evidence);
    require(parsed$valid, fmt("cannot read replay evidence: %s", parsed?$err ? parsed$err : line));
    local entry = parsed$v as Evidence;
    require(entry$name !in evidence, fmt("duplicate evidence %s", entry$name));
    evidence[entry$name] = entry$value;
    }

event Input::end_of_data(name: string, source: string)
    {
    if ( name == "MMS replay evidence" )
        {
        Input::remove(name);
        require(|evidence| > 0, "the replay evidence file is empty");
        event ready();
        }
    }

event evidence_error(description: Input::EventDescription, message: string, level: Reporter::Level)
    {
    require(F, message);
    }

event ready() &priority=-100
    {
    require(F, "checks did not reach finish()");
    }

function finish()
    {
    exit(0);
    }

event zeek_init()
    {
    require(Input::add_event([$source="evidence.jsonl", $name="MMS replay evidence",
                             $reader=Input::READER_RAW, $fields=Line, $ev=evidence_line,
                             $want_record=F, $error_ev=evidence_error]),
            "cannot open evidence.jsonl");
    }
