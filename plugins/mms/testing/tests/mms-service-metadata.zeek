# @TEST-DOC: Check confirmed and unconfirmed service metadata using the issue's replays.
# @TEST-REQUIRES: test -n "$MMS_SERVICE_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

type ServiceCounts: table[string, string, string, string, string, string, string] of count;

function check(name: string, services: set[string])
    {
    local expected: ServiceCounts &default=0;
    local actual: ServiceCounts &default=0;
    local seen: set[string] = set();
    for ( _, row in rows(name + "/eve") )
        {
        local pdu_row = get(row, "iec61850_mms");
        local service = get(pdu_row, "service");
        if ( ! service?$text || service$text !in services )
            next;
        add seen[service$text];
        local invoke = get(pdu_row, "invoke_id");
        ++expected[service$text, string_field(pdu_row, "pdu_type"), present(invoke) && json(invoke) != "null" ? json(invoke) : "-",
                   string_field(row, "src_ip"), json(get(row, "src_port")),
                   string_field(row, "dest_ip"), json(get(row, "dest_port"))];
        }
    require(seen == services, fmt("EVE services expected %s, got %s", services, seen));

    for ( _, entry in rows(name + "/sidecar") )
        {
        local service_name = string_field(entry, "service");
        if ( service_name !in services )
            next;
        local direction = json(get(entry, "is_orig"));
        require(direction == "true" || direction == "false", fmt("invalid is_orig %s", direction));
        local from_origin = direction == "true";
        local src = from_origin ? "orig" : "resp";
        local dst = from_origin ? "resp" : "orig";
        local observed_invoke = get(entry, "invoke_id");
        ++actual[service_name, string_field(entry, "pdu_type"), present(observed_invoke) ? json(observed_invoke) : "-",
                 string_field(entry, src + "_h"), json(get(entry, src + "_p")),
                 string_field(entry, dst + "_h"), json(get(entry, dst + "_p"))];
        }
    for ( [svc, pdu_kind, call_id, src_ip, src_port, dst_ip, dst_port], count_expected in expected )
        {
        local count_actual = actual[svc, pdu_kind, call_id, src_ip, src_port, dst_ip, dst_port];
        require(count_actual == count_expected,
                fmt("%s %s invoke %s %s:%s -> %s:%s expected %d rows, got %d",
                    svc, pdu_kind, call_id, src_ip, src_port, dst_ip, dst_port, count_expected, count_actual));
        }
    require(|actual| == |expected|, fmt("service metadata expected %s, got %s", expected, actual));
    }

event ready()
    {
    for ( _, name in vector("unsolicited-status", "event-notification") )
        {
        context = name;
        local engine_log = document(name + "/engine")$text;
        require(! (/field value missing/ in engine_log), fmt("expected no missing field errors, got %s", engine_log));
        }
    check("define-delete-named-variable-list", set("define_named_variable_list", "delete_named_variable_list"));
    check("identify", set("identify"));
    check("unsolicited-status", set("unsolicited_status"));
    check("event-notification", set("event_notification"));
    print "Four replays match service, PDU direction and optional invoke ID";
    finish();
    }

# @TEST-START-FILE collect.sh
for name in define-delete-named-variable-list identify unsolicited-status event-notification; do
    run="$MMS_SERVICE_REPLAYS/mms-expect-service-$name"
    mms-replay-data eve-events "$name/eve" "$run/suricata/eve.json"
    mms-replay-data json "$name/sidecar" "$run/zeek/mms-pdus.jsonl"
    case "$name" in
        unsolicited-status|event-notification)
            mms-replay-data text "$name/engine" "$run/zeek/engine.log" ;;
    esac
done
# @TEST-END-FILE
