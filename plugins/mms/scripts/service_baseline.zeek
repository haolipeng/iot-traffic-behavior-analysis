module mms;

export {
    ## off 保持原行为，learn 离线学习，detect 使用已冻结的基线。
    const service_frequency_mode = "off" &redef;
    const service_frequency_output = "mms-service-baseline.zeek" &redef;
    const service_baseline: table[string, string] of count = table() &redef;
    const service_frequency_threshold = 0.005 &redef;
    const service_frequency_suppress_for = 30secs &redef;
}

global learned_services: table[string, string] of count = table() &default=0;
global service_baseline_total: count = 0;

function named_service(service: string): bool {
    return service != "" && service != "-" && service != "unknown";
}

event zeek_init() {
    if (service_frequency_mode == "off")
        return;

    if (service_frequency_mode == "learn") {
        if (Cluster::is_enabled() || reading_live_traffic() || |service_baseline| > 0)
            Reporter::fatal("MMS learning requires a standalone offline run without a baseline");
        if (service_frequency_output == "" || file_size(service_frequency_output) >= 0 ||
            file_size(service_frequency_output + ".tmp") >= 0)
            Reporter::fatal("MMS learning requires a new baseline output path");
        return;
    }

    if (service_frequency_mode != "detect")
        Reporter::fatal("Invalid MMS service_frequency_mode (use off, learn or detect)");
    if (service_frequency_threshold < 0.0 || service_frequency_threshold > 1.0 ||
        service_frequency_suppress_for < 0secs)
        Reporter::fatal("Invalid MMS service frequency threshold or suppression interval");

    local known: set[string];
    for (field, name in service_names)
        add known[name];
    for ([direction, service], hits in service_baseline) {
        if ((direction != "orig_to_resp" && direction != "resp_to_orig") ||
            service !in known || hits == 0)
            Reporter::fatal("Invalid MMS service baseline entry");
        service_baseline_total += hits;
    }
    if (service_baseline_total == 0)
        Reporter::fatal("MMS detection requires a nonempty service baseline");
}

event zeek_done() {
    if (service_frequency_mode != "learn")
        return;
    if (|learned_services| == 0)
        Reporter::fatal("No named MMS services observed, no baseline written");

    # 仅写入解析器的固定服务名和方向，不拼入报文中的变量名或取值。
    local lines: vector of string;
    for ([direction, service], hits in learned_services)
        lines += fmt("    [\"%s\", \"%s\"] = %d,", direction, service, hits);

    local body = "redef mms::service_frequency_mode = \"detect\";\nredef mms::service_baseline = {\n";
    sort(lines, strcmp);
    for (i in lines)
        body += lines[i] + "\n";
    body += "};\n";

    local tmp = service_frequency_output + ".tmp";
    local f = open(tmp);
    local written = write_file(f, body);
    if (!close(f) || !written || !rename(tmp, service_frequency_output))
        Reporter::fatal(fmt("Cannot save MMS service baseline to %s", service_frequency_output));
}
